"""Scope, authorization and safety controls (read-only is enforced, not optional)."""
from __future__ import annotations

import fnmatch
import ipaddress
import threading
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


class ScopeError(Exception):
    pass


class RateLimiter:
    """Thread-safe token bucket."""

    def __init__(self, per_second: float):
        self.interval = 1.0 / per_second if per_second and per_second > 0 else 0.0
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self):
        if not self.interval:
            return
        with self._lock:
            now = time.monotonic()
            t = max(now, self._next)
            self._next = t + self.interval
        if t > now:
            time.sleep(t - now)


@dataclass
class Authorization:
    active_scan: bool = False
    authorized_by: str = ""
    allowed_networks: list = field(default_factory=list)
    allowed_hosts: list = field(default_factory=list)
    allowed_ports: list = field(default_factory=list)
    excluded_hosts: list = field(default_factory=list)
    kubernetes_api: bool = False        # permit live Kubernetes API reads
    cloud_api: bool = False
    runtime_inspection: bool = False    # local /proc inspection of the live host

    def host_allowed(self, host: str) -> tuple[bool, str]:
        if host in self.excluded_hosts:
            return False, "host excluded by policy"
        if host in self.allowed_hosts:
            return True, "host explicitly allowed"
        for pat in self.allowed_hosts:
            if any(c in pat for c in "*?[") and fnmatch.fnmatch(host.lower(), pat.lower()):
                return True, f"host matches allowed_hosts pattern {pat}"
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False, "hostname not in allowed_hosts (names are not resolved implicitly)"
        for net in self.allowed_networks:
            if ip in ipaddress.ip_network(net, strict=False):
                return True, f"within allowed network {net}"
        return False, "address not within allowed_networks"

    def port_allowed(self, port: int) -> bool:
        return not self.allowed_ports or port in self.allowed_ports


@dataclass
class Scope:
    name: str = "assessment"
    workers: int = 4
    timeout: float = 5.0
    retries: int = 1
    rate_limit: float = 20.0
    hndl_horizon_years: int = 10
    policy_profile: str = "nist-ir-8547"   # reference timeline profile: nist-ir-8547 | cnsa-2.0 | custom
    deprecation_date: str = "2030-12-31"  # custom profile: quantum-vulnerable public-key deprecation date
    disallow_date: str = "2035-12-31"     # custom profile: disallow date ("" = none stated)
    ca_bundle: str = ""                   # optional PEM bundle: TLS trust-path confirmation validates against it instead of the platform store
    shard: tuple = (1, 1)
    auth: Authorization = field(default_factory=Authorization)
    targets: dict = field(default_factory=dict)
    context_rules: list = field(default_factory=list)
    required_categories: list = field(default_factory=list)
    exclude_globs: list = field(default_factory=list)
    max_file_bytes: int = 5_000_000
    cdn_ranges: list = field(default_factory=list)   # reference data only: [{"provider": ..., "cidrs": [...]}] - never expanded into scan targets
    raw: dict = field(default_factory=dict)
    progress: object = None    # optional callback(host, port) per completed endpoint; live progress, never part of the persisted scope

    def excluded_path(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, g) for g in self.exclude_globs)

    def in_shard(self, key: str) -> bool:
        i, n = self.shard
        if n <= 1:
            return True
        import hashlib
        return int(hashlib.sha256(key.encode()).hexdigest(), 16) % n == i - 1


def load_scope(path: str | Path) -> Scope:
    p = Path(path)
    with p.open("rb") as fh:
        d = tomllib.load(fh)
    return scope_from_dict(d, base=p.parent)


def _cdn_ranges_of(d: dict) -> list:
    """Normalise the scope's `cdn_ranges` into a list of {provider, cidrs, ...} snapshots (reference data; may be {})."""
    raw = d.get("cdn_ranges") or []
    out: list = []
    if isinstance(raw, dict):
        raw = [dict(v or {}, provider=k) for k, v in raw.items()]
    for it in raw if isinstance(raw, list) else []:
        if not isinstance(it, dict) or not it.get("cidrs"):
            continue
        out.append({"provider": str(it.get("provider") or "custom"), "cidrs": [str(c) for c in it.get("cidrs") or []],
                    "source": str(it.get("source") or ""), "url": str(it.get("url") or ""),
                    "fetched_at": str(it.get("fetched_at") or "")})
    return out


def scope_from_dict(d: dict, base: Path | None = None) -> Scope:
    run = d.get("run", {})
    if run.get("read_only", True) is not True:
        raise ScopeError("read_only=false is not supported: this platform never modifies target systems")
    a = d.get("authorization", {})
    auth = Authorization(
        active_scan=bool(a.get("active_scan", False)), authorized_by=a.get("authorized_by", ""),
        allowed_networks=list(a.get("allowed_networks", [])), allowed_hosts=list(a.get("allowed_hosts", [])),
        allowed_ports=[int(x) for x in a.get("allowed_ports", [])], excluded_hosts=list(a.get("excluded_hosts", [])),
        kubernetes_api=bool(a.get("kubernetes_api", False)), cloud_api=bool(a.get("cloud_api", False)),
        runtime_inspection=bool(a.get("runtime_inspection", False)),
    )
    if auth.active_scan and not auth.authorized_by:
        raise ScopeError("active_scan requires authorization.authorized_by (ticket/approver reference)")
    sh = str(run.get("shard", "1/1")).split("/")
    shard = (int(sh[0]), int(sh[1]))
    if not (1 <= shard[0] <= shard[1]):
        raise ScopeError("invalid shard")
    targets = d.get("targets", {})
    # resolve relative paths against the scope file directory
    if base is not None:
        for kind, items in targets.items():
            for it in items:
                for k in ("path", "export_dir", "export"):
                    if k in it and not Path(it[k]).is_absolute():
                        it[k] = str((base / it[k]).resolve())
    return Scope(
        name=run.get("name", "assessment"), workers=int(run.get("workers", 4)), timeout=float(run.get("timeout_seconds", 5)),
        retries=int(run.get("retries", 1)), rate_limit=float(run.get("rate_limit_per_second", 20)),
        hndl_horizon_years=int(run.get("hndl_horizon_years", 10)),
        policy_profile=str(run.get("policy_profile", "nist-ir-8547")),
        deprecation_date=str(run.get("deprecation_date", "2030-12-31")), disallow_date=str(run.get("disallow_date", "2035-12-31")),
        ca_bundle=(str((base / run["ca_bundle"]).resolve()) if base is not None and run.get("ca_bundle") and not Path(run["ca_bundle"]).is_absolute() else str(run.get("ca_bundle", ""))),
        shard=shard, auth=auth, targets=targets,
        context_rules=d.get("context", []), required_categories=d.get("required", {}).get("categories", []),
        exclude_globs=d.get("exclusions", {}).get("path_globs", []), max_file_bytes=int(run.get("max_file_bytes", 5_000_000)),
        cdn_ranges=_cdn_ranges_of(d), raw=d,
    )
