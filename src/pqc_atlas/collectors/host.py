"""Host scanning (agentless, read-only): inventory, configuration, certificates, binaries, application source/deps, live runtime.

A 'host' may be a live root ("/") or an offline root (mounted disk, extracted rootfs, exported agent bundle).
Runtime observation is only possible for live roots and only when explicitly authorized.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .. import kb
from ..model import Asset, Observation, make_asset
from . import binary as B
from . import certs as C
from . import config as CFG
from . import deps as DEPS
from . import source as SRC
from .base import Ctx, WalkStats, is_test_path, read_text_safe, walk_files

CRYPTO_PKG_RE = re.compile(r"^(openssl|libssl\d*|libcrypto\d*|libgnutls\d*|gnutls-bin|libnss3|nss|wolfssl|libwolfssl\d*|libmbed\w*|mbedtls|libgcrypt\d*|libsodium\d*|openssh[\w\-]*|libressl|"
                           r"strongswan[\w\-]*|libreswan|openvpn|wireguard[\w\-]*|gnupg\d*|gpg|botan|libbotan[\w\-]*|liboqs\w*|krb5[\w\-]*|libkrb5[\w\-]*|cryptsetup[\w\-]*|stunnel\d*|"
                           r"openjdk[\w\-]*|golang[\w\-]*|ca-certificates|softhsm\d*|opensc|nginx[\w\-]*|apache2|httpd|haproxy|postfix|dovecot[\w\-]*|libbcprov[\w\-]*|libbouncycastle[\w\-]*)$", re.I)
PKG_TO_KEY = [("openssl", "openssl"), ("libssl", "openssl"), ("libcrypto", "openssl"), ("libgnutls", "gnutls"), ("gnutls", "gnutls"), ("libnss3", "nss"), ("nss", "nss"),
              ("libwolfssl", "wolfssl"), ("wolfssl", "wolfssl"), ("libmbed", "mbedtls"), ("mbedtls", "mbedtls"), ("libgcrypt", "libgcrypt"), ("libsodium", "libsodium"),
              ("openssh", "openssh"), ("libressl", "libressl"), ("strongswan", "strongswan"), ("libreswan", "libreswan"), ("openvpn", "openvpn"), ("wireguard", "wireguard"),
              ("botan", "botan"), ("libbotan", "botan"), ("liboqs", "liboqs"), ("openjdk", "jdk"), ("golang", "go-stdlib"), ("libbcprov", "bouncycastle"), ("libbouncycastle", "bouncycastle")]
APP_DIRS = ("opt", "srv", "app", "usr/local", "var/www", "home", "workspace", "root", "etc/nginx", "etc/httpd")
CERT_NAME_RE = re.compile(r"(^|/)(id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|ssh_host_\w+_key(\.pub)?|authorized_keys2?|known_hosts|ssh_known_hosts)$|\.(pem|crt|cer|der|cert|key|pub|p7b)$", re.I)
SKIP_TOP = {"proc", "sys", "dev", "run", "tmp"}


def dpkg_packages(root: Path):
    st = root / "var/lib/dpkg/status"
    t = read_text_safe(st, 80_000_000)
    if not t:
        return
    for blk in t.split("\n\n"):
        n = re.search(r"^Package: (.+)$", blk, re.M)
        v = re.search(r"^Version: (.+)$", blk, re.M)
        s = re.search(r"^Status: (.+)$", blk, re.M)
        if n and v and (not s or "installed" in s.group(1)):
            yield n.group(1).strip(), v.group(1).strip()


def apk_packages(root: Path):
    t = read_text_safe(root / "lib/apk/db/installed", 50_000_000)
    if not t:
        return
    for blk in t.split("\n\n"):
        n = re.search(r"^P:(.+)$", blk, re.M)
        v = re.search(r"^V:(.+)$", blk, re.M)
        if n and v:
            yield n.group(1).strip(), v.group(1).strip()


def os_release(root: Path) -> dict:
    t = read_text_safe(root / "etc/os-release", 20_000) or ""
    d = {}
    for l in t.splitlines():
        m = re.match(r'(\w+)=("?)(.*)\2$', l)
        if m:
            d[m.group(1)] = m.group(3)
    return d


def clean_version(v: str) -> str | None:
    m = re.match(r"(?:\d+:)?(\d+(?:\.\d+){0,3})", v)
    return m.group(1) if m else None


def inventory(ctx: Ctx, host: Asset, root: Path) -> dict:
    method = "host.inventory"
    osr = os_release(root)
    host.identifiers.update({k: v for k, v in (("os", osr.get("PRETTY_NAME")), ("os_id", osr.get("ID")), ("os_version", osr.get("VERSION_ID"))) if v})
    is_win = (root / "Windows/System32").exists()
    is_mac = (root / "System/Library").exists()
    sources = []
    pk = 0
    for label, gen in (("dpkg", dpkg_packages), ("apk", apk_packages)):
        got = False
        for name, ver in gen(root):
            got = True
            if not CRYPTO_PKG_RE.match(name):
                continue
            key = next((k for p, k in PKG_TO_KEY if name.lower().startswith(p)), None)
            v = clean_version(ver)
            if key:
                cap, note = kb.library_pqc_capability(key, v)
            else:
                cap, note = "unknown", "package not in the library knowledge base"
            pk += 1
            ctx.emit(Observation(asset_id=host.id, category="library", algorithm=key or name.lower(), method=method, evidence_kind="confirmed_observed",
                                 location=f"{label}:{name}", usage_state="supported_not_enabled" if cap == "capable" else "declared_only", api=f"pkg:{label}:{name}",
                                 title=f"Installed package {name} {ver}",
                                 attrs={"pqc_capability": cap, "pqc_note": note, "version": v, "package": name, "package_version": ver, "ecosystem": label, "third_party_controlled": True, "vendor": osr.get("ID", label)},
                                 limitations=["package database proves installation, not use; distro security backports are not reflected in the upstream version number"]))
        if got:
            sources.append(label)
    gaps = []
    if (root / "var/lib/rpm").exists() or (root / "usr/lib/sysimage/rpm").exists():
        gaps.append("rpm database present but not parsed (BDB/sqlite RPM headers unsupported): relying on library file inspection")
    if is_win:
        gaps.append("Windows root: registry hives (SCHANNEL, .NET) and Windows certificate stores are not parsed offline")
    if is_mac:
        gaps.append("macOS root: keychains and system crypto frameworks are not parsed")
    result = "success" if (sources or not (gaps or is_win or is_mac)) else "partial"
    if not sources and not gaps:
        result = "partial"
        gaps.append("no supported package database found (dpkg/apk): installed software inventory relies on file inspection only")
    ctx.cov.record(host.id, method, result, f"os={osr.get('PRETTY_NAME', 'unknown')}; package DBs parsed: {', '.join(sources) or 'none'}; {pk} crypto packages" + ("; " + "; ".join(gaps) if gaps else ""),
                   plane="host", package_dbs=sources, gaps=gaps)
    return {"packages": pk, "windows": is_win, "mac": is_mac}


def scan_files(ctx: Ctx, host: Asset, root: Path):
    cstats, bstats = WalkStats(), WalkStats()
    cfg_files = cert_files = bin_examined = bin_relevant_before = 0
    cfg_fail: list[str] = []
    bin_skipped_large = 0
    walk = WalkStats()
    for p in walk_files(root, ctx.scope, walk):
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        top = rel.split("/")[0]
        if top in SKIP_TOP and root == Path("/"):
            continue
        kind = CFG.config_kind("/" + rel)
        if kind:
            try:
                if CFG.parse_config(ctx, host, p, rel, kind):
                    cfg_files += 1
            except Exception as e:  # noqa: BLE001
                cfg_fail.append(f"{rel}: {e}")
        if CERT_NAME_RE.search("/" + rel):
            try:
                if C.scan_file(ctx, host, p, rel):
                    cert_files += 1
            except Exception as e:  # noqa: BLE001
                ctx.note(f"cert scan failed {rel}: {e}")
        try:
            st = p.stat()
        except OSError:
            continue
        is_exec = bool(st.st_mode & 0o111) or re.search(r"\.(so(\.\d+)*|dll|dylib|exe|jar|war|node)$", p.name, re.I)
        if is_exec:
            bin_examined += 1
            if st.st_size > 120_000_000:
                bin_skipped_large += 1
                continue
            try:
                B.scan_binary(ctx, host, p, rel)
            except Exception as e:  # noqa: BLE001
                ctx.note(f"binary scan failed {rel}: {e}")
    ctx.cov.record(host.id, "host.config", "partial" if cfg_fail else "success",
                   f"{cfg_files} recognised cryptographic config files parsed" + (f"; {len(cfg_fail)} failed" if cfg_fail else "")
                   + ("; application-specific configs not in the parser list are NOT covered" if True else ""), plane="host", failures=cfg_fail[:20], walk=walk.as_dict())
    ctx.cov.record(host.id, "host.certs", "success", f"{cert_files} certificate/key files examined (private keys: header/public part only)", plane="host", walk=walk.as_dict())
    res = "partial" if (walk.skipped_large or bin_skipped_large or walk.skipped_unreadable) else "success"
    ctx.cov.record(host.id, "host.binaries", res, f"{bin_examined} executables/libraries examined; {bin_skipped_large + walk.skipped_large} over size limit; {walk.skipped_unreadable} unreadable", plane="host",
                   examined=bin_examined, skipped_large=bin_skipped_large + walk.skipped_large, unreadable=walk.skipped_unreadable)


# ---- live runtime -------------------------------------------------------------------------------------------------

def listening_ports() -> list[tuple[str, int]]:
    out = []
    for fn, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            for ln in Path(fn).read_text().splitlines()[1:]:
                f = ln.split()
                if f[3] == "0A":
                    addr, port = f[1].rsplit(":", 1)
                    out.append(("::" if v6 else "0.0.0.0" if addr == "00000000" else "127.0.0.1" if addr.endswith("0100007F") else addr, int(port, 16)))
        except OSError:
            continue
    return sorted(set(out), key=lambda x: x[1])


def scan_runtime(ctx: Ctx, host: Asset):
    method = "host.runtime"
    if not ctx.scope.auth.runtime_inspection:
        ctx.cov.record(host.id, method, "excluded", "runtime inspection not authorized (authorization.runtime_inspection=false)", plane="host")
        return
    ctx.audit.log("runtime_inspect_start", host=host.name)
    seen = unreadable = procs = 0
    for pid_dir in Path("/proc").iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            comm = (pid_dir / "comm").read_text().strip()
            maps = (pid_dir / "maps").read_text()
        except (OSError, PermissionError):
            unreadable += 1
            continue
        procs += 1
        libs = set(re.findall(r"(/\S*(?:libssl|libcrypto|libgnutls|libnss3|libwolfssl|libmbedcrypto|libgcrypt|libsodium|liboqs|oqsprovider|ossl-modules/\S+)\S*)", maps))
        for lib in sorted(libs):
            key = B.lib_key(os.path.basename(lib)) or "openssl"
            ctx.emit(Observation(asset_id=host.id, category="library", algorithm=key, method=method, evidence_kind="confirmed_observed", location=f"proc:{comm}",
                                 usage_state="observed_in_use", api=f"loaded:{comm}:{lib}", title=f"Process {comm} has {os.path.basename(lib)} mapped",
                                 attrs={"pqc_capability": "unknown", "pqc_note": "loaded library; capability from the library file finding", "process": comm, "path": lib},
                                 limitations=["library is mapped into the process; which algorithms it executes is not observed (no instrumentation)"]))
            seen += 1
        try:
            env = (pid_dir / "environ").read_bytes().split(b"\0")
            for e in env:
                if e.startswith((b"GODEBUG=", b"OPENSSL_CONF=", b"SSL_CERT_FILE=", b"NODE_OPTIONS=", b"JAVA_TOOL_OPTIONS=")):
                    k, _, v = e.decode("utf-8", "replace").partition("=")
                    if k == "GODEBUG" and re.search(r"tls(mlkem|kyber)=0", v):
                        ctx.emit(Observation(asset_id=host.id, category="config", algorithm="HYBRID-UNSPECIFIED", method=method, evidence_kind="confirmed_observed",
                                             location=f"proc:{comm}", usage_state="configured", role="key_establishment", api="GODEBUG.tlsmlkem=0",
                                             title=f"Process {comm} disables Go hybrid ML-KEM via GODEBUG ({v})", attrs={"classical_flags": []}))
        except (OSError, PermissionError):
            pass
    ctx.audit.log("runtime_inspect_done", processes=procs, unreadable=unreadable)
    ctx.cov.record(host.id, method, "partial" if unreadable else "success",
                   f"{procs} processes inspected via /proc ({unreadable} unreadable due to permissions); mapped libraries observed, algorithm-level runtime behaviour NOT observed (no instrumentation)",
                   plane="host", processes=procs, unreadable=unreadable)


def scan_host(ctx: Ctx, name: str, root: str | Path, mode: str = "offline", app_paths: list[str] | None = None, probe_listeners: bool = False) -> Asset:
    root = Path(root)
    host = make_asset("host", name, None, path=str(root), mode=mode)
    host = ctx.add_asset(host, "host.scan")
    if not root.exists():
        for m in ("host.inventory", "host.config", "host.binaries", "host.certs", "src.analysis", "deps.manifests"):
            ctx.cov.record(host.id, m, "inaccessible", f"root path {root} does not exist or is not readable", plane="host")
        return host
    ctx.audit.log("host_scan_start", host=name, root=str(root), mode=mode)
    try:
        inventory(ctx, host, root)
        scan_files(ctx, host, root)
        dirs = [root / d for d in (app_paths or APP_DIRS) if (root / d).is_dir()]
        if dirs:
            fails = 0
            for d in dirs:
                SRC.scan_tree(ctx, host, d, "src.analysis")
                DEPS.scan_deps(ctx, host, d, "deps.manifests")
        else:
            ctx.cov.record(host.id, "src.analysis", "success", "no application directories present on this host (checked: " + ", ".join(app_paths or APP_DIRS) + ")", plane="source")
            ctx.cov.record(host.id, "deps.manifests", "success", "no application directories present on this host: no dependency manifests to parse", plane="supply_chain")
    except Exception as e:  # noqa: BLE001
        ctx.cov.record(host.id, "host.inventory", "failed", f"unexpected error: {e}", plane="host")
        ctx.audit.log("host_scan_error", host=name, error=str(e))
    if mode == "live":
        scan_runtime(ctx, host)
        host.identifiers["listeners"] = [f"{a}:{p}" for a, p in listening_ports()]
    ctx.audit.log("host_scan_done", host=name)
    return host


def collect(ctx: Ctx):
    for t in ctx.scope.targets.get("hosts", []) + ctx.scope.targets.get("filesystems", []):
        name = t.get("name") or t["path"]
        if not ctx.scope.in_shard(f"host:{name}"):
            continue
        scan_host(ctx, name, t["path"], t.get("mode", "offline"), t.get("app_paths"), t.get("probe_listeners", False))
