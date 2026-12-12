"""Collector context and safe filesystem helpers shared by all collectors."""
from __future__ import annotations

import ipaddress
import os
import stat
import threading
from pathlib import Path
from typing import Iterator

from ..audit import AuditLog
from ..cdnranges import Matcher
from ..coverage import CoverageTracker
from ..model import Asset, Observation
from ..scope import RateLimiter, Scope


class Ctx:
    """Thread-safe sink for assets, observations and coverage."""

    def __init__(self, scope: Scope, audit: AuditLog | None = None):
        self.scope = scope
        self.audit = audit or AuditLog(None)
        self.cov = CoverageTracker()
        self.assets: dict[str, Asset] = {}
        self.observations: list[Observation] = []
        self.limiter = RateLimiter(scope.rate_limit)
        self._lock = threading.Lock()
        self.notes: list[str] = []
        # CDN range attribution (reference data; None = no ranges configured, endpoints are not resolved for it)
        self.cdn_matcher: Matcher | None = Matcher(scope.cdn_ranges) if scope.cdn_ranges else None
        self.cdn_attrib: list[dict] = []        # {asset_id, endpoint, ips, matches: [(provider, cidr), ...], resolution_error}

    def cdn_note(self, entry: dict) -> None:
        with self._lock:
            self.cdn_attrib.append(entry)

    def add_asset(self, a: Asset, method: str = "") -> Asset:
        with self._lock:
            ex = self.assets.get(a.id)
            if ex:
                if method and method not in ex.discovered_by:
                    ex.discovered_by.append(method)
                for k, v in a.identifiers.items():
                    ex.identifiers.setdefault(k, v)
                return ex
            if method:
                a.discovered_by.append(method)
            self.assets[a.id] = a
            return a

    def emit(self, o: Observation) -> None:
        with self._lock:
            self.observations.append(o)

    def note(self, msg: str) -> None:
        with self._lock:
            self.notes.append(msg)


TEST_DIR_HINTS = ("test", "tests", "__tests__", "spec", "specs", "testdata", "fixtures", "examples", "example", "samples",
                  "sample", "demo", "docs", "doc", "mock", "mocks", "benchmark", "benchmarks", "e2e", "integration-tests")


def is_test_path(path: str) -> bool:
    parts = [p.lower() for p in Path(path).parts]
    name = parts[-1] if parts else ""
    if any(p in TEST_DIR_HINTS for p in parts[:-1]):
        return True
    return (name.startswith("test_") or name.endswith(("_test.go", "_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts", "tests.py", "test.java", "tests.java", "tests.cs", "_spec.rb")))


def classify_ip_exposure(host: str) -> tuple[str, str]:
    """External/internal exposure of a scan target.

    Hostnames are RESOLVED: any public (globally routable) address makes the target external;
    only private/loopback/link-local addresses make it internal. A name that cannot be resolved
    stays 'unknown' - exposure is never guessed.
    """
    import socket as _socket
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            infos = _socket.getaddrinfo(host, None)
        except OSError:
            return "unknown", "hostname did not resolve: exposure not determinable"
        addrs = []
        for i in infos:
            try:
                addrs.append(ipaddress.ip_address(i[4][0].split("%")[0]))
            except (ValueError, IndexError):
                continue
        if not addrs:
            return "unknown", "hostname resolved to no usable address"
        public = [a for a in addrs if a.is_global]
        if public:
            return "external", f"hostname resolves to a publicly routable address ({public[0]}; {len(addrs)} address(es) checked)"
        return "internal", f"hostname resolves only to private/loopback/link-local addresses ({len(addrs)} checked)"
    if ip.is_loopback:
        return "internal", "loopback address"
    if ip.is_private or ip.is_link_local:
        return "internal", "private/link-local address (inferred; NAT/port-forwarding not considered)"
    return "external", "publicly routable address (inferred)"


class WalkStats:
    def __init__(self):
        self.files = 0
        self.skipped_large = 0
        self.skipped_unreadable = 0
        self.skipped_excluded = 0
        self.skipped_special = 0

    def as_dict(self):
        return dict(files=self.files, skipped_large=self.skipped_large, skipped_unreadable=self.skipped_unreadable,
                    skipped_excluded=self.skipped_excluded, skipped_special=self.skipped_special)


SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "proc", "sys", "dev"}


def walk_files(root: str | Path, scope: Scope, stats: WalkStats, prune_system: bool = True) -> Iterator[Path]:
    """Walk without following symlinks; skip special files; honour exclusions and size limits. Counts everything skipped."""
    root = Path(root)
    if root.is_file():
        stats.files += 1
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=lambda e: setattr(stats, "skipped_unreadable", stats.skipped_unreadable + 1)):
        dirnames[:] = [d for d in dirnames if not (prune_system and dirpath == str(root) and d in ("proc", "sys", "dev")) and d not in (".git",)]
        for fn in filenames:
            p = Path(dirpath) / fn
            sp = str(p)
            if scope.excluded_path(sp):
                stats.skipped_excluded += 1
                continue
            try:
                st = os.lstat(sp)
            except OSError:
                stats.skipped_unreadable += 1
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode):
                stats.skipped_special += 1
                continue
            if st.st_size > scope.max_file_bytes:
                stats.skipped_large += 1
                continue
            stats.files += 1
            yield p


def read_text_safe(p: Path, limit: int = 2_000_000) -> str | None:
    try:
        with open(p, "rb") as fh:
            data = fh.read(limit)
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", "replace")


def read_head(p: Path, n: int = 4096) -> bytes | None:
    try:
        with open(p, "rb") as fh:
            return fh.read(n)
    except OSError:
        return None
