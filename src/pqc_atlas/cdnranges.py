"""CDN IP-range attribution (ArvanCloud, Cloudflare, Sotoon, or any provider): reference data, read-only, never scan targets.

A provider's published IP ranges say where its CDN edges live. When a scanned endpoint resolves into one of those
ranges, the probe result describes the CDN edge, not the customer's origin - that fact is recorded, never guessed.
Rules: ranges are stored per provider (a URL snapshot and/or pasted lines, unioned); a URL is fetched ONLY on
explicit user action, so the tool stays offline-usable with the last stored snapshot; a snapshot keeps its provenance
(source, fetched_at, line counts, content hash); nothing here is ever expanded into scan targets.
"""
from __future__ import annotations

import bisect
import hashlib
import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

MAX_CIDRS = 100_000          # sanity cap on one provider's list
MAX_FETCH_BYTES = 1_048_576   # 1 MiB
FETCH_TIMEOUT = 20
FETCH_TRIES = 3
STALE_AFTER_DAYS = 30

# Default published range lists (all verified to exist; fetched only on explicit user action).
# A value may be one URL or several: several are fetched and UNIONED into one snapshot of that provider
# (Cloudflare publishes its v4 and v6 ranges as two documents - both belong to the same provider).
PRESET_URLS = {
    "cloudflare": ["https://www.cloudflare.com/ips-v4/", "https://www.cloudflare.com/ips-v6/"],
    "arvancloud": "https://www.arvancloud.ir/en/ips.txt",
    "sotoon": "https://edge.sotoon.ir/ip-list.txt",
}


# Bundled default snapshots of the three providers' published lists, so attribution works out of the box with no
# clicks and no network access. They are reference data (never scanned) and go stale like any snapshot:
# the Connections page shows their date and the Fetch buttons refresh them on demand. (Fetched from the
# providers' own published lists; see PRESET_URLS.)
BUNDLED_FETCHED_AT = "2026-12-07"
BUNDLED_DEFAULTS = {
    "cloudflare": {"url": 'https://www.cloudflare.com/ips-v4/ + https://www.cloudflare.com/ips-v6/', "cidrs": [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32",
        "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
        "2a06:98c0::/29", "2c0f:f248::/32",
    ]},
    "arvancloud": {"url": 'https://www.arvancloud.ir/en/ips.txt', "cidrs": [
        "185.143.232.0/22", "188.229.116.16/30", "94.101.182.0/27", "2.144.3.128/28",
        "37.32.16.0/27", "37.32.17.0/27", "37.32.18.0/27", "37.32.19.0/27",
        "185.215.232.0/22", "178.131.120.48/28", "94.101.183.0/28", "78.157.36.112/28",
        "95.38.61.80/28", "193.24.119.0/29",
    ]},
    "sotoon": {"url": 'https://edge.sotoon.ir/ip-list.txt', "cidrs": [
        "178.131.120.31/32", "178.131.120.32/32", "178.131.120.33/32", "178.131.120.34/32",
        "178.131.120.35/32", "178.131.120.36/32", "178.131.122.31/32", "178.131.122.32/32",
        "178.131.122.33/32", "178.131.122.34/32", "178.131.122.35/32", "178.131.122.36/32",
        "178.131.123.31/32", "178.131.123.32/32", "178.131.123.33/32", "178.131.123.34/32",
        "178.131.123.35/32", "178.131.123.36/32", "178.131.124.31/32", "178.131.124.32/32",
        "178.131.124.33/32", "178.131.124.34/32", "178.131.124.35/32", "178.131.124.36/32",
        "178.131.125.31/32", "178.131.125.32/32", "178.131.125.33/32", "178.131.125.34/32",
        "178.131.125.35/32", "178.131.125.36/32", "178.131.126.31/32", "178.131.126.32/32",
        "178.131.126.33/32", "178.131.126.34/32", "178.131.126.35/32", "178.131.126.36/32",
        "178.131.127.31/32", "178.131.127.32/32", "178.131.127.33/32", "178.131.127.34/32",
        "178.131.127.35/32", "178.131.127.36/32", "185.137.24.10/32", "185.137.26.14/32",
        "185.137.26.48/30", "185.137.26.52/30", "185.137.26.56/30", "185.166.104.0/24",
        "185.166.106.0/24", "185.166.107.72/30", "185.191.76.204/30", "185.191.76.208/30",
        "185.191.77.54/32", "185.254.199.62/32", "188.0.240.40/29", "194.34.162.150/32",
        "194.34.163.0/24", "195.160.223.69/32", "195.26.87.101/32", "195.26.87.125/32",
        "2.144.3.160/28", "2.144.48.0/26", "2.146.112.0/27", "2.146.114.0/27",
        "2.146.116.0/27", "2.146.118.0/27", "31.214.250.40/29", "5.160.138.66/32",
        "5.160.138.70/32", "5.160.246.178/32", "78.111.5.186/32", "79.127.242.6/32",
        "79.175.141.208/28", "86.104.44.48/28", "87.247.173.176/29", "89.222.109.146/32",
    ]},
}

def preset_urls(provider: str) -> list[str]:
    """The default fetch URL(s) for a provider (empty list when it has none)."""
    v = PRESET_URLS.get(norm_provider(provider))
    return list(v) if isinstance(v, list) else ([v] if v else [])

_SECTION = re.compile(r"(?i)^\s*(?:provider|source)\s*[:=]\s*([A-Za-z0-9][\w.-]{0,40})\s*$")
_TAGGED = re.compile(r"(?i)^([a-z0-9][\w.-]{0,40}?)\s*[:=,|\t ]\s*(\S.*)$")
PROVIDER_ALIASES = {"arvan": "arvancloud", "cf": "cloudflare"}


def norm_provider(name: str) -> str:
    n = re.sub(r"[^a-z0-9-]+", "-", str(name or "").strip().lower()).strip("-")[:40]
    return PROVIDER_ALIASES.get(n, n) or "custom"


@dataclass
class Parsed:
    """One parsed provider list: valid CIDRs/IPs (as strings), plus the invalid lines for the error message."""
    provider: str
    cidrs: list[str] = field(default_factory=list)
    invalid: list[str] = field(default_factory=list)
    lines: int = 0
    private_flagged: list[str] = field(default_factory=list)


def parse_ranges(text: str, provider: str = "custom", max_cidrs: int = MAX_CIDRS) -> dict[str, Parsed]:
    """Parse one or several provider-tagged range lists out of plain text.

    Accepted per line: a bare CIDR or IP (belongs to the current provider; a 'provider: x' line switches the section
    for what follows), 'name: cidr' / 'name cidr' / 'name,cidr' (tags that line AND switches the section), comments
    (# ; //), blank lines, CRLF. Single IPs become /32 (v4) or /128 (v6). A provider only switches on a line whose
    range part is VALID, so prose or garbage can never redirect the ranges that follow into a junk provider.
    Invalid lines are counted and returned, never silently dropped. Private/reserved ranges are accepted but flagged.
    """
    out: dict[str, Parsed] = {}
    cur = norm_provider(provider)

    def bucket(p: str) -> Parsed:
        return out.setdefault(p, Parsed(provider=p))

    for raw in str(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.strip()
        if not line or line.startswith(("#", ";")) or line.startswith("//"):
            continue
        m = _SECTION.match(line)
        if m:                                   # 'provider: arvancloud' switches the section
            cur = norm_provider(m.group(1))
            continue
        net = None
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            tm = _TAGGED.match(line)
            if tm:
                try:
                    net = ipaddress.ip_network(tm.group(2).strip(), strict=False)
                except ValueError:
                    net = None
                if net is not None:
                    cur = norm_provider(tm.group(1))
        b = bucket(cur)
        if len(b.cidrs) >= max_cidrs:
            raise ValueError(f"too many ranges (the limit is {max_cidrs} per provider list)")
        b.lines += 1
        if net is None:
            b.invalid.append(line[:120])
            continue
        b.cidrs.append(str(net))
        if net.is_private or net.is_loopback or net.is_link_local or net.is_reserved or net.is_multicast:
            b.private_flagged.append(str(net))
    return out


def snapshot_from_text(provider: str, text: str, source: str = "manual", url: str = "", fetched_at: str = "",
                       max_cidrs: int = MAX_CIDRS) -> tuple[dict, list[str]]:
    """Parse a whole list into one storable snapshot dict (provenance + content hash).
    -> (snapshot, invalid_lines); raises ValueError when nothing valid was parsed (the caller keeps the old snapshot)."""
    key = norm_provider(provider)
    parsed = parse_ranges(text, key, max_cidrs)
    p = parsed.get(key) or Parsed(provider=key)
    if not p.cidrs:
        why = f"no valid CIDRs or IPs found for '{key}'"
        if p.invalid:
            why += f"; {len(p.invalid)} invalid line(s), first: {p.invalid[0]}"
        raise ValueError(why)
    snap = {"provider": key, "source": source, "url": url, "fetched_at": fetched_at,
            "lines": p.lines, "valid": len(p.cidrs), "invalid": len(p.invalid),
            "sha256": hashlib.sha256(str(text or "").encode()).hexdigest(),
            "cidrs": p.cidrs, "private_flagged": p.private_flagged}
    return snap, p.invalid


def snapshots_from_text(text: str, source: str = "manual", url: str = "", fetched_at: str = "",
                        max_cidrs: int = MAX_CIDRS, provider: str = "custom") -> dict[str, dict]:
    """Parse a whole (possibly provider-tagged) document into one snapshot per provider; untagged lines belong to
    `provider` (what a fetch downloads for a named provider). Raises ValueError when nothing valid was parsed."""
    import datetime as _dt
    fa = fetched_at or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    parsed = parse_ranges(text, provider, max_cidrs)
    out: dict[str, dict] = {}
    for p in parsed.values():
        if not p.cidrs:
            continue
        out[p.provider] = {"provider": p.provider, "source": source, "url": url, "fetched_at": fa,
                           "lines": p.lines, "valid": len(p.cidrs), "invalid": len(p.invalid),
                           "sha256": hashlib.sha256(str(text or "").encode()).hexdigest(),
                           "cidrs": p.cidrs, "private_flagged": p.private_flagged}
    if not out:
        first = next((p.invalid[0] for p in parsed.values() if p.invalid), "")
        raise ValueError("no valid CIDRs or IPs found" + (f"; first invalid line: {first}" if first else ""))
    return out


def snapshot_age_days(snap: dict, now: str = "") -> int | None:
    """Whole days since fetched_at (None when unknown)."""
    fa = str(snap.get("fetched_at") or "")
    if not fa:
        return None
    try:
        import datetime as _dt
        t = _dt.datetime.strptime(fa[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc)
        n = _dt.datetime.strptime((now or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc)
        return max(0, (n - t).days)
    except ValueError:
        return None


def is_stale(snap: dict, now: str = "") -> bool:
    age = snapshot_age_days(snap, now)
    return age is not None and age >= STALE_AFTER_DAYS


def merge_snapshots(a: dict | None, b: dict | None) -> dict:
    """Union of two snapshots of one provider (a URL list and pasted lines can coexist): provenance kept, ranges deduplicated."""
    if not a:
        return dict(b or {})
    if not b:
        return dict(a)
    cidrs = list(dict.fromkeys(list(a.get("cidrs") or []) + list(b.get("cidrs") or [])))
    if len(cidrs) > MAX_CIDRS:
        raise ValueError(f"too many ranges after merging (the limit is {MAX_CIDRS})")
    return {"provider": a.get("provider"), "source": "+".join(x for x in (a.get("source"), b.get("source")) if x) or "manual",
            "url": a.get("url") or b.get("url") or "", "fetched_at": max(str(a.get("fetched_at") or ""), str(b.get("fetched_at") or "")),
            "lines": (a.get("lines") or 0) + (b.get("lines") or 0), "valid": len(cidrs),
            "invalid": (a.get("invalid") or 0) + (b.get("invalid") or 0),
            "sha256": a.get("sha256") or b.get("sha256") or "", "cidrs": cidrs,
            "private_flagged": list(dict.fromkeys(list(a.get("private_flagged") or []) + list(b.get("private_flagged") or [])))}


class Matcher:
    """Fast containment test over published lists: sorted per-IP-version (start, network, provider) + bisect.

    An address inside ranges of SEVERAL providers returns every match: attribution is never guessed. The walk down
    from the bisect point is bounded by the largest range's span (a containing network must start at or after
    ip - span + 1), so lookups stay O(log n) for the normal case and correct for nested/overlapping ranges.
    """

    def __init__(self, snapshots: list[dict]):
        self._by_ver: dict[int, list] = {4: [], 6: []}
        self._starts: dict[int, list] = {4: [], 6: []}
        self._max_span: dict[int, int] = {4: 0, 6: 0}
        self.sources: dict[str, dict] = {}
        for snap in snapshots or []:
            prov = str(snap.get("provider") or "custom")
            self.sources[prov] = snap
            for c in snap.get("cidrs") or []:
                try:
                    net = ipaddress.ip_network(str(c), strict=False)
                except ValueError:
                    continue
                span = int(net.broadcast_address) - int(net.network_address) + 1
                self._max_span[net.version] = max(self._max_span[net.version], span)
                self._by_ver[net.version].append((int(net.network_address), net, prov))
        for v in self._by_ver:
            self._by_ver[v].sort(key=lambda t: (t[0], t[1].prefixlen))
            self._starts[v] = [t[0] for t in self._by_ver[v]]

    @property
    def providers(self) -> list[str]:
        return sorted(self.sources)

    def match(self, addr: str) -> list[tuple[str, str]]:
        """-> [(provider, cidr), ...] for every published range containing addr (empty when none)."""
        try:
            ip = ipaddress.ip_address(str(addr).strip().strip("[]"))
        except ValueError:
            return []
        nets, starts = self._by_ver[ip.version], self._starts[ip.version]
        if not nets:
            return []
        ival = int(ip)
        i = bisect.bisect_right(starts, ival) - 1
        floor = ival - self._max_span[ip.version] + 1
        out = []
        while i >= 0 and starts[i] >= floor:
            start, net, prov = nets[i]
            if ival <= int(net.broadcast_address):
                out.append((prov, str(net)))
            i -= 1
        return sorted(set(out))


def resolve_host(host: str, port: int = 0) -> tuple[list[str], str]:
    """Resolve a hostname to every address (v4 and v6, deduplicated, stable order). An IP literal resolves to itself.
    -> (addresses, error) with error '' on success: resolution failure is reported, never guessed."""
    h = str(host).strip().strip("[]")
    try:
        ipaddress.ip_address(h)
        return [h], ""
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, port, type=socket.SOCK_STREAM)
    except OSError as e:
        return [], f"DNS resolution of {host} failed: {e}"
    seen, out = set(), []
    for _fam, _typ, _proto, _canon, sockaddr in infos:
        a = sockaddr[0]
        if a not in seen:
            seen.add(a)
            out.append(a)
    return out, ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None       # redirects must be inspected (cross-host refusal) before they are followed


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch_ranges(url: str, allow_http: bool = False, timeout: float = FETCH_TIMEOUT) -> str:
    """GET a published range list (runs only on explicit user action): https by default (http needs allow_http,
    or is a loopback address for testing, same rule as the connectors), 1 MiB size cap, same-host redirects only,
    no credentials, retries with backoff, plain text back."""
    u0 = urllib.parse.urlsplit(str(url))
    loopback = u0.hostname in ("127.0.0.1", "localhost", "::1")
    schemes = ("http", "https") if (allow_http or loopback) else ("https",)
    if not str(url).startswith(tuple(s + "://" for s in schemes)):
        raise ValueError(f"range-list URLs must be {' or '.join(schemes)}"
                         + ("" if allow_http or loopback else " (plain http is allowed only for loopback/testing)"))
    cur = str(url)
    for _hop in range(4):
        parsed = urllib.parse.urlsplit(cur)
        if parsed.scheme not in schemes:
            raise ValueError(f"refused to follow a redirect to a non-{'/'.join(schemes)} URL: {cur[:120]}")
        req = urllib.request.Request(cur, headers={"Accept": "text/plain,*/*",
                                                   "User-Agent": "Mozilla/5.0 (compatible; pqc-atlas-readonly)"}, method="GET")
        for attempt in range(1, FETCH_TRIES + 1):
            try:
                with _OPENER.open(req, timeout=timeout) as r:
                    data = r.read(MAX_FETCH_BYTES + 1)
                    if len(data) > MAX_FETCH_BYTES:
                        raise ValueError(f"range list larger than {MAX_FETCH_BYTES} bytes; refusing to parse it")
                    return data.decode("utf-8", "replace")
            except ValueError:
                raise
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 303, 307, 308):              # the no-redirect opener surfaces it here
                    loc = e.headers.get("Location") or ""
                    nxt = urllib.parse.urljoin(cur, loc)
                    if urllib.parse.urlsplit(nxt).netloc != urllib.parse.urlsplit(cur).netloc:
                        raise ValueError(f"refused to follow a cross-host redirect to {nxt[:120]}")
                    cur = nxt
                    break                                           # follow the (same-host) redirect
                if e.code in (429, 500, 502, 503, 504) and attempt < FETCH_TRIES:
                    time.sleep(min(10.0, 1.0 * 2 ** (attempt - 1)))  # rate limit or a server hiccup: safe to retry a GET
                    continue
                raise ValueError(f"HTTP {e.code} fetching the range list: {e.reason}") from None
            except (urllib.error.URLError, OSError, TimeoutError) as e:
                if attempt < FETCH_TRIES:
                    time.sleep(min(10.0, 1.0 * 2 ** (attempt - 1)))
                    continue
                raise ValueError(f"could not fetch the range list: {getattr(e, 'reason', e)}") from None
    raise ValueError("too many redirects fetching the range list")
