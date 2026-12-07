"""CDN range attribution: parser, matcher, fetch safety, grouped finding, hub API, offline snapshot behaviour.

No real network calls and no real provider lists: fetching is tested against a local fake server, ranges use
RFC 5737 / RFC 1918 / loopback space only, and hostnames use RFC 2606 names."""
import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pqc_atlas import cdnranges as R
from pqc_atlas.engine import run_scan
from pqc_atlas.scope import scope_from_dict


def serve(handler):
    s = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"http://127.0.0.1:{s.server_address[1]}"


def _scan(tmp_path, targets: dict, auth: dict, ranges=None, workers=8):
    d = {"run": {"name": "cdn-test", "workers": workers, "timeout_seconds": 2},
         "authorization": auth, "targets": targets}
    if ranges:
        d["cdn_ranges"] = ranges
    return run_scan(scope_from_dict(d, base=tmp_path), audit_path=str(tmp_path / "audit.jsonl"), collectors=["network"])


def status_of(run, name, type_=None):
    for a in run.assets.values():
        if a.name == name and (type_ is None or a.type == type_):
            return run.statuses[a.id]["status"]
    raise KeyError(name)


# ---------------------------------------------------------------- parser
def test_parse_ranges_comments_blank_crlf_sections_ipv6_single_ips_and_invalid():
    p = R.parse_ranges("# heading\r\ncloudflare: 203.0.113.0/24\r\n\r\n; comment\n// comment\n"
                       "sotoon 192.0.2.7\nprovider: arvancloud\n2001:db8::1\nnot a range!!\n10.0.0.0/8\n", "custom")
    assert set(p) == {"cloudflare", "sotoon", "arvancloud"}
    assert p["cloudflare"].cidrs == ["203.0.113.0/24"]
    assert p["sotoon"].cidrs == ["192.0.2.7/32"]                       # a single IP becomes its own /32
    assert p["arvancloud"].cidrs == ["2001:db8::1/128", "10.0.0.0/8"]  # a section switch moves the rest
    assert p["arvancloud"].invalid == ["not a range!!"]                # invalid lines are counted, never dropped
    assert "10.0.0.0/8" in p["arvancloud"].private_flagged            # private/reserved accepted but flagged
    # prose cannot redirect the ranges that follow into a junk provider
    p2 = R.parse_ranges("totally not a range at all\n203.0.113.0/24\n", "cloudflare")
    assert p2["cloudflare"].cidrs == ["203.0.113.0/24"] and len(p2["cloudflare"].invalid) == 1


def test_parse_ranges_oversize_list_is_rejected():
    text = "\n".join(f"203.0.113.{i}/32" for i in range(10))
    with pytest.raises(ValueError, match="too many ranges"):
        R.parse_ranges(text, "custom", max_cidrs=5)


def test_snapshot_provenance_hash_and_empty_rejection():
    snap, invalid = R.snapshot_from_text("cloudflare", "203.0.113.0/24\n198.51.100.0/24\n", source="manual", fetched_at="2026-12-07T10:00:00Z")
    assert snap["provider"] == "cloudflare" and snap["valid"] == 2 and snap["lines"] == 2 and snap["invalid"] == 0
    assert snap["sha256"] and R.snapshot_age_days(snap, "2026-12-09T10:00:00Z") == 2
    with pytest.raises(ValueError, match="no valid"):
        R.snapshot_from_text("sotoon", "garbage\n# only comments\n")
    sn = R.snapshots_from_text("a: 203.0.113.0/24\nprovider: b\n192.0.2.0/24\n", source="manual")
    assert sorted(sn) == ["a", "b"]                                     # one snapshot per provider in one document


def test_stale_after_30_days_and_merge_union():
    snap = R.snapshot_from_text("cf", "203.0.113.0/24", fetched_at="2026-11-01T00:00:00Z")[0]
    assert R.is_stale(snap) and R.snapshot_age_days(snap) >= 30
    fresh = R.snapshot_from_text("cf", "203.0.113.0/24", fetched_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))[0]
    assert not R.is_stale(fresh)
    merged = R.merge_snapshots({"provider": "cf", "cidrs": ["203.0.113.0/24"], "source": "url", "fetched_at": "2026-12-01T00:00:00Z", "lines": 1},
                               {"provider": "cf", "cidrs": ["203.0.113.0/24", "192.0.2.0/24"], "source": "manual", "fetched_at": "", "lines": 2})
    assert merged["cidrs"] == ["203.0.113.0/24", "192.0.2.0/24"] and merged["source"] == "url+manual"


def test_default_presets_are_the_official_published_lists():
    assert R.PRESET_URLS["cloudflare"] == ["https://www.cloudflare.com/ips-v4/", "https://www.cloudflare.com/ips-v6/"]   # v4 AND v6, unioned
    assert R.PRESET_URLS["arvancloud"] == "https://www.arvancloud.ir/en/ips.txt"
    assert R.PRESET_URLS["sotoon"] == "https://edge.sotoon.ir/ip-list.txt"
    assert R.preset_urls("cloudflare") == R.PRESET_URLS["cloudflare"] and R.preset_urls("unknown") == []


# ---------------------------------------------------------------- matching
def test_matcher_v4_v6_boundaries_overlap_and_multi_provider():
    m = R.Matcher([{"provider": "a", "cidrs": ["203.0.113.0/24"]},
                   {"provider": "b", "cidrs": ["203.0.113.128/25"]},
                   {"provider": "c", "cidrs": ["2001:db8::/32"]}])
    assert m.match("203.0.113.0") == [("a", "203.0.113.0/24")]                                # first address of the range
    assert m.match("203.0.113.127") == [("a", "203.0.113.0/24")]                             # last address only /24 covers
    assert m.match("203.0.113.255") == [("a", "203.0.113.0/24"), ("b", "203.0.113.128/25")]  # both ranges cover it: both reported
    assert m.match("203.0.113.200") == [("a", "203.0.113.0/24"), ("b", "203.0.113.128/25")]   # overlap: BOTH providers, never one
    assert m.match("203.0.114.1") == [] and m.match("198.51.100.1") == []                    # outside
    assert m.match("2001:db8::ffff") == [("c", "2001:db8::/32")] and m.match("2001:db9::1") == []
    assert m.providers == ["a", "b", "c"]


def test_matcher_stays_fast_for_many_lookups():
    big = R.Matcher([{"provider": "x", "cidrs": [f"203.0.{i}.0/25" for i in range(255)] + [f"198.51.{i}.0/26" for i in range(255)]}])
    hits = 0
    t0 = time.monotonic()
    for i in range(100_000):
        if big.match(f"203.0.{i % 255}.{i % 128}"):
            hits += 1
    assert hits == 100_000 and time.monotonic() - t0 < 30, "100k lookups must stay fast (bisect + bounded window)"


# ---------------------------------------------------------------- fetch safety
def test_fetch_rejects_non_https_and_cross_host_redirects():
    with pytest.raises(ValueError, match="https"):
        R.fetch_ranges("http://example.com/ips.txt")            # plain http is refused by default (loopback only is exempt)

    class Redirect(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def do_GET(self):
            self.send_response(302); self.send_header("Location", "https://elsewhere.example/ips.txt"); self.end_headers()
    srv, url = serve(Redirect)
    with pytest.raises(ValueError, match="cross-host"):
        R.fetch_ranges(url)                                     # a loopback http list that redirects to another host is refused
    srv.shutdown()


def test_fetch_local_list_size_cap_and_retries():
    class TooBig(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def do_GET(self):
            b = b"203.0.113.0/24\n" * 200_000                     # > 1 MiB: refused, not parsed
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv, url = serve(TooBig)
    with pytest.raises(ValueError, match="larger than"):
        R.fetch_ranges(url)
    srv.shutdown()
    calls = {"n": 0}

    class Flaky(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def do_GET(self):
            calls["n"] += 1
            if calls["n"] < 3:
                self.send_response(503); self.end_headers(); return       # a hiccup: the fetcher must retry with backoff
            b = b"203.0.113.0/24\n192.0.2.1\n"
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv2, url2 = serve(Flaky)
    text = R.fetch_ranges(url2)
    assert "203.0.113.0/24" in text and calls["n"] == 3
    srv2.shutdown()


