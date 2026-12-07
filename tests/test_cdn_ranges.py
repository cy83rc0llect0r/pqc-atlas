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


# ---------------------------------------------------------------- attribution during a scan (grouped, deterministic, honest)
def _tls_server_all_interfaces(env):
    c = env["certs"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(c["rsa2048"]), str(c["rsa2048_key"]))
    s = socket.socket()
    s.bind(("0.0.0.0", 0))                                       # accepts connections to any local address (127.x)
    s.listen(64)
    s.settimeout(0.2)
    port = s.getsockname()[1]
    stop = threading.Event()

    def run():
        while not stop.is_set():
            try:
                conn, _ = s.accept()
            except (socket.timeout, OSError):
                continue
            try:
                conn.settimeout(3)
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except Exception:  # noqa: BLE001  raw ClientHello probes may not complete a full handshake
                pass
    threading.Thread(target=run, daemon=True).start()
    return {"stop": stop, "close": s, "port": port}


def test_scan_groups_one_finding_per_provider_and_is_deterministic(tmp_path, env):
    """100 targets, 50 of them inside the provider's published range and answered: exactly ONE attribution finding,
    all 50 endpoints listed, deterministic across runs, unaffected by an unrelated extra target."""
    srv = _tls_server_all_interfaces(env)
    port = srv["port"]
    try:
        inside = [f"127.1.0.{i}" for i in range(1, 51)]           # inside the published range, on the open port
        outside = [f"127.2.0.{i}" for i in range(1, 51)]           # scanned on a closed port: nothing answered
        targets = {"network": [{"hosts": inside, "ports": [port], "protocol": "tls"},
                              {"hosts": outside, "ports": [port + 1], "protocol": "tls"}]}
        ranges = [{"provider": "testcdn", "cidrs": ["127.1.0.0/24"], "source": "manual", "fetched_at": "2026-12-01T00:00:00Z"}]
        auth = {"active_scan": True, "authorized_by": "T", "allowed_hosts": inside + outside, "allowed_ports": [port, port + 1]}
        run = _scan(tmp_path, targets, auth, ranges)
        cdn = [f for f in run.findings.values() if f.algorithm == "CDN-EDGE"]
        assert len(cdn) == 1                                       # ONE finding per provider per run, not 50
        f = cdn[0]
        assert f.title.startswith("50 of 100 scanned endpoints")
        assert sorted(f.attrs["endpoints"]) == sorted(f"{h}:{port}" for h in inside)     # every endpoint listed
        assert f.attrs["matched_cidrs"] == ["127.1.0.0/24"]
        assert f.priority["track"] == "informational" and f.priority["tier"] == "P4"    # informational, not a vulnerability
        assert any("published IP ranges" in r for r in f.priority["reasons"])            # 'Why it was flagged' is never empty
        assert f.recommendations, "the Recommended section must never be empty"
        assert any("origin" in l for e in f.evidence for l in e.limitations)
        # endpoints behind the CDN are never reported as fully assessed: the coverage record states the edge/origin split
        recs = [c for c in run.coverage if c["method"] == "net.tls_handshake" and c["result"] == "partial" and "testcdn edge" in c.get("reason", "")]
        assert len(recs) == 50
        ep = next(a for a in run.assets.values() if a.name == f"127.1.0.1:{port}")
        assert ep.identifiers["cdn_providers"] == ["testcdn"]
        assert ep.identifiers["cdn_matches"] == ["testcdn:127.1.0.0/24"]
        assert status_of(run, f"127.1.0.1:{port}", "network_endpoint") == "partially_assessed"
        assert status_of(run, f"127.2.0.1:{port + 1}", "network_endpoint") != "assessed"
        # determinism: the same scan again gives the same finding id, and an unrelated extra target does not change it
        extra_targets = {"network": targets["network"] + [{"hosts": ["127.3.0.9"], "ports": [port + 2], "protocol": "tls"}]}
        run2 = _scan(tmp_path, extra_targets,
                     {**auth, "allowed_hosts": inside + outside + ["127.3.0.9"], "allowed_ports": [port, port + 1, port + 2]}, ranges)
        assert [x.id for x in run2.findings.values() if x.algorithm == "CDN-EDGE"] == [f.id]
    finally:
        srv["stop"].set()
        srv["close"].close()


def test_scan_mixed_attribution_never_picks_one_provider_silently(tmp_path, monkeypatch):
    """A hostname resolving to addresses in two providers' ranges keeps BOTH; a probe that never got an answer
    produces no grouped finding (nothing was measured); a probe that answered produces one finding per provider."""
    monkeypatch.setattr(R, "resolve_host", lambda host, port=0: (["203.0.113.10", "192.0.2.10"], ""))
    ranges = [{"provider": "prov-a", "cidrs": ["203.0.113.0/24"], "fetched_at": "2026-12-01T00:00:00Z"},
              {"provider": "prov-b", "cidrs": ["192.0.2.0/24"], "fetched_at": "2026-12-01T00:00:00Z"}]
    targets = {"network": [{"hosts": ["multi.example.org"], "ports": [9], "protocol": "tls"}]}
    auth = {"active_scan": True, "authorized_by": "T", "allowed_hosts": ["multi.example.org"], "allowed_ports": [9]}
    run = _scan(tmp_path, targets, auth, ranges)
    ep = next(a for a in run.assets.values() if a.type == "network_endpoint")
    assert ep.identifiers["cdn_providers"] == ["prov-a", "prov-b"]          # both, never one
    assert not [f for f in run.findings.values() if f.algorithm == "CDN-EDGE"]   # port 9 never answered: no finding
    # now let the endpoint answer: one grouped finding per provider
    from pqc_atlas.collectors import netprobe
    monkeypatch.setattr(netprobe, "probe_tls", lambda ctx, ep, host, port, proto, snis=None: {"versions": {"TLSv1.3": True}, "groups_supported": [], "negotiated": None,
                                                                                             "tls12": None, "suites12": [], "suites13": [], "certs": [], "cert_source": None,
                                                                                             "errors": [], "probes": 1, "sni_names": [], "sni_certs": [], "sni_capped": None})
    monkeypatch.setattr(netprobe, "tls_observations", lambda ctx, ep, R_, loc: None)
    run2 = _scan(tmp_path, targets, auth, ranges)
    got = [f for f in run2.findings.values() if f.algorithm == "CDN-EDGE"]
    assert {f.attrs["provider"] for f in got} == {"prov-a", "prov-b"} and len(got) == 2
    ep2 = next(a for a in run2.assets.values() if a.type == "network_endpoint")
    assert ep2.identifiers["resolved_ips"] == ["203.0.113.10", "192.0.2.10"]


def test_no_ranges_configured_means_no_resolution_and_no_attribution(tmp_path, tls_servers):
    """Default behaviour is untouched: without configured ranges nothing is resolved, no CDN asset or finding appears,
    and a fully probed endpoint stays 'assessed'."""
    port = tls_servers["classical"]
    run = _scan(tmp_path, {"network": [{"hosts": ["127.0.0.1"], "ports": [port], "protocol": "tls"}]},
                {"active_scan": True, "authorized_by": "T", "allowed_hosts": ["127.0.0.1"], "allowed_ports": [port]})
    assert not [f for f in run.findings.values() if f.algorithm == "CDN-EDGE"]
    assert not [a for a in run.assets.values() if a.type == "saas_dependency"]
    ep = next(a for a in run.assets.values() if a.type == "network_endpoint")
    assert "resolved_ips" not in ep.identifiers
    assert status_of(run, f"127.0.0.1:{port}", "network_endpoint") == "assessed"


# ---------------------------------------------------------------- reports and exports (additive)
def test_cdn_table_in_report_and_new_csv_and_sarif_columns(tmp_path, env):
    srv = _tls_server_all_interfaces(env)
    port = srv["port"]
    try:
        ranges = [{"provider": "testcdn", "cidrs": ["127.1.0.0/24"], "source": "manual", "fetched_at": "2026-12-01T00:00:00Z"}]
        run = _scan(tmp_path, {"network": [{"hosts": ["127.1.0.1", "127.1.0.2"], "ports": [port], "protocol": "tls"}]},
                    {"active_scan": True, "authorized_by": "T", "allowed_hosts": ["127.1.0.1", "127.1.0.2"], "allowed_ports": [port]}, ranges)
        from pqc_atlas.reports import exports, render
        from pqc_atlas.reports import core as RC
        rows = RC.cdn_fronted(run)
        assert len(rows) == 1 and rows[0]["provider"] == "testcdn" and len(rows[0]["endpoints"]) == 2
        md = render.markdown(run)
        assert "CDN-fronted endpoints" in md and "testcdn" in md and "not proof of proxying" in md
        assert "CDN-fronted endpoints" in render.html_report(run)                     # the html report embeds the markdown
        csv_lines = exports.inventory_csv(run).splitlines()
        assert csv_lines[0].endswith("cdn_provider,cdn_ranges")                        # new columns appended, existing unchanged
        assert any("testcdn" in ln and "127.1.0.0/24" in ln for ln in csv_lines)
        sarif = json.loads(exports.sarif(run))
        props = [r["properties"] for r in sarif["runs"][0]["results"]]
        assert any(p.get("cdn_provider") == "testcdn" for p in props)
        assert all("priority" in p for p in props)                                    # limitations no longer replace the main properties
        state = json.loads(exports.to_json(run))
        assert any(a.get("identifiers", {}).get("cdn_providers") == ["testcdn"] for a in state["assets"].values())
        assert "quantum-safe" not in exports.inventory_csv(run).lower()               # the wording rule holds in every export
    finally:
        srv["stop"].set()
        srv["close"].close()


# ---------------------------------------------------------------- hub: ranges API, snapshot store, offline use
def test_hub_range_store_paste_url_union_and_delete(tmp_path):
    from pqc_atlas.hub import service as S
    from pqc_atlas.hub.db import Workspace
    ws = Workspace(tmp_path / "w")
    try:
        v = S.cdn_range_view(ws)
        assert v["ranges"] == [] and set(v["presets"]) >= {"cloudflare", "arvancloud", "sotoon"}
        # paste: stored as the manual list, provenance kept (offline snapshot, no fetch happened)
        S.save_cdn_range(ws, R.snapshot_from_text("testcdn", "203.0.113.0/24\nbroken line\n", source="manual",
                                                  fetched_at="2026-12-01T00:00:00Z")[0], "manual")
        snap = S.get_cdn_ranges(ws)["testcdn"]["manual"]
        assert snap["valid"] == 1 and snap["invalid"] == 1 and snap["sha256"]
        # a url list coexists with the manual list: union at match time
        S.save_cdn_range(ws, R.snapshot_from_text("testcdn", "192.0.2.0/24", source="url", url="https://example.com/ips.txt",
                                                  fetched_at="2026-12-02T00:00:00Z")[0], "url")
        m = R.Matcher(S.cdn_ranges_for_scan(ws))
        assert {p for p, _c in m.match("203.0.113.9")} == {"testcdn"} and {p for p, _c in m.match("192.0.2.9")} == {"testcdn"}
        assert S.delete_cdn_range(ws, "testcdn", "url")["left"] == ["testcdn"]
        assert S.get_cdn_ranges(ws)["testcdn"]["manual"]["valid"] == 1
        S.delete_cdn_range(ws, "testcdn")
        assert S.get_cdn_ranges(ws) == {}
    finally:
        ws.close()


def test_hub_fetch_route_uses_explicit_url_and_failed_fetch_keeps_old_snapshot(tmp_path):
    from pqc_atlas.hub import server as SRV
    from pqc_atlas.hub.db import Workspace
    from pqc_atlas.hub.vault import Vault
    calls = []

    class FakeRanges(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def do_GET(self):
            calls.append(self.path)
            b = b"203.0.113.0/24\n198.51.100.0/24\n"
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    class Garbage(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def do_GET(self):
            b = b"one\ntwo\nthree\n"                                 # no valid range at all
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    srv, url = serve(FakeRanges)
    srv2, url2 = serve(Garbage)
    ws = Workspace(tmp_path / "w")
    app = SRV.App(ws, Vault(ws), "TOK")
    try:
        r = app.post("/api/cdn-ranges/fetch", {"provider": "testcdn", "url": url}, None, {})
        assert r["ok"] and r["snapshot"]["valid"] == 2 and r["snapshot"]["source"] == "url"
        assert calls == ["/"]
        v = app.get("/api/cdn-ranges", {})
        assert [s["provider"] for s in v["ranges"]] == ["testcdn"]
        assert v["ranges"][0]["list_kind"] == "url" and v["ranges"][0]["age_days"] is not None   # snapshot age is shown
        with pytest.raises(SRV.ApiError, match="previous snapshot was kept"):                    # all-invalid: 400, old kept
            app.post("/api/cdn-ranges/fetch", {"provider": "testcdn", "url": url2}, None, {})
        assert app.get("/api/cdn-ranges", {})["ranges"][0]["valid"] == 2
        r = app.post("/api/cdn-ranges/paste", {"provider": "testcdn", "text": "192.0.2.0/24\nnope\n"}, None, {})
        assert r["ok"] and r["snapshot"]["valid"] == 1 and r["invalid_count"] == 1
        assert r["snapshot"]["fetched_at"]                            # a manual snapshot also carries a timestamp
        app.delete("/api/cdn-ranges/testcdn/manual")
        assert app.get("/api/cdn-ranges", {})["ranges"][0]["list_kind"] == "url"
        app.delete("/api/cdn-ranges/testcdn")
        assert app.get("/api/cdn-ranges", {})["ranges"] == []
    finally:
        ws.close()
        srv.shutdown()
        srv2.shutdown()


def test_active_scan_injects_stored_ranges_assets_filter_and_printable_table(tmp_path, tls_servers):
    """The stored snapshots flow into a hub active scan (nothing is fetched at scan time), the endpoint keeps the
    attribution, the Assets list can filter by provider, and the printable report has the CDN table."""
    from pqc_atlas.hub import jobs as J, printable as P, service as S
    from pqc_atlas.hub.db import Workspace
    port = tls_servers["classical"]
    ws = Workspace(tmp_path / "w")
    try:
        S.save_cdn_range(ws, R.snapshot_from_text("loopcdn", "127.0.0.0/8", source="manual",
                                                  fetched_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))[0], "manual")
        J.active_scan(ws, "TICKET-CDN", ["127.0.0.1"], [], [port], rate=10, label="cdn attribution test")
        ep = ws.one("SELECT * FROM assets WHERE name=?", (f"127.0.0.1:{port}",))
        ident = json.loads(ep["core_json"])["identifiers"]
        assert ident.get("cdn_providers") == ["loopcdn"]                        # attribution recorded on the endpoint
        assert S.list_assets(ws, cdn="loopcdn", children=True)["total"] == 1  # provider filter finds it
        assert S.list_assets(ws, cdn="other-cdn", children=True)["total"] == 0
        assert S.list_assets(ws, cdn="loopcdn", children=True)["items"][0]["cdn"] == ["loopcdn"]  # badge data travels
        f = ws.one("SELECT core_json FROM findings WHERE algorithm='CDN-EDGE'")
        assert f and f"127.0.0.1:{port}" in f["core_json"]                     # the grouped finding is in the workspace
        html = P.html_report(ws)
        assert "CDN-fronted endpoints" in html and "loopcdn" in html           # the printable report has the table
        rec = next(json.loads(r["rec_json"]) for r in ws.q("SELECT rec_json FROM coverage_records WHERE asset_id=?", (ep["id"],))
                   if json.loads(r["rec_json"])["method"] == "net.tls_handshake")
        assert rec["result"] == "partial" and "origin is not assessed" in rec["reason"]
        assert "quantum-safe" not in html.lower()
    finally:
        ws.close()


def test_attribution_anchor_is_not_inventory_but_its_finding_stays(tmp_path, tls_servers):
    """The cdn-edge:<provider> asset is a grouping anchor for the ONE-per-provider finding, not inventory:
    Assets, Coverage and Overview never list it; Findings still groups under it. A CDN is a 'cdn' type
    (CDN / edge provider), never a SaaS platform, and pre-cdn-type anchors are migrated away."""
    from pqc_atlas.hub import jobs as J, service as S
    from pqc_atlas.hub.db import Workspace
    port = tls_servers["classical"]
    ws = Workspace(tmp_path / "w")
    try:
        # a legacy anchor from before the type fix: saas-typed, with an open attribution finding on it
        ws.x("INSERT INTO assets(id,type,name,core_type,core_json,attrs_json,first_seen,last_seen,cov_status,archived) VALUES('saas-legacy1','saas_platform','cdn-edge:loopcdn','saas_dependency','{\"identifiers\":{}}','{}','t','t','assessed',0)")
        ws.x("INSERT INTO findings(id,asset_id,priority,track,algorithm,usage_state,evidence_quality,confidence,title,location,core_json,row_json,status,first_seen,last_seen) VALUES('f-legacy','saas-legacy1','P4','informational','CDN-EDGE','observed_in_use','inferred','low','legacy attribution','cdn-edge:loopcdn','{}','{}','open','t','t')")
        S.save_cdn_range(ws, R.snapshot_from_text("loopcdn", "127.0.0.0/8", source="manual",
                                                  fetched_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))[0], "manual")
        J.active_scan(ws, "TICKET-CDN", ["127.0.0.1"], [], [port], rate=10, label="anchor visibility")
        names = [i["name"] for i in S.list_assets(ws, children=True)["items"]]
        assert f"127.0.0.1:{port}" in names
        assert not [n for n in names if n.startswith("cdn-edge:")], "grouping anchors must not appear in Assets"
        assert not [a["name"] for a in S.coverage_view(ws)["assets"] if a["name"].startswith("cdn-edge:")]
        d = S.dashboard(ws)
        assert not [t for t in d["asset_types"] if t["type"] in ("saas_platform", "saas_dependency")]
        # the grouped finding still exists, grouped under the (hidden) anchor, typed 'cdn' (not SaaS)
        f = ws.one("SELECT asset_id, core_json FROM findings WHERE algorithm='CDN-EDGE' AND status IN ('open','triaged','in_progress')")
        assert f and f["asset_id"].startswith("cdn-")
        assert S.list_findings(ws)["total"] >= 1
        # the legacy anchor was archived and its finding resolved: no duplicate attribution
        assert ws.one("SELECT archived FROM assets WHERE id='saas-legacy1'")["archived"] == 1
        assert ws.one("SELECT status FROM findings WHERE id='f-legacy'")["status"] == "resolved"
    finally:
        ws.close()
