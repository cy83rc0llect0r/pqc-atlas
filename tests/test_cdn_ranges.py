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


def test_scan_groups_attribution_on_one_cdn_row_and_endpoints_stay_assessed(tmp_path, env):
    """100 targets, 50 of them inside the provider's published range and answered: ONE 'cdn-edge:<provider>' asset row
    listing all 50 endpoints (no finding, no per-endpoint attribution findings), and the endpoints themselves keep
    their normal coverage - a fully probed CDN-fronted endpoint stays 'assessed', with the edge/origin note."""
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
        # NO attribution finding at all (the old design emitted one; the redesign keeps it as an asset row)
        assert not [f for f in run.findings.values() if f.algorithm == "CDN-EDGE"]
        # ONE 'cdn-edge:<provider>' asset, whose context lists every endpoint and its matched range
        anchor = next((a for a in run.assets.values() if a.name == "cdn-edge:testcdn"), None)
        assert anchor is not None and anchor.type == "cdn"
        attrib = anchor.context["cdn_attribution"]
        assert len(attrib["endpoints"]) == 50 and attrib["endpoints"][0]["cidrs"] == ["127.1.0.0/24"]
        assert attrib["matched_cidrs"] == ["127.1.0.0/24"] and attrib["scanned"] == 100
        assert "describe the testcdn edge" in attrib["note"] and "not proof of proxying" in attrib["note"]
        # endpoints: attribution recorded, coverage SUCCESS with the edge note, status stays assessed
        ep = next(a for a in run.assets.values() if a.name == f"127.1.0.1:{port}")
        assert ep.identifiers["cdn_providers"] == ["testcdn"]
        assert ep.identifiers["cdn_matches"] == ["testcdn:127.1.0.0/24"]
        rec = next(c for c in run.coverage if c["asset_id"] == ep.id and c["method"] == "net.tls_handshake")
        assert rec["result"] == "success" and "testcdn edge" in rec["reason"] and "not the origin" in rec["reason"]
        assert status_of(run, f"127.1.0.1:{port}", "network_endpoint") == "assessed"
        assert status_of(run, f"127.2.0.1:{port + 1}", "network_endpoint") != "assessed"
        # a second identical run reuses the same anchor asset id (stable, no duplicates)
        run2 = _scan(tmp_path, targets, auth, ranges)
        anchor2 = next(a for a in run2.assets.values() if a.name == "cdn-edge:testcdn")
        assert anchor2.id == anchor.id
    finally:
        srv["stop"].set()
        srv["close"].close()


def test_scan_mixed_attribution_never_picks_one_provider_silently(tmp_path, monkeypatch):
    """A hostname resolving to addresses in two providers' ranges keeps BOTH providers on the endpoint; a probe that
    never answered is not attributed to any anchor (nothing was measured); an answered one is attributed to both."""
    monkeypatch.setattr(R, "resolve_host", lambda host, port=0: (["203.0.113.10", "192.0.2.10"], ""))
    ranges = [{"provider": "prov-a", "cidrs": ["203.0.113.0/24"], "fetched_at": "2026-12-01T00:00:00Z"},
              {"provider": "prov-b", "cidrs": ["192.0.2.0/24"], "fetched_at": "2026-12-01T00:00:00Z"}]
    targets = {"network": [{"hosts": ["multi.example.org"], "ports": [9], "protocol": "tls"}]}
    auth = {"active_scan": True, "authorized_by": "T", "allowed_hosts": ["multi.example.org"], "allowed_ports": [9]}
    run = _scan(tmp_path, targets, auth, ranges)
    ep = next(a for a in run.assets.values() if a.type == "network_endpoint")
    assert ep.identifiers["cdn_providers"] == ["prov-a", "prov-b"]          # both, never one
    assert not [a for a in run.assets.values() if a.name.startswith("cdn-edge:")]   # port 9 never answered: no attribution rows
    # now let the endpoint answer: an anchor asset per provider, both listing this endpoint
    from pqc_atlas.collectors import netprobe
    monkeypatch.setattr(netprobe, "probe_tls", lambda ctx, ep, host, port, proto, snis=None: {"versions": {"TLSv1.3": True}, "groups_supported": [], "negotiated": None,
                                                                                             "tls12": None, "suites12": [], "suites13": [], "certs": [], "cert_source": None,
                                                                                             "errors": [], "probes": 1, "sni_names": [], "sni_certs": [], "sni_capped": None})
    monkeypatch.setattr(netprobe, "tls_observations", lambda ctx, ep, R_, loc: None)
    run2 = _scan(tmp_path, targets, auth, ranges)
    anchors = {a.name: a for a in run2.assets.values() if a.name.startswith("cdn-edge:")}
    assert sorted(anchors) == ["cdn-edge:prov-a", "cdn-edge:prov-b"]
    assert all(anchors[n].context["cdn_attribution"]["endpoints"][0]["endpoint"] == "multi.example.org:9" for n in anchors)
    ep2 = next(a for a in run2.assets.values() if a.type == "network_endpoint")
    assert ep2.identifiers["resolved_ips"] == ["203.0.113.10", "192.0.2.10"]


def test_no_ranges_configured_means_no_resolution_and_no_attribution(tmp_path, tls_servers):
    """Without ranges nothing is resolved and no CDN asset appears; a fully probed endpoint stays 'assessed'."""
    port = tls_servers["classical"]
    run = _scan(tmp_path, {"network": [{"hosts": ["127.0.0.1"], "ports": [port], "protocol": "tls"}]},
                {"active_scan": True, "authorized_by": "T", "allowed_hosts": ["127.0.0.1"], "allowed_ports": [port]})
    assert not [a for a in run.assets.values() if a.name.startswith("cdn-edge:")]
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
        assert "CDN-fronted endpoints" in md and "testcdn" in md and "not the origin" in md
        assert "not proof of proxying" not in md                                          # the note text is gone
        assert "[behind" not in md                                                        # report rows stay clean; the badge lives in the drawer
        assert "CDN-fronted endpoints" in render.html_report(run)                     # the html report embeds the markdown
        csv_lines = exports.inventory_csv(run).splitlines()
        assert csv_lines[0].endswith("actionability,trust_status,remediation_owner,needs_context")   # newest columns appended last (additive)
        assert "cdn_provider,cdn_ranges" in csv_lines[0]                                 # the CDN columns stay, order unchanged, before the newer additions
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
def test_bundled_defaults_apply_without_any_clicks_and_can_be_switched_off(tmp_path):
    """Issue 'defaults': the three providers' bundled lists are in effect from the first scan with zero clicks;
    removing a default switches that provider's attribution OFF (and stays off), a restore or a paste switches it back."""
    from pqc_atlas import cdnranges
    from pqc_atlas.hub import service as S
    from pqc_atlas.hub.db import Workspace
    ws = Workspace(tmp_path / "w")
    try:
        v = S.cdn_range_view(ws)                                  # nothing was ever fetched or pasted
        assert {s["provider"] for s in v["ranges"]} == {"arvancloud", "cloudflare", "sotoon"}
        assert all(s["bundled_default"] and s["list_kind"] == "bundled" for s in v["ranges"])
        snaps = S.cdn_ranges_for_scan(ws)                         # the defaults reach every scan
        assert {s["provider"] for s in snaps} == {"arvancloud", "cloudflare", "sotoon"}
        m = R.Matcher(snaps)
        assert {p for p, _c in m.match("104.16.132.229")} == {"cloudflare"}    # a real Cloudflare edge address
        assert {p for p, _c in m.match("185.143.232.1")} == {"arvancloud"}
        # switching a default off must stick (it must not come back on the next scan)
        S.delete_cdn_range(ws, "cloudflare", "bundled")
        assert "cloudflare" not in {s["provider"] for s in S.cdn_ranges_for_scan(ws)}
        v = S.cdn_range_view(ws)
        cf = next(s for s in v["ranges"] if s["provider"] == "cloudflare")
        assert cf["off"] is True and cf["bundled_default"]        # still shown (with its date), restorable
        # restoring: back on, no fetch happened
        S._set_cdn_ranges_off(ws, S._cdn_ranges_off(ws) - {"cloudflare"})
        assert "cloudflare" in {s["provider"] for s in S.cdn_ranges_for_scan(ws)}
        # a stored list replaces the default for that provider (others keep their defaults)
        S.save_cdn_range(ws, R.snapshot_from_text("sotoon", "203.0.113.0/24", source="manual",
                                                  fetched_at="2026-12-01T00:00:00Z")[0], "manual")
        m2 = R.Matcher(S.cdn_ranges_for_scan(ws))
        assert {p for p, _c in m2.match("203.0.113.9")} == {"sotoon"}           # the pasted list is in effect
        assert not {p for p, _c in m2.match("178.131.120.31")}                   # the sotoon default no longer applies
        assert {p for p, _c in m2.match("185.143.232.1")} == {"arvancloud"}     # other providers untouched
    finally:
        ws.close()


def test_hub_range_store_paste_url_union_and_delete(tmp_path):
    from pqc_atlas.hub import service as S
    from pqc_atlas.hub.db import Workspace
    ws = Workspace(tmp_path / "w")
    try:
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
        S.delete_cdn_range(ws, "testcdn", "url")
        assert S.get_cdn_ranges(ws)["testcdn"]["manual"]["valid"] == 1
        S.delete_cdn_range(ws, "testcdn")
        assert S.get_cdn_ranges(ws) == {}
    finally:
        ws.close()



def wait_job(app, jid, t=20):
    """POST handlers now return immediately with a job id: wait for the background run to finish."""
    end = time.time() + t
    while time.time() < end:
        j = app.jobs.get(jid)
        if j and j.status not in ("running", "waiting_input"):
            return j
        time.sleep(0.05)
    raise AssertionError(f"job {jid} stuck: {app.jobs.get(jid).view() if app.jobs.get(jid) else 'gone'}")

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
        # the bundled defaults are in effect before anything was fetched; a custom provider is fetched on demand
        v0 = app.get("/api/cdn-ranges", {})
        assert {s["provider"] for s in v0["ranges"]} == {"arvancloud", "cloudflare", "sotoon"}
        assert v0["attribution"] == []
        r = app.post("/api/cdn-ranges/fetch", {"provider": "testcdn", "url": url}, None, {})
        j = wait_job(app, r["job_id"])
        assert j.status == "done" and j.result["snapshot"]["valid"] == 2 and j.result["snapshot"]["source"] == "url"
        assert calls == ["/"]
        v = app.get("/api/cdn-ranges", {})
        assert "testcdn" in [s["provider"] for s in v["ranges"]] and "cloudflare" in [s["provider"] for s in v["ranges"]]
        tc = next(s for s in v["ranges"] if s["provider"] == "testcdn")
        assert tc["list_kind"] == "url" and tc["age_days"] is not None    # snapshot age is shown
        r2 = app.post("/api/cdn-ranges/fetch", {"provider": "testcdn", "url": url2}, None, {})   # all-invalid: failed run, old kept
        j2 = wait_job(app, r2["job_id"])
        assert j2.status == "failed" and "previous snapshot was kept" in (j2.steps[0]["detail"] or "")
        r = app.post("/api/cdn-ranges/paste", {"provider": "testcdn", "text": "192.0.2.0/24\nnope\n"}, None, {})
        assert r["ok"] and r["snapshot"]["valid"] == 1 and r["invalid_count"] == 1
        assert r["snapshot"]["fetched_at"]                            # a manual snapshot also carries a timestamp
        app.delete("/api/cdn-ranges/testcdn/manual")
        v = app.get("/api/cdn-ranges", {})
        assert next(s for s in v["ranges"] if s["provider"] == "testcdn")["list_kind"] == "url"
        # switching a bundled default off, then restoring it (no fetch involved)
        app.delete("/api/cdn-ranges/cloudflare/bundled")
        assert next(s for s in app.get("/api/cdn-ranges", {})["ranges"] if s["provider"] == "cloudflare")["off"] is True
        app.post("/api/cdn-ranges/cloudflare/restore", {}, None, {})
        cfv = next(s for s in app.get("/api/cdn-ranges", {})["ranges"] if s["provider"] == "cloudflare")
        assert cfv.get("off") is not True and cfv["bundled_default"]    # back on, still the default, no fetch happened
    finally:
        ws.close()
        srv.shutdown()
        srv2.shutdown()


def test_active_scan_injects_stored_ranges_assets_filter_and_printable_table(tmp_path, tls_servers):
    """The stored snapshots flow into a hub active scan (nothing is fetched at scan time), the endpoint keeps the
    attribution, the Assets list can filter by provider, findings carry the 'behind X' badge data, and the
    printable report has the CDN table and red badges."""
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
        # findings on the endpoint carry the attribution for the DRAWER payload (no badge in the list itself)
        rows = S.list_findings(ws, limit=2000)["items"]
        assert rows and all(r["cdn"] == ["loopcdn"] for r in rows if r["asset_id"] == ep["id"])
        fd = S.finding_detail(ws, next(r["id"] for r in rows if r["asset_id"] == ep["id"]))
        assert fd["cdn"] == ["loopcdn"]
        # the Findings page CDN entries: one per provider, every endpoint with its asset id (clickable -> its findings)
        assert [a["provider"] for a in S.cdn_fronted_findings(ws)] == ["loopcdn"]
        ep_rows = S.cdn_fronted_findings(ws)[0]["endpoints"]
        assert ep_rows[0]["name"] == f"127.0.0.1:{port}" and ep_rows[0]["asset_id"] == ep["id"]
        assert ep_rows[0]["cidrs"] == ["127.0.0.0/8"]
        # the findings page hides the fronted asset's own group (its findings live under the CDN entry),
        # while an unfiltered list (reports) still shows it
        assert S.list_findings(ws, page_by_group=True, hide_cdn_fronted=True)["total"] == 0
        assert S.list_findings(ws, page_by_group=True, limit=50)["total"] >= 1
        assert S.list_findings(ws, page_by_group=True, asset_id=ep["id"], hide_cdn_fronted=True)["total"] >= 1   # a direct asset filter always works
        # the printable report has the CDN table; findings rows stay clean (no badges, the badge lives in the drawer)
        html = P.html_report(ws)
        assert "CDN-fronted endpoints" in html and "loopcdn" in html
        assert "not proof of proxying" not in html and "class=\"badge b-cdn\"" not in html
        # the endpoint keeps its normal coverage: SUCCESS with the edge note, status stays assessed
        rec = next(json.loads(r["rec_json"]) for r in ws.q("SELECT rec_json FROM coverage_records WHERE asset_id=?", (ep["id"],))
                   if json.loads(r["rec_json"])["method"] == "net.tls_handshake")
        assert rec["result"] == "success" and "loopcdn edge" in rec["reason"] and "not the origin" in rec["reason"]
        assert ep["cov_status"] == "assessed"
        # 'quantum-safe' may appear ONLY inside an explicit disclaimer sentence, never as a verdict
        low = html.lower()
        for mm in __import__("re").finditer("quantum-safe", low):
            ctx = low[max(0, mm.start() - 60):mm.end() + 10]
            assert "no asset is labelled ready or quantum-safe" in ctx or "not evidence" in ctx, f"verdict usage: ...{ctx}..."
    finally:
        ws.close()


def test_attribution_anchor_is_not_inventory_but_its_detail_stays(tmp_path, tls_servers):
    """The cdn-edge:<provider> asset is a grouping anchor, not inventory: Assets, Coverage and Overview never list it;
    its context carries the per-endpoint detail. A CDN is a 'cdn' type (CDN / edge provider), never a SaaS platform,
    and legacy anchors/findings from the old per-provider-finding design are migrated away."""
    from pqc_atlas.hub import jobs as J, service as S
    from pqc_atlas.hub.db import Workspace
    port = tls_servers["classical"]
    ws = Workspace(tmp_path / "w")
    try:
        # a legacy anchor from the old finding-based design: saas-typed, with an open attribution finding on it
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
        # the anchor exists (typed 'cdn', carrying the per-endpoint detail) but no CDN-EDGE finding does
        anchor = ws.one("SELECT type, core_json FROM assets WHERE name LIKE 'cdn-edge:loopcdn' AND archived=0")
        assert anchor and anchor["type"] == "cdn"
        assert json.loads(anchor["core_json"])["context"]["cdn_attribution"]["endpoints"]
        assert not ws.one("SELECT 1 FROM findings WHERE algorithm='CDN-EDGE' AND status IN ('open','triaged','in_progress')")
        # the legacy anchor was archived and its finding resolved: no duplicate attribution
        assert ws.one("SELECT archived FROM assets WHERE id='saas-legacy1'")["archived"] == 1
        assert ws.one("SELECT status FROM findings WHERE id='f-legacy'")["status"] == "resolved"
    finally:
        ws.close()


def test_llm_retry_route_and_per_asset_assess_data(tmp_path, tls_servers):
    """The LLM report retry route re-runs the writer over the whole workspace (a failed step or a better report),
    and the Assets rows expose what the per-row Assess/Re-assess button needs (scannable type + coverage)."""
    from pqc_atlas.hub import jobs as J, service as S
    from pqc_atlas.hub import llm as LLM
    from pqc_atlas.hub import server as SRV
    from pqc_atlas.hub.db import Workspace
    from pqc_atlas.hub.vault import Vault
    import json as _json
    port = tls_servers["classical"]
    ws = Workspace(tmp_path / "w")
    app = SRV.App(ws, Vault(ws), "TOK")
    try:
        # per-row assess data: type is scannable, coverage distinguishes Assess from Re-assess
        S.list_assets  # noqa: B018
        from pqc_atlas.hub import ingest as I
        I._declare(ws, [{"name": "h.example", "wtype": "domain", "attrs": {"ports": "443"}}], "src-manual", "t")
        a = S.list_assets(ws)["items"][0]
        assert a["type"] == "domain" and a["coverage"] == "not_assessed" and not a["cdn"]
        # retry route: writer not configured -> the background run fails cleanly, naming the problem
        r_bad = app.post("/api/llm/retry", {}, None, {})
        j_bad = wait_job(app, r_bad["job_id"])
        assert j_bad.status == "failed" and "report writer" in (j_bad.steps[0]["detail"] or "")
        # configure a fake provider: the retry writes a fresh report over all assets and stores it
        got = {}
        import threading as _th
        from http.server import BaseHTTPRequestHandler as _B, HTTPServer as _H
        class FakeLLM(_B):
            def log_message(self, *x): pass
            def do_POST(self):
                got["n"] = got.get("n", 0) + 1
                self.rfile.read(int(self.headers["Content-Length"]))
                b = _json.dumps({"content": [{"type": "text", "text": "Retry report text"}]}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        srv = _H(("127.0.0.1", 0), FakeLLM)
        _th.Thread(target=srv.serve_forever, daemon=True).start()
        ws.set_setting("llm", {"enabled": True, "provider": "openai", "model": "m1", "base_url": f"http://127.0.0.1:{srv.server_address[1]}", "auto": False})
        v = Vault(ws); v.put("llm", "k", {"api_key": "SK"})
        app.ctx.vault = v            # App exposes the per-request ctx; swap the vault inside it
        r = app.post("/api/llm/retry", {}, None, {})
        j = wait_job(app, r["job_id"])
        assert j.status == "done" and j.result["report"]["text"] == "Retry report text" and j.result["report"]["scope"] == "all assets"
        assert got["n"] == 1
        assert LLM.reports(ws)[0]["text"] == "Retry report text"       # stored under Reports
        r2 = app.post("/api/llm/retry", {}, None, {})                  # a retry of the retry: a NEW report
        j2 = wait_job(app, r2["job_id"])
        assert j2.status == "done" and got["n"] == 2
        srv.shutdown()
    finally:
        ws.close()
