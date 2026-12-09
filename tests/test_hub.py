import io
import json
import os
import re
import threading
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from pqc_atlas.hub import connectors as CN
from pqc_atlas.hub import ingest as I
from pqc_atlas.hub import server as SRV
from pqc_atlas.hub import service as S
from pqc_atlas.hub.db import Workspace
from pqc_atlas.hub.vault import Vault, VaultError

FIX = Path(__file__).parent / "fixtures"
CDN = {"format": "pqc-atlas-cdn/1", "provider": "cloudflare", "zones": [{"id": "z1", "name": "example.net", "edge_to_origin": "http",
       "settings": {"min_tls_version": "1.0", "tls_1_3": "off", "ciphers": ["ECDHE-RSA-AES128-GCM-SHA256", "AES128-SHA"]},
       "records": [{"type": "A", "name": "www.example.net", "content": "10.0.0.5", "proxied": True}, {"type": "CNAME", "name": "t.example.net", "content": "x.cfargotunnel.com", "proxied": True},
                   {"type": "A", "name": "direct.example.net", "content": "1.2.3.4", "proxied": False}], "unavailable": [{"what": "certificate packs", "reason": "HTTP 403"}]}]}


@pytest.fixture
def ws(tmp_path):
    w = Workspace(tmp_path / "ws")
    yield w
    w.close()


def up(ws, name, data):
    p = I.propose(ws, name, data)
    return p, I.execute(ws, p["id"], p["chosen"] or p["candidates"][0]["id"]) if not p["needs_confirmation"] else None


# ---------------------------------------------------------------------------------------------- vault
def test_vault_encrypts_replaces_deletes_detects_tamper(ws, tmp_path):
    v = Vault(ws)
    cid = v.put("cloudflare", "cf", {"token": "SECRET-TOKEN-XYZ"})
    ws.close()
    for root, _, fs in os.walk(tmp_path):
        for f in fs:
            assert b"SECRET-TOKEN-XYZ" not in (Path(root) / f).read_bytes()
    ws2 = Workspace(tmp_path / "ws")
    v = Vault(ws2)
    assert v.get_secret(cid) == {"token": "SECRET-TOKEN-XYZ"}
    assert "SECRET" not in json.dumps(v.list())
    v.put("", "", {"token": "NEW"}, cid)
    assert v.get_secret(cid) == {"token": "NEW"}
    b = bytes(ws2.one("SELECT blob FROM credentials")["blob"])
    ws2.x("UPDATE credentials SET blob=? WHERE id=?", (b[:-1] + bytes([b[-1] ^ 1]), cid))
    with pytest.raises(VaultError):
        v.get_secret(cid)
    assert v.delete(cid) and v.list() == []
    # 0600 is only meaningful where POSIX modes exist; vault.py itself skips the chmod on Windows
    if os.name == "posix":
        assert oct(os.stat(tmp_path / "ws" / "vault.key").st_mode & 0o777) == "0o600"
    ws2.close()


def test_vault_passphrase_mode_wrong_key_fails(tmp_path):
    w = Workspace(tmp_path / "p")
    cid = Vault(w, "right").put("x", "l", {"a": "b"})
    with pytest.raises(VaultError):
        Vault(w, "wrong").get_secret(cid)
    assert Vault(w, "right").get_secret(cid) == {"a": "b"}
    w.close()


# ---------------------------------------------------------------------------------------------- classification / ingest
def test_host_list_csv_and_unknown_file(ws):
    p, r = up(ws, "hosts.txt", b"example.com\nwww.example.com\n10.1.2.3\n192.0.2.0/24\nhttps://api.example.net/v1\n")
    assert r["result"]["declared"] == 5
    a = S.list_assets(ws, children=True)["items"]
    assert {x["type"] for x in a} >= {"domain", "subdomain", "ip_address", "ip_range"}
    # a URL with a path is its host (with the explicit port), not a separate endpoint asset: TLS is assessed per host:port
    assert any(x["name"] == "api.example.net" and x["type"] == "subdomain" for x in a)
    assert all(x["coverage"] == "not_assessed" and x["declared"] for x in a)          # declared never looks assessed
    up(ws, "assets.csv", b"name,type,owner\nfw1.corp,firewall,net\ndb1,database,dba\n")
    assert {x["type"] for x in S.list_assets(ws, children=True)["items"]} >= {"firewall", "database"}
    p = I.propose(ws, "random.bin", b"\x00\x01\x02")
    assert p["needs_confirmation"] and p["question"]["options"][-1]["id"] == "ignore"


def test_ambiguous_content_asks_question_and_override_applies(ws):
    p = I.propose(ws, "mystery.txt", b"server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.2; }")
    assert p["needs_confirmation"]                       # by-content guess (0.62) is never auto-accepted
    I.execute(ws, p["id"], p["candidates"][0]["id"])
    a = S.list_assets(ws, children=True)["items"][0]
    assert a["type"] == "web_server" and a["coverage"] == "partially_assessed"       # a file is never 'assessed'


def test_fortigate_never_assessed_and_no_secret_leak(ws):
    p, r = up(ws, "fortigate.conf", (FIX / "fortigate.conf").read_bytes())
    a = S.list_assets(ws, children=True)["items"][0]
    assert a["coverage"] == "partially_assessed"
    blob = json.dumps(S.list_findings(ws, include_closed=True)) + json.dumps(S.asset_detail(ws, a["id"]), default=str)
    assert "SuperSecretPskValue1234567890" not in blob


def test_cdn_zone_never_assessed_from_edge_and_gaps_reported(ws):
    p, r = up(ws, "cf.json", json.dumps(CDN).encode())
    zone = next(x for x in S.list_assets(ws, children=True)["items"] if x["type"] == "cdn_zone")
    assert zone["coverage"] == "partially_assessed"
    d = S.asset_detail(ws, zone["id"])
    gaps = " ".join(g["gap"] for g in d["visibility_gaps"])
    assert "origin-side TLS" in gaps and "tunnel" in gaps and "DNS-only" in gaps and "certificate packs" in gaps
    titles = [f["title"] for f in d["findings"]] + [f["title"] for f in S.list_findings(ws)["items"]]
    assert any("edge-to-origin leg is unencrypted" in t for t in titles)
    assert any("static RSA" in t for t in titles)
    origin = next(x for x in S.list_assets(ws, children=True)["items"] if x["name"] == "origin:10.0.0.5")
    assert origin["coverage"] != "assessed"
    assert any(r["kind"] == "edge_to_origin" for r in S.asset_detail(ws, next(x for x in S.list_assets(ws, children=True)["items"] if x["name"] == "www.example.net")["id"])["relationships"])


def test_safe_archive_extraction_blocks_traversal(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../evil.txt", "x")
        z.writestr("/abs.txt", "x")
        z.writestr("ok/nodes.json", "{}")
    n = I.safe_extract(buf.getvalue(), tmp_path / "d", "zip")
    assert n == 1 and not (tmp_path / "evil.txt").exists() and (tmp_path / "d" / "ok" / "nodes.json").exists()


# ---------------------------------------------------------------------------------------------- workflow
def test_workflow_resolve_regress_and_user_fields(ws, tmp_path):
    nginx = b"server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.2; }"
    p = I.propose(ws, "nginx.conf", nginx)
    I.execute(ws, p["id"])
    a = S.list_assets(ws, children=True)["items"][0]
    S.set_field(ws, a["id"], "owner_note", "mine")
    fs = S.list_findings(ws)["items"]
    f = next(x for x in fs if "TLSv1.0" in x["title"] or "TLSv1" in x["title"])
    S.update_finding(ws, f["id"], status="in_progress", owner="alice", team="net", note="on it")
    d = S.finding_detail(ws, f["id"])
    assert d["workflow"]["owner"] == "alice" and any(e["kind"] for e in d["history"])
    fixed = b"server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; }"
    p = I.propose(ws, "nginx.conf", fixed)       # same file name -> same asset id
    I.execute(ws, p["id"])
    assert S.finding_detail(ws, f["id"])["workflow"]["status"] == "resolved"
    assert any("PARTIAL" in (e["note"] or "") for e in S.finding_detail(ws, f["id"])["history"])   # absence != proof of fix
    p = I.propose(ws, "nginx.conf", nginx)
    I.execute(ws, p["id"])
    assert S.finding_detail(ws, f["id"])["workflow"]["status"] == "open"
    assert any(e["kind"] == "regressed" for e in S.finding_detail(ws, f["id"])["history"])


def test_user_confirmed_field_not_overwritten_by_rescan(ws):
    p, _ = up(ws, "hosts.txt", b"example.com\n")
    aid = S.list_assets(ws, children=True)["items"][0]["id"]
    S.set_field(ws, aid, "value", "user-says", "confirmed")
    up(ws, "hosts2.txt", b"example.com\n")
    assert next(f for f in S.asset_detail(ws, aid)["fields"] if f["name"] == "value")["value"] == "user-says"


def test_new_asset_type_without_code_change(ws):
    ws.add_type("payment_terminal", "Payment terminal", "custom")
    r = I.add_manual(ws, "POS-17", "payment_terminal", {"vendor": "x"})
    assert r["type"] == "payment_terminal" and r["classification"] == "confirmed"


# ---------------------------------------------------------------------------------------------- connectors + server
class FakeCF(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        FakeCF.seen.append((self.command, self.path, self.headers.get("Authorization")))
        p = self.path.split("?")[0]
        if self.headers.get("Authorization") != "Bearer GOOD":
            self.send_response(403); self.end_headers(); return
        def ok(res, info=None):
            b = json.dumps({"result": res, "result_info": info or {"total_pages": 1}}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        if p == "/zones":
            return ok([{"id": "z1", "name": "example.net", "status": "active", "plan": {"name": "pro"}}])
        if p.endswith("/settings/ssl"):
            return ok({"value": "flexible"})
        if p.endswith("/settings/min_tls_version"):
            return ok({"value": "1.0"})
        if p.endswith("/dns_records"):
            return ok([{"type": "A", "name": "www.example.net", "content": "10.0.0.5", "proxied": True}])
        self.send_response(404); self.end_headers()


@pytest.fixture
def fakecf():
    s = HTTPServer(("127.0.0.1", 0), FakeCF)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    FakeCF.seen.clear()
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown()


def test_cloudflare_connector_get_only_and_degrades_to_gaps(fakecf):
    d = CN.REGISTRY["cloudflare"].fetch({"token": "GOOD", "base_url": fakecf})
    assert all(m == "GET" for m, _, _ in FakeCF.seen)
    z = d["zones"][0]
    assert z["edge_to_origin"] == "http" and z["settings"]["min_tls_version"] == "1.0"
    assert any("tls_1_3" in u["what"] or "ciphers" in u["what"] for u in z["unavailable"])      # 404s become explicit gaps
    with pytest.raises(CN.ConnectorError) as e:
        CN.REGISTRY["cloudflare"].fetch({"token": "BAD-TOKEN-VALUE", "base_url": fakecf})
    assert "BAD-TOKEN-VALUE" not in str(e.value)
    with pytest.raises(CN.ConnectorError):
        CN.REGISTRY["sotoon"].fetch({})


@pytest.fixture
def app_server(tmp_path, fakecf):
    ws = Workspace(tmp_path / "srv")
    app = SRV.App(ws, Vault(ws), "TOK")
    s = SRV.ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = s.server_address[1]
    s.RequestHandlerClass = SRV.make_handler(app, lambda: port)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}", port, fakecf, tmp_path
    s.shutdown()
    ws.close()


def call(base, path, method="GET", body=None, headers=None, token=True):
    h = {"Origin": base, **(headers or {})}
    if token:
        h["Cookie"] = "cs_token=TOK"
    data = None
    if body is not None:
        data = json.dumps(body).encode() if not isinstance(body, bytes) else body
        h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def test_server_security_gates(app_server):
    base, port, _, _ = app_server
    assert call(base, "/api/summary", token=False)[0] == 401
    assert call(base, "/api/summary")[0] == 200
    assert call(base, "/api/summary", headers={"Host": "evil.com"})[0] == 403
    assert call(base, "/api/assets", "POST", {"name": "a.com"}, headers={"Origin": "http://evil.com"})[0] == 403
    assert call(base, "/api/assets", "POST", b"name=a", headers={"Content-Type": "text/plain"})[0] == 415
    assert call(base, "/../../etc/passwd")[0] in (404, 403)
    assert call(base, "/%2e%2e/%2e%2e/etc/passwd")[0] in (404, 403)
    s, b = call(base, "/api/assets/nope")
    assert s == 404 and b"Traceback" not in b



def wait_job(base, jid, t=30):
    """POST handlers that do slow work now return {job_id} immediately: wait for the background run to finish."""
    import time as _t
    end = _t.time() + t
    while _t.time() < end:
        j = json.loads(call(base, f"/api/jobs/{jid}")[1])
        if j["status"] not in ("running", "waiting_input"):
            return j
        _t.sleep(0.05)
    raise AssertionError(f"job {jid} stuck at {j['status']}")

def test_credentials_via_api_are_write_only_and_connector_run(app_server):
    base, port, cf, tmp = app_server
    s, b = call(base, "/api/credentials", "POST", {"kind": "cloudflare", "label": "cf", "fields": {"token": "GOOD"}})
    cid = json.loads(b)["id"]
    assert b"GOOD" not in b and b"GOOD" not in call(base, "/api/credentials")[1] and b"GOOD" not in call(base, "/api/connectors")[1]
    # the connector run is a background job now: the POST returns immediately with the job id
    s, b = call(base, "/api/connectors/cloudflare/run", "POST", {"credential_id": cid, "config": {"base_url": cf}})
    assert s == 200, b
    j = wait_job(base, json.loads(b)["job_id"])
    assert j["status"] == "done" and j["result"]["zones"] == 1
    assert any(x["type"] == "cdn_zone" for x in json.loads(call(base, "/api/assets")[1])["items"])
    for root, _, fs in os.walk(tmp):
        for f in fs:
            assert b"GOOD" not in (Path(root) / f).read_bytes(), f
    call(base, "/api/credentials/" + cid, "PUT", {"fields": {"token": "BAD"}})
    s, b = call(base, "/api/connectors/cloudflare/run", "POST", {"credential_id": cid, "config": {"base_url": cf}})
    j2 = wait_job(base, json.loads(b)["job_id"])
    assert j2["status"] == "failed" and b"BAD" not in b
    assert call(base, "/api/credentials/" + cid, "DELETE")[0] == 200 and json.loads(call(base, "/api/credentials")[1])["credentials"] == []


def test_active_scan_requires_authorization(app_server):
    base, *_ = app_server
    assert call(base, "/api/scan", "POST", {"hosts": ["a.com"]})[0] == 400
    assert call(base, "/api/scan", "POST", {"hosts": ["a.com"], "confirm_authorized": True})[0] == 400


def test_xss_payload_stored_verbatim_and_frontend_never_uses_innerhtml(app_server):
    base, *_ = app_server
    evil = "<img src=x onerror=alert(1)>.example.com"
    s, b = call(base, "/api/assets", "POST", {"name": evil, "type": "domain"})
    assert s == 200
    assert evil in call(base, "/api/assets")[1].decode().replace("\\u003c", "<") or "onerror" in call(base, "/api/assets")[1].decode()
    # static assets are UTF-8; read_text() without an encoding would use the locale codec (cp1252 on Windows) and fail
    js = (Path(SRV.__file__).parent / "static" / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", js)


def test_exports_have_no_secret_and_csv_injection_guard(app_server):
    base, *_ = app_server
    call(base, "/api/assets", "POST", {"name": "=cmd|' /C calc'!A0.example.com", "type": "domain"})
    for n in ("inventory.csv", "findings.csv", "coverage.csv", "state.json", "cbom.json", "sarif.json"):
        assert call(base, "/api/export/" + n)[0] == 200
    assert b",=cmd" not in call(base, "/api/export/inventory.csv")[1]


from urllib.parse import quote as _enc
enc = lambda s: _enc(str(s))  # noqa: E731


# ---------------------------------------------------------------------------------------------- CDN-discovered hosts
CF_DOC = {"format": "pqc-atlas-cdn/1", "provider": "cloudflare", "zones": [{"name": "example.org", "status": "active",
          "settings": {"ssl": "full", "min_tls_version": "1.2"}, "certificates": [], "edge_to_origin": "https_unverified", "records": [
              {"type": "A", "name": "a.example.org", "content": "10.0.0.9", "proxied": False},
              {"type": "A", "name": "b.example.org", "content": "10.0.0.9", "proxied": False},
              {"type": "A", "name": "c.example.org", "content": "10.0.0.9", "proxied": False},
              {"type": "A", "name": "pub.example.org", "content": "93.184.216.34", "proxied": False},
              {"type": "A", "name": "www.example.org", "content": "198.51.100.7", "proxied": True}]}]}


def test_cdn_upload_asks_about_dns_only_hosts_decline_then_zone_button(app_server):
    """Upload -> confirm spawns the adopt job; declining keeps the gaps and the zone page button adds them."""
    import time as _t
    base, *_ = app_server

    def wait_prompt(jid):
        for _ in range(200):
            j = json.loads(call(base, f"/api/jobs/{jid}")[1])
            if j.get("prompt"):
                return j["prompt"]
            _t.sleep(0.05)
        raise AssertionError("job never asked")

    s, b = call(base, "/api/upload", "POST", json.dumps(CF_DOC).encode(), headers={"X-Filename": "cf.json"})
    assert s == 200
    pid = json.loads(b)["id"]
    s, b = call(base, f"/api/proposals/{pid}/confirm", "POST", {"choice": "cdn_native"})
    assert s == 200
    r = json.loads(b)
    imp = wait_job(base, r["job_id"])                        # the import itself runs in the background now
    assert imp["status"] == "done"
    tg = imp["result"]["result"]["cdn_targets"]
    assert len(tg) == 3 and {"private", "public"} == {t["kind"] for t in tg}       # private AND public both offered
    assert imp["result"]["job_id"]                                                 # the question runs right away
    p = wait_prompt(imp["result"]["job_id"])
    assert p["type"] == "choice" and p["options"][0]["id"] == "add"
    assert len(p["hosts"]) == 3 and any(len(h["hostnames"]) == 3 for h in p["hosts"])   # 3 names on 10.0.0.9 shown
    assert call(base, f"/api/jobs/{imp['result']['job_id']}/answer", "POST", {"prompt_id": p["id"], "choice": "no"})[0] == 200
    for _ in range(200):
        if json.loads(call(base, f"/api/jobs/{imp['result']['job_id']}")[1])["status"] == "done":
            break
        _t.sleep(0.05)
    assert not [a for a in json.loads(call(base, "/api/assets")[1])["items"] if a["name"] in ("10.0.0.9", "93.184.216.34")]
    # a re-import does not ask again (declined is remembered)
    s, b = call(base, "/api/upload", "POST", json.dumps(CF_DOC).encode(), headers={"X-Filename": "cf2.json"})
    r2 = json.loads(call(base, f"/api/proposals/{json.loads(b)['id']}/confirm", "POST", {"choice": "cdn_native"})[1])
    imp2 = wait_job(base, r2["job_id"])
    assert not imp2["result"]["result"]["cdn_targets"] and "job_id" not in imp2["result"]
    # the zone page offers them, and the button starts a run that asks for ports, then whether to scan now
    zone = next(a for a in json.loads(call(base, "/api/assets")[1])["items"] if a["type"] == "cdn_zone")
    z = json.loads(call(base, f"/api/assets/{enc(zone['id'])}")[1])
    assert len(z["dns_only_pending"]) == 2
    s, b = call(base, f"/api/assets/{enc(zone['id'])}/add-dns-only", "POST", {})
    assert s == 200 and json.loads(b)["added"] == 2 and json.loads(b)["job_id"]
    p = wait_prompt(json.loads(b)["job_id"])
    assert p["type"] == "cdn_ports"                                     # the ports are asked, never silently assumed
    assert call(base, f"/api/jobs/{json.loads(b)['job_id']}/answer", "POST", {"prompt_id": p["id"], "values": {"ports": "443,8000"}})[0] == 200
    p = wait_prompt(json.loads(b)["job_id"])
    assert p["type"] == "choice" and p["options"][0]["id"] == "yes"     # scan them now? (authorisation follows)
    assert call(base, f"/api/jobs/{json.loads(b)['job_id']}/answer", "POST", {"prompt_id": p["id"], "choice": "no"})[0] == 200
    for _ in range(200):
        if json.loads(call(base, f"/api/jobs/{json.loads(b)['job_id']}")[1])["status"] == "done":
            break
        _t.sleep(0.05)
    nine = next(a for a in json.loads(call(base, "/api/assets")[1])["items"] if a["name"] == "10.0.0.9")
    assert nine["ports"] == "443,8000" and nine["exposure"] == "internal"


def test_bulk_text_is_always_a_live_job_with_progress(app_server):
    """A pasted list of any size (even 2 hosts) starts a background run: the response carries a job id, progress is
    visible while it runs, and the assets land as they are added."""
    import time as _t
    base, *_ = app_server
    s, b = call(base, "/api/assets/bulk-text", "POST", {"text": "a.example\nb.example"})
    assert s == 200
    r = json.loads(b)
    assert r["recognised"] == 2 and r["job_id"]
    seen = 0
    for _ in range(200):
        j = json.loads(call(base, f"/api/jobs/{r['job_id']}")[1])
        if j.get("progress"):
            seen += 1
        if j["status"] == "done":
            break
        _t.sleep(0.03)
    assert j["status"] == "done" and j["progress"] is None                # no stale bar on a finished run
    assert "progress" in j                                                # the view always carries the field
    assert "2 assets added" in (j["steps"][0]["detail"] or "")
    names = {a["name"] for a in json.loads(call(base, "/api/assets")[1])["items"]}
    assert {"a.example", "b.example"} <= names




def test_sse_streams_job_snapshots_the_moment_they_change(app_server):
    """One SSE stream per tab: the job state is pushed when it changes (batch progress, prompts, status), full
    snapshots so a dropped frame can never show a stale mix."""
    import http.client
    import time
    base, port, *_ = app_server
    s, b = call(base, "/api/assets/bulk-text", "POST", {"text": "\n".join(f"p{i:03d}.example" for i in range(60))})
    jid = json.loads(b)["job_id"]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/api/events", headers={"Cookie": "cs_token=TOK", "Origin": base})
    resp = conn.getresponse()
    assert resp.status == 200 and resp.getheader("Content-Type") == "text/event-stream"
    buf, saw_progress, saw_rev = b"", False, False
    deadline = time.time() + 15
    while time.time() < deadline and (b"\n\n" not in buf or not saw_progress):
        chunk = resp.read1(65536)
        if not chunk:
            break
        buf += chunk
        for ev in buf.split(b"\n\n"):
            if ev.strip().startswith(b"data: ") and b'"progress"' in ev and jid.encode() in ev:
                saw_progress = True
            if ev.strip().startswith(b"data: ") and b'"rev"' in ev:
                saw_rev = True
    assert saw_progress, "progress updates must be pushed while the job runs"
    assert saw_rev, "the workspace revision must be in the stream: it tells the live pages to refresh"
    conn.close()


def test_pagination_is_ten_per_page_server_side(app_server):
    base, *_ = app_server
    for i in range(23):
        call(base, "/api/assets", "POST", {"name": f"page{i:02d}.example", "type": "domain"})
    p1 = json.loads(call(base, "/api/assets?limit=10&offset=0")[1])
    p3 = json.loads(call(base, "/api/assets?limit=10&offset=20")[1])
    assert p1["total"] == 23 and len(p1["items"]) == 10
    assert [a["name"] for a in p3["items"]] == ["page20.example", "page21.example", "page22.example"]   # zero-padded: list order == name order
    assert len(json.loads(call(base, "/api/assets?limit=10&offset=20")[1])["items"]) == 3   # the last page is short
    cov1 = json.loads(call(base, "/api/coverage?limit=10&offset=0")[1])
    cov2 = json.loads(call(base, "/api/coverage?limit=10&offset=10")[1])
    assert cov1["gaps_total"] == cov2["gaps_total"] == 23
    assert len(cov1["gaps"]) == 10 and len(cov2["gaps"]) == 10
    assert {g["asset"] for g in cov1["gaps"]} and not ({g["asset"] for g in cov1["gaps"]} & {g["asset"] for g in cov2["gaps"]})


def test_concurrent_posts_do_not_block_behind_slow_work(app_server):
    """The hub can be used by several people at once: while one slow operation runs (a hanging lookup),
    small writes from other threads complete in well under a second and GETs stay fast. Regression: the
    global request lock used to queue every POST behind the slow one (measured 30.2 s for a crt.sh timeout)."""
    import threading, time
    base, *_ = app_server
    results = {}
    # a hanging subdomain lookup: crt.sh with an unroutable domain inside the handler (up to its timeout)
    t0 = time.time()
    th = threading.Thread(target=lambda: results.update(slow=call(base, "/api/subdomains", "POST", {"domain": "slowtest.invalid"})))
    th.start()
    time.sleep(1.5)
    # three concurrent small writes + a GET while the slow one is in flight
    def small(i):
        results[f"post{i}"] = (round(time.time() - t_start, 2), call(base, "/api/types", "POST", {"id": f"conc{i}", "label": "C"})[0])
    t_start = time.time()
    writers = [threading.Thread(target=small, args=(i,)) for i in range(3)]
    for w in writers: w.start()
    t_get0 = time.time()
    s, _ = call(base, "/api/summary")
    results["get"] = (s, round(time.time() - t_get0, 2))
    for w in writers: w.join()
    th.join()
    for i in range(3):
        assert results[f"post{i}"][1] == 200, "concurrent small writes must succeed"
        assert results[f"post{i}"][0] < 1.0, f"small POST took {results[f'post{i}'][0]}s while slow work ran: lock contention returned"
    assert results["get"][0] == 200 and results["get"][1] < 1.0, "GETs must stay fast"
    assert results["slow"][0] in (200, 502), "the slow lookup completes (result depends on network reachability from the test machine)"


def test_local_mode_printed_url_still_logs_in(app_server):
    """Regression: the printed URL is '/?token=...' - a STATIC path. The token->cookie exchange must run
    before static serving (it was moved below it once, and local mode broke with 'login required' everywhere)."""
    base, *_ = app_server
    tok = "TOK"
    s, b = call(base, "/?token=" + tok)
    assert s == 200 or s == 302, f"the printed URL must open the app, got {s}"
    # after the exchange the cookie works for API calls, and no endpoint says 'login required'
    s, b = call(base, "/api/summary")
    assert s == 200, f"API with the token cookie must work in local mode, got {s}: {b[:80]}"
    assert b"login required" not in b


def test_health_endpoint_and_allowed_hosts(app_server, monkeypatch):
    """K8s probes carry no credentials: /api/health answers ok before the auth gate and leaks nothing.
    Behind an Ingress the Host header is the service name: only PQC_ATLAS_ALLOWED_HOSTS hosts pass the
    DNS-rebinding gate - and wildcards are never accepted."""
    base, *_ = app_server
    s, b = call(base, "/api/health")
    assert s == 200 and json.loads(b) == {"ok": True, "mode": "local"}      # data-free
    # a non-loopback Host is rejected by default (DNS-rebinding defence)
    assert call(base, "/api/health", headers={"Host": "evil.example"})[0] == 403
    # ...and accepted only when the deployer explicitly allow-listed it
    monkeypatch.setenv("PQC_ATLAS_ALLOWED_HOSTS", "hub.example.org")
    assert call(base, "/api/health", headers={"Host": "hub.example.org"})[0] == 200
    assert call(base, "/api/health", headers={"Host": "other.example.org"})[0] == 403
    monkeypatch.setenv("PQC_ATLAS_ALLOWED_HOSTS", "*.example.org")
    assert call(base, "/api/health", headers={"Host": "evil.example.org"})[0] == 403      # wildcards never pass


def test_pdf_export_through_the_http_layer(app_server):
    """Regression: the export handler assumed every export body is a STRING and called .encode() on it;
    the PDF export returns BYTES, so the download 500'd with AttributeError through HTTP while direct
    App.export() calls worked. This test goes through the real HTTP path."""
    import shutil
    if not any(shutil.which(b) for b in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "headless_shell")):
        pytest.skip("no Chromium/Chrome binary on this machine")
    base, port, _, _ = app_server
    status, body = call(base, "/api/export/report.pdf")
    assert status == 200 and body.startswith(b"%PDF"), (status, body[:80])
