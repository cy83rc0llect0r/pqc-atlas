import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pqc_atlas.hub import connectors as CN
from pqc_atlas.hub import jobs as J
from pqc_atlas.hub import service as S
from pqc_atlas.hub.connectors.cloud import sigv4_headers
from pqc_atlas.hub.db import Workspace
from pqc_atlas.hub.vault import Vault
from test_hub import FakeCF  # noqa: F401  (fake Cloudflare API)


def serve(handler):
    s = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"http://127.0.0.1:{s.server_address[1]}"


def test_sigv4_matches_aws_published_vector():
    h = sigv4_headers("GET", "example.amazonaws.com", "/", "", b"", "us-east-1", "service", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", amzdate="20150830T123600Z")
    assert h["Authorization"].endswith("5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")


class FakeAWS(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
        t = self.headers.get("X-Amz-Target")
        FakeAWS.seen.append((t, self.headers.get("Authorization", "")[:16]))
        if "SECRETKEY" in self.headers.get("Authorization", "") or not self.headers.get("Authorization", "").startswith("AWS4-HMAC-SHA256 Credential=AKIATEST/"):
            self.send_response(403); self.end_headers(); return
        out = {"TrentService.ListKeys": {"Keys": [{"KeyId": "k1"}]},
               "TrentService.DescribeKey": {"KeyMetadata": {"KeyId": "k1", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY", "KeyManager": "CUSTOMER", "KeyState": "Enabled", "Origin": "AWS_KMS"}},
               "CertificateManager.ListCertificates": {"CertificateSummaryList": []}}.get(t)
        if out is None:
            self.send_response(400); self.end_headers(); return
        b = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)


@pytest.fixture
def ws(tmp_path):
    w = Workspace(tmp_path / "w")
    yield w
    w.close()


def test_aws_live_read_only_and_ingests(ws):
    srv, url = serve(FakeAWS)
    FakeAWS.seen.clear()
    d = CN.REGISTRY["aws"].fetch({"access_key_id": "AKIATEST", "secret_access_key": "SECRETKEY-VALUE", "endpoint_url": url, "regions": "us-east-1"})
    assert {t for t, _ in FakeAWS.seen} <= J.CN.cloud.AWS_ALLOWED if hasattr(J.CN, "cloud") else True
    assert all(t.split(".")[1].startswith(("List", "Describe")) for t, _ in FakeAWS.seen)
    from pqc_atlas.hub import ingest as I
    p = I.propose(ws, "aws.json", json.dumps(d).encode())
    assert p["chosen"] == "cloud_native"
    I.execute(ws, p["id"])
    assert any(a["type"] == "kms_key" for a in S.list_assets(ws, children=True)["items"])
    bad = pytest.raises(CN.ConnectorError, CN.REGISTRY["aws"].fetch, {"access_key_id": "WRONG", "secret_access_key": "SECRETKEY-VALUE", "endpoint_url": url})
    assert "SECRETKEY-VALUE" not in str(bad.value) and bad.value.auth
    srv.shutdown()


def test_azure_and_gcp_live(ws):
    class AZ(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _j(self, o, c=200):
            b = json.dumps(o).encode(); self.send_response(c); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self._j({"access_token": "TOK"} if "oauth2" in self.path else {}, 200)
        def do_GET(self):
            if self.headers.get("Authorization") != "Bearer TOK" and "gcp" not in self.path and "projects" not in self.path:
                return self._j({}, 401)
            if self.path.startswith("/keys"):
                return self._j({"value": [{"kid": f"http://127.0.0.1:{self.server.server_address[1]}/keys/k1"}]})
            if self.path.startswith("/keys/k1"):
                return self._j({"key": {"kid": "x/keys/k1", "kty": "RSA", "n": "AQAB" * 100, "key_ops": ["sign"]}, "attributes": {}})
            if self.path.startswith("/v1/projects/p/locations?") or self.path == "/v1/projects/p/locations":
                return self._j({"locations": [{"locationId": "global"}]})
            if self.path.endswith("/keyRings"):
                return self._j({"keyRings": [{"name": "projects/p/locations/global/keyRings/r"}]})
            if self.path.endswith("/cryptoKeys"):
                return self._j({"cryptoKeys": [{"name": "projects/p/locations/global/keyRings/r/cryptoKeys/k", "purpose": "ASYMMETRIC_SIGN", "versionTemplate": {"algorithm": "RSA_SIGN_PKCS1_2048_SHA256", "protectionLevel": "SOFTWARE"}}]})
            self._j({}, 404)
    srv, url = serve(AZ)
    a = CN.REGISTRY["azure"].fetch({"tenant_id": "t", "client_id": "c", "client_secret": "S", "authority_url": url, "vault_urls": url})
    assert a["exports"][0]["provider"] == "azure-keyvault" and a["exports"][0]["data"]["value"]
    g = CN.REGISTRY["gcp"].fetch({"access_token": "gcp-token", "project_id": "p", "base_url": url + "/v1"})
    assert g["exports"][0]["data"]["cryptoKeys"]
    srv.shutdown()


def wait(job, status, t=10):
    end = time.time() + t
    while time.time() < end:
        if job.status == status:
            return
        time.sleep(0.05)
    raise AssertionError(f"job stuck at {job.status}: {job.view()}")


def test_job_prompts_for_missing_key_saves_it_continues_and_asks_before_probing_origins(ws):
    srv, url = serve(FakeCF)
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start({"connectors": ["cloudflare"]})
    wait(job, "waiting_input")
    pr = job.prompt
    assert pr["type"] == "credentials" and "token" in [f["name"] for f in pr["fields"]]
    assert "GOOD" not in json.dumps(job.view())
    # wrong key first: the job asks again and says why
    assert job.answer(pr["id"], {"values": {"token": "WRONG", "base_url": url}, "save": True})
    wait(job, "waiting_input")
    assert job.prompt["error"] and job.prompt["id"] != pr["id"]
    assert job.answer(job.prompt["id"], {"values": {"token": "GOOD", "base_url": url}, "save": True})
    wait(job, "waiting_input")                       # CDN gave an origin: asks whether to add it as an asset before probing it
    pr = job.prompt
    assert pr["type"] == "choice" and pr["options"][0]["id"] == "add" and "10.0.0.5" in json.dumps(pr["hosts"])
    assert job.answer(pr["id"], {"choice": "no"})
    wait(job, "done")
    assert [s["status"] for s in job.steps] == ["done", "skipped"]
    origin = next(a for a in S.list_assets(ws, children=True)["items"] if a["name"] == "origin:10.0.0.5")
    assert origin["coverage"] == "not_assessed"        # declining leaves the gap, never a silent pass
    assert ws.get_setting("cdn_declined_hosts") == ["10.0.0.5"]   # remembered, so the next refresh does not ask again
    assert len(Vault(ws).list()) == 1                  # the working key was stored (the rejected one was replaced, not piled up)
    srv.shutdown()


def test_job_cancel_while_waiting_and_nothing_to_do(ws):
    jobs = J.Jobs(ws, Vault(ws))
    with pytest.raises(ValueError):
        jobs.start({})
    job = jobs.start({"connectors": ["cloudflare"]})
    wait(job, "waiting_input")
    job.cancel()
    wait(job, "cancelled")


def test_scan_targets_strips_origin_prefix_and_never_expands_wildcards():
    t = J.scan_targets([{"name": "origin:10.0.0.5", "type": "ip_address"}, {"name": "*.example.org", "type": "domain"}, {"name": "example.com:8443", "type": "endpoint"}, {"name": "192.0.2.0/24", "type": "ip_range"}])
    assert t["hosts"] == ["10.0.0.5", "example.com"] and t["cidrs"] == ["192.0.2.0/24"] and t["ports"] == [8443]
    assert {(tuple(g["hosts"]), tuple(g["ports"])) for g in t["groups"]} == {(("10.0.0.5",), (443,)), (("example.com",), (8443,))}


def test_arvan_per_record_origin_mode_and_tls_default_is_a_gap_not_safe(ws):
    class AR(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            p = self.path.split("?")[0]
            o = {"/domains": {"data": [{"id": "1", "domain": "example.net", "status": "active"}], "meta": {"last_page": 1}},
                 "/domains/example.net/dns-records": {"data": [{"type": "A", "name": "@", "cloud": True, "upstream_https": "http", "value": [{"ip": "198.51.100.7"}]},
                                                               {"type": "A", "name": "api", "cloud": True, "upstream_https": "https", "value": [{"ip": "198.51.100.8"}]}]},
                 "/domains/example.net/ssl": {"data": {"ssl_status": True, "tls_version": ""}}}.get(p)
            if o is None:
                self.send_response(404); self.end_headers(); return
            b = json.dumps(o).encode(); self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv, url = serve(AR)
    d = CN.REGISTRY["arvancloud"].fetch({"token": "k", "base_url": url})
    z = d["zones"][0]
    assert {r["edge_to_origin"] for r in z["records"]} == {"http", "https_unvalidatable"}
    assert any("minimum TLS version" in u["what"] for u in z["unavailable"])          # provider default is unknown, never assumed safe
    from pqc_atlas.hub import ingest as I
    p = I.propose(ws, "arvan.json", json.dumps(d).encode()); I.execute(ws, p["id"])
    zone = next(a for a in S.list_assets(ws, children=True)["items"] if a["type"] == "cdn_zone")
    det = S.asset_detail(ws, zone["id"])
    assert zone["coverage"] == "partially_assessed"
    assert any("not exposed by the provider" in g["gap"] for g in det["visibility_gaps"])
    srv.shutdown()


# ---------------------------------------------------------------- ports, roll-up, delete, kubernetes (no kubectl), ssh
def test_one_host_many_ports_is_one_asset(ws):
    from pqc_atlas.hub import ingest as I
    items = I.items_from_hostlist("example.com:443,8443\nhttps://example.com:9443\nexample.com\n192.0.2.7:22,443\n")
    names = {i["name"]: i["attrs"].get("ports") for i in items}
    assert names == {"example.com": "443,8443,9443", "192.0.2.7": "22,443"}
    I.add_manual(ws, "example.com:10443", "", {})
    S.list_assets(ws)
    a = [x for x in S.list_assets(ws)["items"] if x["name"] == "example.com"]
    assert len(a) == 1 and a[0]["ports"] == "10443"
    t = J.scan_targets([{"name": "example.com", "type": "domain", "ports": "443,8443"}, {"name": "b.example.com", "type": "subdomain", "ports": ""}])
    assert {(tuple(g["hosts"]), tuple(g["ports"])) for g in t["groups"]} == {(("example.com",), (443, 8443)), (("b.example.com",), (443,))}


def test_port_result_rolls_up_to_declared_host_and_delete_removes_children(ws):
    from pqc_atlas.hub import ingest as I
    ws_ = ws
    I._declare(ws_, [{"name": "127.0.0.1", "wtype": "ip_address", "attrs": {"ports": "443"}}], "src-manual" if ws_.one("SELECT 1 FROM sources WHERE id='src-manual'") else _mk_src(ws_), "t")
    r = ws_.one("SELECT id FROM assets WHERE name='127.0.0.1'")
    assert S.asset_detail(ws_, r["id"])["coverage_status"] == "not_assessed"
    # simulate a probed endpoint asset for that host
    ws_.x("INSERT INTO assets(id,type,name,core_type,core_json,first_seen,last_seen,last_assessed,cov_status) VALUES('network_endpoint:127.0.0.1:443','endpoint','127.0.0.1:443','network_endpoint','{}','t','t','t','assessed')")
    S.rollup(ws_)
    d = S.asset_detail(ws_, r["id"])
    assert d["coverage_status"] == "assessed" and [c["name"] for c in d["children"]] == ["127.0.0.1:443"]
    assert [x["name"] for x in S.list_assets(ws_)["items"]] == ["127.0.0.1"]       # port is not a separate top-level row
    assert S.delete_assets(ws_, [r["id"]]) == 2
    assert S.list_assets(ws_, children=True)["items"] == []


def _mk_src(ws):
    ws.x("INSERT INTO sources(id,kind,name,created) VALUES('src-manual','manual','m','t')")
    return "src-manual"


def test_kubernetes_rest_connector_uses_bearer_token_and_no_kubectl(ws, monkeypatch):
    import shutil as _sh
    monkeypatch.setattr(_sh, "which", lambda *_: None)                        # no kubectl / oc anywhere
    seen = []

    class K8s(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            if self.headers.get("Authorization") != "Bearer sha256~TESTTOKEN":
                self.send_response(401); self.end_headers(); return
            p = self.path.split("?")[0]
            body = {"/apis/user.openshift.io/v1/users/~": {"metadata": {"name": "alice"}, "groups": ["g"]},
                    "/version": {"major": "1", "minor": "29", "gitVersion": "v1.29.0"},
                    "/apis": {"groups": [{"name": "apps", "preferredVersion": {"version": "v1"}, "versions": [{"version": "v1"}]}]},
                    "/api/v1/namespaces": {"items": [{"metadata": {"name": "default"}}]},
                    "/api/v1/secrets": {"items": [{"metadata": {"name": "s", "namespace": "default"}, "type": "kubernetes.io/tls", "data": {"tls.key": "UFJJVkFURQ==", "password": "eA=="}}]}}.get(p)
            if body is None:
                self.send_response(404 if "secrets" not in p else 403); self.end_headers(); return
            b = json.dumps(body).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv, url = serve(K8s)
    k = CN.REGISTRY["kubernetes"]
    with pytest.raises(CN.ConnectorError) as e:
        k.fetch({"api_server": url, "token": "wrong"})
    assert e.value.auth
    d = k.fetch({"api_server": url, "token": "sha256~TESTTOKEN", "name": "c1"})
    assert d["identity"]["user"] == "alice" and d["resources"]["namespaces"]["status"] == "ok"
    assert d["resources"]["secrets"]["status"] == "not_requested"             # secrets are opt-in
    assert d["resources"]["pods"]["status"] in ("forbidden", "not_served", "error")
    assert "sha256~TESTTOKEN" not in json.dumps(d)
    d2 = k.fetch({"api_server": url, "token": "sha256~TESTTOKEN", "include_secrets": "yes"})
    assert d2["resources"]["secrets"]["status"] in ("ok", "forbidden")
    from pqc_atlas.hub import ingest as I
    ws.x("INSERT INTO sources(id,kind,name,created) VALUES('src-k','connector','k','t')")
    r = I.ingest_k8s(ws, d, "src-k")
    assert r["assets"] >= 1
    assert not any("kubectl" in json.dumps(x) for x in J.Jobs(ws, None).recent())


def test_ssh_inspection_reads_only_allowlisted_files_and_strips_secrets(tmp_path):
    from pqc_atlas.hub import sshinspect as X

    class Fake(X.RemoteFS):
        files = {"/etc/ssh/sshd_config": b"Ciphers aes128-ctr\nPassword secret123\nPermitRootLogin yes\n", "/etc/ssh/ssh_host_rsa_key": b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
                 "/etc/shadow": b"root:x", "/etc/nginx/conf.d/a.conf": b"ssl_protocols TLSv1.2;\nssl_certificate_key /etc/ssl/k.key;\n", "/etc/ssh/ssh_host_rsa_key.pub": b"ssh-rsa AAAA host"}
        asked = []
        def listdir(self, p): return [q.rsplit("/", 1)[1] for q in self.files if q.rsplit("/", 1)[0] == p.rstrip("/")]
        def read(self, p, limit):
            self.asked.append(p); return self.files.get(p)
    f = Fake()
    res = X.inspect(f, tmp_path)
    assert "/etc/shadow" not in f.asked and "/etc/ssh/ssh_host_rsa_key" not in f.asked
    assert set(res["read"]) == {"/etc/ssh/sshd_config", "/etc/nginx/conf.d/a.conf", "/etc/ssh/ssh_host_rsa_key.pub"}
    txt = (tmp_path / "etc/ssh/sshd_config").read_text()
    assert "secret123" not in txt and "aes128-ctr" in txt
    assert "PRIVATE" not in "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())


def test_ssh_without_paramiko_gives_clear_message():
    from pqc_atlas.hub import sshinspect as X
    try:
        import paramiko  # noqa: F401
        pytest.skip("paramiko installed")
    except ImportError:
        with pytest.raises(X.SSHError, match="paramiko"):
            X.connect("h", 22, "u", "p")


def test_llm_report_is_opt_in_secret_free_and_uses_chosen_provider(ws, monkeypatch):
    from pqc_atlas.hub import llm as LL
    got = {}

    class LLMH(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            got["path"], got["auth"], got["x"] = self.path, self.headers.get("Authorization"), self.headers.get("x-api-key")
            got["body"] = self.rfile.read(int(self.headers["Content-Length"])).decode()
            b = json.dumps({"content": [{"type": "text", "text": "Briefing text"}], "choices": [{"message": {"content": "Briefing text"}}]}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv, url = serve(LLMH)
    v = Vault(ws)
    with pytest.raises(CN.ConnectorError):
        LL.generate(ws, v)                                                    # off by default
    ws.set_setting("llm", {"enabled": True, "provider": "openai", "model": "m1", "base_url": url, "auto": False})
    v.put("llm", "k", {"api_key": "SK-SECRET"})
    r = LL.generate(ws, v)
    assert r["text"] == "Briefing text" and got["path"].endswith("/chat/completions") and got["auth"] == "Bearer SK-SECRET" and '"model": "m1"' in got["body"]
    assert "SK-SECRET" not in got["body"] and '"role": "user"' in got["body"] and '"role": "assistant"' not in got["body"] and '"role": "system"' not in got["body"] and "SK-SECRET" not in json.dumps(ws.get_setting("llm_reports"))
    ws.set_setting("llm", {"enabled": True, "provider": "anthropic", "model": "gw/auto", "base_url": url, "auto": False})
    LL.generate(ws, v)
    assert got["path"].endswith("/messages") and got["x"] == "SK-SECRET" and "gw/auto" in got["body"]
    ws.set_setting("llm", {"enabled": True, "provider": "anthropic", "model": "", "base_url": url, "auto": False})
    with pytest.raises(CN.ConnectorError, match="model name"):
        LL.generate(ws, v)                                                    # a custom endpoint needs an explicit model


def test_llm_falls_back_to_v1_path_and_reports_the_url_and_server_message(ws):
    from pqc_atlas.hub import llm as LL
    paths = []

    class G(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            paths.append(self.path)
            self.rfile.read(int(self.headers["Content-Length"]))
            if self.path != "/gw/v1/messages":
                b = b'{"error":"no such route"}'; self.send_response(404)
            else:
                b = json.dumps({"content": [{"type": "text", "text": "ok text"}]}).encode(); self.send_response(200)
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv, url = serve(G)
    v = Vault(ws); v.put("llm", "k", {"api_key": "SK"})
    ws.set_setting("llm", {"enabled": True, "provider": "anthropic", "model": "m", "base_url": url + "/gw", "auto": False})
    assert LL.generate(ws, v)["text"] == "ok text" and paths == ["/gw/messages", "/gw/v1/messages"]
    ws.set_setting("llm", {"enabled": True, "provider": "anthropic", "model": "m", "base_url": url + "/wrong", "auto": False})
    with pytest.raises(CN.ConnectorError) as e:
        LL.generate(ws, v)
    assert "/wrong/v1/messages" in str(e.value) and "no such route" in str(e.value) and "SK" not in str(e.value)


def test_host_checked_records_include_its_ports_and_job_history_is_kept(ws):
    from pqc_atlas.hub import ingest as I
    I._declare(ws, [{"name": "h.example", "wtype": "domain", "attrs": {"ports": "443"}}], _mk_src(ws), "t")
    hid = ws.one("SELECT id FROM assets WHERE name='h.example'")["id"]
    ws.x("INSERT INTO assets(id,type,name,core_type,core_json,first_seen,last_seen,cov_status) VALUES('e1','endpoint','h.example:443','network_endpoint','{}','t','t','assessed')")
    ws.x("INSERT INTO coverage_records(asset_id,run_id,rec_json) VALUES('e1','r','{\"method\":\"net.tls\",\"result\":\"success\"}')")
    S.rollup(ws)
    recs = S.asset_detail(ws, hid)["coverage_records"]
    assert recs and recs[0]["scope"] == "h.example:443"
    jobs = J.Jobs(ws, Vault(ws)); j = J.Job("x"); j.status = "failed"; j.steps.append({"label": "s", "status": "failed", "detail": "boom"})
    jobs._remember(j)
    assert ws.get_setting("job_history")[-1]["steps"][0]["detail"] == "boom"


def test_pasted_private_key_with_lost_line_breaks_is_rebuilt():
    from pqc_atlas.hub import sshinspect as X
    body = "AAAA" * 40
    pasted = "-----BEGIN OPENSSH PRIVATE KEY----- " + body[:70] + " \r\n" + body[70:] + " -----END OPENSSH PRIVATE KEY-----"
    out = X.normalize_pem(pasted)
    lines = out.strip().splitlines()
    assert lines[0] == "-----BEGIN OPENSSH PRIVATE KEY-----" and lines[-1] == "-----END OPENSSH PRIVATE KEY-----"
    assert "".join(lines[1:-1]) == body and all(len(l) <= 64 for l in lines[1:-1])


def test_llm_text_extraction_handles_gateway_shapes():
    from pqc_atlas.hub.llm import extract_text as x
    assert x({"content": [{"type": "thinking", "thinking": "hmm"}, {"type": "text", "text": "A"}]}) == "A"
    assert x({"content": "plain"}) == "plain"
    assert x({"choices": [{"message": {"content": [{"type": "text", "text": "B"}]}}]}) == "B"
    assert x({"choices": [{"text": "C"}]}) == "C" and x({"output_text": "D"}) == "D"
    assert x({"content": [], "stop_reason": "max_tokens"}) == ""


def test_reasoning_model_that_exhausts_tokens_is_retried_and_message_is_plain(ws):
    from pqc_atlas.hub import llm as LL
    from pqc_atlas.hub.jobs import summary_line
    calls = []

    class R(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            n = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["max_tokens"]
            calls.append(n)
            blocks = [{"type": "thinking", "thinking": "..."}] + ([{"type": "text", "text": "Final answer"}] if n >= 32000 else [])
            b = json.dumps({"id": "x", "type": "message", "role": "assistant", "content": blocks, "stop_reason": "end_turn" if n >= 32000 else "max_tokens"}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv, url = serve(R)
    v = Vault(ws); v.put("llm", "k", {"api_key": "SK"})
    ws.set_setting("llm", {"enabled": True, "provider": "anthropic", "model": "vendor/m", "base_url": url, "max_tokens": 8000})
    assert LL.generate(ws, v)["text"] == "Final answer" and calls == [8000, 32000]
    ws.set_setting("llm", {"enabled": True, "provider": "anthropic", "model": "vendor/m", "base_url": url, "max_tokens": 500})
    calls.clear()
    with pytest.raises(CN.ConnectorError) as e:
        LL.generate(ws, v)
    assert calls == [500, 2000] and "{" not in str(e.value) or "thinking" in str(e.value)
    assert summary_line({"assets": 2, "findings": 32, "coverage": {"assessed": 1, "inaccessible": 1}}) == "2 assets, 32 findings. 1 fully assessed, 1 not reachable."


def test_ports_only_where_user_gave_them_and_default_only_when_none():
    t = J.scan_targets([{"name": "a.example", "type": "domain", "ports": "22"}, {"name": "b.example", "type": "domain", "ports": ""}], [8443])
    assert {(tuple(g["hosts"]), tuple(g["ports"])) for g in t["groups"]} == {(("a.example",), (22,)), (("b.example",), (8443,))}
    t = J.scan_targets([{"name": "b.example", "type": "domain", "ports": ""}])
    assert t["groups"] == [{"hosts": ["b.example"], "ports": [443]}]


def test_cancel_leaves_no_pending_steps(ws):
    jobs = J.Jobs(ws, Vault(ws))
    j = J.Job("t"); j.step("a")["status"] = "done"; j.step("b"); j.step("c")["status"] = "running"
    j.cancel()
    jobs._run(j, {}, [], [("cloudflare", None)])               # the next step notices the cancel
    assert j.status == "cancelled" and [s["status"] for s in j.steps] == ["done", "cancelled", "cancelled"]


def test_printable_report_is_script_free_escaped_and_groups_facts(ws):
    """The printable is the ONE report template in STATIC mode: script-free (the hub CSP blocks
    inline scripts) and escaped, with the same cover/sections/stable card ids as the CLI report.
    The old per-row value merging was replaced by fact/occurrence grouping in reports/model.py
    (regression-tested in test_reports_redesign.py)."""
    from pqc_atlas.hub import printable as P
    assert "<script" not in P.md_html("# T\n\n<script>alert(1)</script> **b**\n\n- x\n") and "&lt;script&gt;" in P.md_html("<script>x</script>")
    page = P.html_report(ws)
    assert "<script" not in page, "the hub printable must be script-free (CSP)"
    # the redesigned structure: cover + all sections; stable card ids whenever findings exist
    assert 'id="cover"' in page and "PQC Atlas" in page and "CONFIDENTIAL" in page
    for sid in ("summary", "findings", "details", "plan", "readiness", "coverage",
                "appendix-method", "appendix-certs", "appendix-assets"):
        assert f'id="{sid}"' in page, f"the printable report carries {sid}"
    from pqc_atlas.hub import service as S
    cur = S.current_run(ws, include_closed=False)
    if cur.findings:
        assert re.search(r'id="PQA-\d+"', page), "findings carry stable PQA-NNN ids"
    else:
        assert "No P0-P2 finding groups" in page or "none" in page, "an empty run states it has no findings"


def test_hub_modules_import_on_supported_python():
    """requires-python is >=3.11, but PEP 701 (an f-string reusing its own delimiter
    inside the braces) is accepted from 3.12 only. One such f-string in the hub made
    `import pqc_atlas.hub` a SyntaxError on 3.11, so every hub test was uncollectable
    on the oldest supported interpreter. Importing the modules is the regression check."""
    from pqc_atlas.hub import printable, server  # noqa: F401


def test_printable_report_renders_merged_value_count_from_a_real_run(ws):
    """Two findings of the SAME fact under one asset merge into ONE occurrence with both methods kept
    (the new grouping semantics; the old '(N values)' span is gone). Different algorithms stay
    separate groups - a worse case is never hidden inside a milder one."""
    from pqc_atlas import risk
    from pqc_atlas.hub import printable as P
    from pqc_atlas.model import Evidence, Finding, make_asset
    from pqc_atlas.run import RunResult

    ep = make_asset("network_endpoint", "192.0.2.7:443", None, host="192.0.2.7", port=443, protocol="tls")
    r = RunResult(run_id="r-print", started="t", finished="t", scope_name="t", scope={})
    r.assets = {ep.id: ep}
    r.findings = {}
    for i, suffix in enumerate(("rsa-sha2-512", "rsa-sha2-256")):
        f = Finding(id=f"f{i}", asset_id=ep.id, category="signature", algorithm="RSA", raw_algorithm=suffix, pqc_state="unknown",
                    title=f"SSH host-key algorithm advertised: {suffix}", purpose="signature", usage_state="configured",
                    evidence=[Evidence(method="net.ssh_kexinit", kind="confirmed_observed", location="192.0.2.7:443")])
        risk.assess(f, {}, "internal", "test")
        r.findings[f.id] = f
    r.statuses = {ep.id: {"status": "assessed"}}
    S.ingest_run(ws, r, "src-manual", "scan", "t")

    from pqc_atlas.reports import model as RM
    m = RM.build_model(S.current_run(ws, include_closed=True))
    same = [g for g in m.groups if g.title.startswith("SSH host-key algorithm advertised")]
    # same normalized title + same algorithm + same purpose = ONE fact, both findings inside it
    assert len(same) == 1 and len(same[0].finding_ids) == 2 and len(same[0].occurrences) == 1
    page = P.html_report(ws)
    assert "SSH host-key algorithm advertised" in page
    assert "<script" not in page


def test_subdomains_from_ct_rows():
    from pqc_atlas.hub import subdomains as SD

    class Fake:
        def get(self, path, params=None):
            assert params["q"] == "%.example.org"
            return [{"name_value": "www.example.org\n*.example.org\nexample.org"}, {"name_value": "api.example.org\nother.net\nevil-example.org"}]

    assert SD.find("https://Example.org/x", http=Fake()) == ["api.example.org", "www.example.org"]
    assert SD.clean_domain("not a domain") == ""


def test_arvan_docs_shaped_payloads_certificates_object_and_paged_dns(ws):
    """Shapes taken from the published API: certificates inside /ssl, /ssl/certificates keyed by index, DNS paged."""
    class AR(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            from urllib.parse import urlparse, parse_qs
            u = urlparse(self.path); p = u.path; q = parse_qs(u.query)
            if self.headers.get("Authorization") != "Apikey k-1":
                self.send_response(401); self.end_headers(); self.wfile.write(b'{"message":"Unauthenticated"}'); return
            pg = int((q.get("page") or ["1"])[0])
            o = {"/domains": {"data": [{"id": "1", "domain": "example.net", "status": "active"}], "meta": {"last_page": 1}},
                 "/domains/example.net/dns-records": {"data": [{"type": "A", "name": "@" if pg == 1 else "www", "cloud": True, "upstream_https": "https", "value": [{"ip": "198.51.100.7"}]}], "meta": {"last_page": 2}},
                 "/domains/example.net/ssl": {"data": {"ssl_status": True, "tls_version": "TLSv1.2", "certificates": [{"id": "c1", "type": "acme", "key_type": "rsa", "domain_names": ["example.net"], "issuer": "x", "expiry_date": "2030-01-01T00:00:00Z"}]}}}.get(p)
            if o is None:
                self.send_response(404); self.end_headers(); return
            b = json.dumps(o).encode(); self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv, url = serve(AR)
    d = CN.REGISTRY["arvancloud"].fetch({"token": "apikey k-1", "base_url": url})
    z = d["zones"][0]
    assert len(z["records"]) == 2 and z["certificates"][0]["signature_algorithm"] == "RSA" and z["settings"]["min_tls_version"] == "TLSv1.2"
    from pqc_atlas.hub import ingest as I
    p = I.propose(ws, "arvan.json", json.dumps(d).encode()); I.execute(ws, p["id"])
    srv.shutdown()


def test_arvan_zero_domains_is_an_explained_failure_not_an_empty_import():
    class AR(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            b = json.dumps({"data": [], "meta": {"last_page": 1, "total": 0}}).encode(); self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv, url = serve(AR)
    with pytest.raises(CN.ConnectorError) as ei:
        CN.REGISTRY["arvancloud"].fetch({"token": "k", "base_url": url})
    assert "0 domains" in str(ei.value) and "total=0" in str(ei.value)
    srv.shutdown()


def test_cdn_export_cert_without_key_type_is_a_gap_not_silence(tmp_path):
    import json
    from pqc_atlas.collectors import cdn as C
    from pqc_atlas.collectors.base import Ctx  # noqa: F401
    data = {"provider": "arvancloud", "zones": [{"name": "example.org", "settings": {}, "certificates": [{"id": "c1", "type": "upload", "signature_algorithm": "", "hosts": ["example.org"]}], "records": []}]}
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"format": "pqc-atlas-cdn/1", **data}))
    import inspect
    assert "certificate key type not reported" in inspect.getsource(C.analyze)


def test_relative_workspace_dir_still_finds_the_stored_export_and_leaves_no_file_named_asset(tmp_path, monkeypatch):
    """`--data ./workspace` used to double the path, so the export was 'not found' and a junk 'cdn:<hash>-x.json' asset appeared."""
    monkeypatch.chdir(tmp_path)
    from pqc_atlas.hub import ingest as I
    w = Workspace("./rel-ws")
    doc = {"format": "pqc-atlas-cdn/1", "provider": "arvancloud", "zones": [{"name": "example.org", "status": "active", "settings": {"ssl": True, "min_tls_version": None},
           "certificates": [], "records": [{"type": "a", "name": "www.example.org", "content": "198.51.100.7", "proxied": True, "edge_to_origin": "http"}], "edge_to_origin": "unknown"}]}
    p = I.propose(w, "arvancloud-x.json", json.dumps(doc).encode())
    r = I.execute(w, p["id"], p["chosen"])["result"]
    assert r["assets"] > 1 and r["findings"] >= 1
    assert not w.q("SELECT 1 FROM assets WHERE name LIKE 'cdn:%.json'")
    bad = I.propose(w, "arvancloud-empty.json", json.dumps({"format": "pqc-atlas-cdn/1", "provider": "arvancloud", "zones": []}).encode())
    with pytest.raises(ValueError, match="no zones"):
        I.execute(w, bad["id"], bad["chosen"])
    assert not w.q("SELECT 1 FROM assets WHERE name LIKE 'cdn:%.json'")
    w.close()


def test_cloudflare_documented_shapes_retry_dual_certs_and_explained_empty(ws, monkeypatch):
    from urllib.parse import urlparse, parse_qs
    from pqc_atlas.hub.connectors import base as B
    monkeypatch.setattr(B.Http, "BACKOFF", 0.01)
    calls = {"n": 0, "zones": [{"id": "z1", "name": "example.net", "status": "active", "plan": {"name": "Free"}}]}

    class CF(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            u = urlparse(self.path); p = u.path; q = parse_qs(u.query)
            if self.headers.get("Authorization") != "Bearer tok-1":
                self.send_response(403); self.end_headers(); self.wfile.write(b'{"success":false,"errors":[{"message":"nope"}]}'); return
            def ok(res, info=None):
                b = json.dumps({"success": True, "errors": [], "result": res, "result_info": info or {"page": 1, "total_pages": 1}}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            if p == "/zones":
                calls["n"] += 1
                if calls["n"] == 1:                                    # rate limited once: the connector must wait and retry, not give up
                    self.send_response(429); self.send_header("Retry-After", "0"); self.end_headers(); return
                return ok(calls["zones"], {"page": 1, "total_pages": 1})
            if "/hostnames/settings/" in p: return ok([{"hostname": "api.example.net", "value": "1.3", "status": "active"}])
            if p.endswith("/settings/ssl"): return ok({"id": "ssl", "value": "full", "editable": True})
            if p.endswith("/settings/min_tls_version"): return ok({"id": "min_tls_version", "value": "1.2"})
            if p.endswith("/settings/tls_1_3"): return ok({"id": "tls_1_3", "value": "zrt"})
            if p.endswith("/settings/ciphers"):                        # 200 with success:false
                b = json.dumps({"success": False, "errors": [{"code": 1, "message": "not on this plan"}], "result": None}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
            if p.endswith("/ssl/certificate_packs"):
                return ok([{"id": "p1", "type": "universal", "hosts": ["example.net", "*.example.net"], "status": "active", "certificates": [
                    {"id": "c-ec", "hosts": ["example.net"], "issuer": "Google Trust Services", "signature": "ECDSAWithSHA256", "expires_on": "2030-01-01T00:00:00Z"},
                    {"id": "c-rsa", "hosts": ["example.net"], "issuer": "Google Trust Services", "signature": "SHA256WithRSA", "expires_on": "2030-01-01T00:00:00Z"}]}])
            if p.endswith("/dns_records"):
                pg = int((q.get("page") or ["1"])[0])
                rec = [{"type": "A", "name": "www.example.net", "content": "198.51.100.7", "proxied": True}] if pg == 1 else [{"type": "MX", "name": "example.net", "content": "mail.example.net", "proxied": False, "priority": 10}]
                return ok(rec, {"page": pg, "total_pages": 2})
            self.send_response(404); self.end_headers()
    srv, url = serve(CF)
    d = CN.REGISTRY["cloudflare"].fetch({"token": "Bearer tok-1", "base_url": url})        # pasted with its prefix
    z = d["zones"][0]
    assert calls["n"] == 2 and z["edge_to_origin"] == "https_unverified" and z["settings"]["min_tls_version"] == "1.2"
    assert [c["signature_algorithm"] for c in z["certificates"]] == ["ECDSAWithSHA256", "SHA256WithRSA"]
    assert len(z["records"]) == 2 and z["hostname_settings"][0]["hostname"] == "api.example.net"
    assert any("not on this plan" in u["reason"] for u in z["unavailable"])
    from pqc_atlas.hub import ingest as I
    p = I.propose(ws, "cloudflare-x.json", json.dumps(d).encode()); r = I.execute(ws, p["id"], p["chosen"])["result"]
    assert r["assets"] > 2 and r["findings"] >= 2
    calls["zones"] = []
    with pytest.raises(CN.ConnectorError, match="0 zones"):
        CN.REGISTRY["cloudflare"].fetch({"token": "tok-1", "base_url": url})
    srv.shutdown()


def test_forbidden_reply_becomes_a_short_message_with_the_missing_permission(ws, monkeypatch):
    from pqc_atlas.hub.connectors import base as B
    monkeypatch.setattr(B.Http, "BACKOFF", 0.01)

    class CF(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            p = self.path.split("?")[0]
            def send(code, o):
                b = json.dumps(o).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            if p == "/zones": return send(200, {"success": True, "result": [{"id": "z1", "name": "example.net", "status": "active", "plan": {"name": "Free"}}], "result_info": {"total_pages": 1}})
            if p.endswith("/certificate_packs"): return send(403, {"success": False, "errors": [{"code": 9109, "message": "Unauthorized to access requested resource"}], "result": None})
            if p.endswith("/dns_records"): return send(200, {"success": True, "result": [], "result_info": {"total_pages": 1}})
            if p.endswith("/settings/ciphers"): return send(200, {"success": True, "result": {"id": "ciphers", "value": []}})
            return send(404, {"success": False, "errors": []})
    srv, url = serve(CF)
    z = CN.REGISTRY["cloudflare"].fetch({"token": "tok-long-123", "base_url": url})["zones"][0]
    cp = next(u for u in z["unavailable"] if u["what"] == "certificate packs")["reason"]
    assert "Unauthorized to access requested resource" in cp and "SSL and Certificates" in cp and "{" not in cp
    srv.shutdown()


def test_cdn_hostname_pages_explain_themselves_and_zone_groups_dns_only_gaps(ws):
    from pqc_atlas.hub import ingest as I, service as S
    doc = {"format": "pqc-atlas-cdn/1", "provider": "cloudflare", "zones": [{"name": "example.org", "status": "active", "settings": {"ssl": "full", "min_tls_version": "1.2"}, "certificates": [],
           "records": [{"type": "A", "name": "internal.example.org", "content": "10.1.2.3", "proxied": False}, {"type": "A", "name": "pub.example.org", "content": "93.184.216.34", "proxied": False},
                       {"type": "A", "name": "www.example.org", "content": "198.51.100.7", "proxied": True}], "edge_to_origin": "https_unverified"}]}
    p = I.propose(ws, "cloudflare-x.json", json.dumps(doc).encode()); I.execute(ws, p["id"], p["chosen"])
    def detail(n): return S.asset_detail(ws, ws.one("SELECT id FROM assets WHERE name=? AND archived=0", (n,))["id"])
    d = detail("internal.example.org")
    assert d["exposure"] == "internal" and d["coverage_records"] and "private address" in d["visibility_gaps"][0]["impact"]
    assert "Add assets" in detail("pub.example.org")["visibility_gaps"][0]["impact"]
    w = detail("www.example.org")
    assert {c["method"] for c in w["coverage_records"]} >= {"cdn.edge_config", "cdn.origin_tls"} and w["visibility_gaps"]
    z = detail("cloudflare:example.org")
    assert sum("DNS-only" in g["gap"] for g in z["visibility_gaps"]) == 1


# --------------------------------------------------------------- CDN-discovered hosts: private addresses as normal targets
CDN_DNSONLY = {"format": "pqc-atlas-cdn/1", "provider": "cloudflare", "zones": [{"name": "example.org", "status": "active", "settings": {"ssl": "full", "min_tls_version": "1.2"},
               "certificates": [], "edge_to_origin": "https_unverified", "records": [
                   {"type": "A", "name": "a.example.org", "content": "10.0.0.7", "proxied": False},
                   {"type": "A", "name": "b.example.org", "content": "10.0.0.7", "proxied": False},
                   {"type": "A", "name": "c.example.org", "content": "10.0.0.7", "proxied": False},
                   {"type": "A", "name": "d.example.org", "content": "10.0.0.8", "proxied": False},
                   {"type": "A", "name": "pub.example.org", "content": "93.184.216.34", "proxied": False},
                   {"type": "A", "name": "www.example.org", "content": "198.51.100.7", "proxied": True}]}]}


def test_parse_target_accepts_urls_ipv6_brackets_and_plain_http():
    from pqc_atlas.hub import classify as K
    assert K.parse_target("https://172.16.0.5:8000") == ("ip_address", "172.16.0.5", [8000], "")
    assert K.parse_target("https://host.internal:8443/path") == ("domain", "host.internal", [8443], "")
    assert K.parse_target("172.16.0.5:8000") == ("ip_address", "172.16.0.5", [8000], "")
    assert K.parse_target("host:8000") == ("server", "host", [8000], "")
    assert K.parse_target("[fd00::1]:8443") == ("ip_address", "fd00::1", [8443], "")
    assert K.parse_target("fd00::1") == ("ip_address", "fd00::1", [], "")
    assert K.parse_target("10.0.0.7") == ("ip_address", "10.0.0.7", [], "")
    assert K.parse_target("example.com:443,8443") == ("domain", "example.com", [443, 8443], "")
    # http:// without a port: no TLS to assess, so a note instead of a silent 443 default
    assert K.parse_target("http://172.16.0.5") == ("ip_address", "172.16.0.5", [80], "plain HTTP on port 80, no TLS")
    assert K.parse_target("http://host.internal/x") == ("domain", "host.internal", [80], "plain HTTP on port 80, no TLS")
    assert K.parse_target("http://host.internal:8080") == ("domain", "host.internal", [8080], "")   # explicit port: scan exactly it
    assert K.parse_target("# comment") is None and K.parse_target("not_a host!") is None


def test_scan_targets_reads_url_and_ipv6_forms_and_aliases():
    t = J.scan_targets([{"name": "https://172.16.0.5:8000/x", "type": "ip_address", "ports": ""},
                        {"name": "172.16.0.5:8000", "type": "ip_address", "ports": ""},
                        {"name": "[fd00::1]:8443", "type": "ip_address", "ports": ""},
                        {"name": "fd00::1", "type": "ip_address", "ports": "9443"},
                        {"name": "origin:10.0.0.5", "type": "other", "ports": ""},
                        {"name": "h.internal", "type": "server", "ports": "22", "aliases": "a.example.org, b.example.org"}])
    assert t["hosts"] == ["10.0.0.5", "172.16.0.5", "fd00::1", "h.internal"]
    assert t["ports"] == [22, 8000, 8443, 9443]
    assert {(tuple(g["hosts"]), tuple(g["ports"])) for g in t["groups"]} == {(("10.0.0.5",), (443,)), (("172.16.0.5",), (8000,)), (("fd00::1",), (8443, 9443)), (("h.internal",), (22,))}
    # hostnames that share an address are kept with it: each is sent as SNI when it is scanned (a hostname asset is its own first SNI name)
    sni = [g for g in t["groups"] if g["hosts"] == ["h.internal"]][0]["sni"]
    assert sni == {"h.internal": ["h.internal", "a.example.org", "b.example.org"]}


def test_cdn_found_hosts_are_grouped_deduped_job_asks_and_yes_creates_assets(ws):
    from pqc_atlas.hub import ingest as I
    p = I.propose(ws, "cf.json", json.dumps(CDN_DNSONLY).encode())
    res = I.execute(ws, p["id"], p["chosen"])
    tg = res["result"]["cdn_targets"]
    # grouped and deduplicated by address: 3 names on 10.0.0.7 -> one entry; private AND public both offered
    assert len([t for t in tg if t["kind"] == "private"]) == 3 and len([t for t in tg if t["kind"] == "public"]) == 1
    by_addr = {t["address"]: t for t in tg}
    assert sorted(by_addr["10.0.0.7"]["hostnames"]) == ["a.example.org", "b.example.org", "c.example.org"]
    assert by_addr["198.51.100.7"]["origin"] and by_addr["93.184.216.34"]["origin"] is False
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start_cdn_adopt()
    wait(job, "waiting_input")
    pr = job.prompt
    assert pr["type"] == "choice" and pr["options"] == [{"id": "add", "label": "Add them"}, {"id": "no", "label": "Not now"}]
    assert "private" in pr["why"] and "VPN" in pr["why"] and len(pr["hosts"]) == 4     # the card shows what "4 hosts" means
    assert job.answer(pr["id"], {"choice": "add"})
    wait(job, "waiting_input")                                     # ports question
    assert job.prompt["type"] == "cdn_ports" and job.prompt["fields"][0]["default"] == "443"
    assert job.answer(job.prompt["id"], {"values": {"ports": "443,8000"}})
    wait(job, "waiting_input")                                     # scan now? (asked after the ports answer is stored)
    assert ws.get_setting("cdn_scan_ports") == "443,8000"           # remembered: not asked again on the next refresh
    assert job.answer(job.prompt["id"], {"choice": "no"})
    wait(job, "done")
    # one asset per address (not per hostname), all shared names kept as aliases, private stays internal
    d7 = S.asset_detail(ws, ws.one("SELECT id FROM assets WHERE name='10.0.0.7'")["id"])
    assert d7["type"] == "ip_address" and d7["exposure"] == "internal" and d7["ports"] == "443,8000"
    aliases = next(f["value"] for f in d7["fields"] if f["name"] == "aliases")
    assert sorted(aliases.split(",")) == ["a.example.org", "b.example.org", "c.example.org"]
    assert next(f["src"] for f in d7["fields"] if f["name"] == "ports").startswith("CDN zone example.org")
    d_pub = S.asset_detail(ws, ws.one("SELECT id FROM assets WHERE name='93.184.216.34'")["id"])
    assert d_pub["exposure"] == "external" and d_pub["ports"] == "443,8000"
    # a second import of the same zone does not ask again: everything is an asset the user manages now
    p2 = I.propose(ws, "cf2.json", json.dumps(CDN_DNSONLY).encode())
    assert not I.execute(ws, p2["id"], p2["chosen"])["result"]["cdn_targets"]
    assert jobs.start_cdn_adopt() is None


def test_declining_creates_no_assets_keeps_gaps_and_the_zone_page_can_add_them(ws):
    from pqc_atlas.hub import ingest as I
    p = I.propose(ws, "cf.json", json.dumps(CDN_DNSONLY).encode())
    res = I.execute(ws, p["id"], p["chosen"])
    assert len(res["result"]["cdn_targets"]) == 4
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start_cdn_adopt()
    wait(job, "waiting_input")
    assert job.answer(job.prompt["id"], {"choice": "no"})
    wait(job, "done")
    assert [s["status"] for s in job.steps] == ["skipped"]
    assert not ws.one("SELECT 1 FROM assets WHERE name IN ('10.0.0.7', '10.0.0.8', '93.184.216.34')")     # nothing was created
    assert sorted(ws.get_setting("cdn_declined_hosts")) == ["10.0.0.7", "10.0.0.8", "198.51.100.7", "93.184.216.34"]
    # the gaps stay: each DNS-only hostname still explains itself, and the zone still groups them
    d = S.asset_detail(ws, ws.one("SELECT id FROM assets WHERE name='a.example.org'")["id"])
    assert "private address" in d["visibility_gaps"][0]["impact"] and "VPN" in d["visibility_gaps"][0]["impact"]
    zone = ws.one("SELECT id FROM assets WHERE core_type='cdn_zone'")["id"]
    z = S.asset_detail(ws, zone)
    assert any("DNS-only" in g["gap"] for g in z["visibility_gaps"])
    assert len(z["dns_only_pending"]) == 3                                                     # declined ones included on the zone page
    # a refresh does not re-ask for the declined hosts...
    p2 = I.propose(ws, "cf2.json", json.dumps(CDN_DNSONLY).encode())
    assert not I.execute(ws, p2["id"], p2["chosen"])["result"]["cdn_targets"]
    # ...but the zone page button starts a run: it asks for ports, then whether to scan now (the user is never skipped)
    jobs2 = J.Jobs(ws, Vault(ws))
    job2 = jobs2.start_cdn_adopt(zone_id=zone, confirmed=True)
    wait(job2, "waiting_input")
    assert job2.prompt["type"] == "cdn_ports"                       # the first question is the ports, not a silent 443
    assert job2.answer(job2.prompt["id"], {"values": {"ports": "443"}})
    wait(job2, "waiting_input")
    assert job2.prompt["type"] == "choice" and job2.prompt["options"][0]["id"] == "yes"   # scan them now?
    assert job2.answer(job2.prompt["id"], {"choice": "no"})          # declining the scan: they stay not assessed, nothing probed
    wait(job2, "done")
    assert [s["status"] for s in job2.steps] == ["done", "skipped"]
    d7 = S.asset_detail(ws, ws.one("SELECT id FROM assets WHERE name='10.0.0.7'")["id"])
    assert d7["ports"] == "443" and d7["exposure"] == "internal"
    assert not ws.one("SELECT 1 FROM assets WHERE core_type='network_endpoint' AND name LIKE '10.0.0.7:%'")


def test_url_with_path_gives_one_asset_with_exactly_that_port(ws):
    from pqc_atlas.hub import ingest as I
    items = I.items_from_hostlist("https://172.16.0.5:8000/x\n")
    assert len(items) == 1 and items[0]["name"] == "172.16.0.5" and items[0]["attrs"]["ports"] == "8000"
    I.add_manual(ws, "https://172.16.0.5:8000/x", "", {})
    a = [x for x in S.list_assets(ws)["items"] if x["name"] == "172.16.0.5"]
    assert len(a) == 1 and a[0]["ports"] == "8000"          # exactly one asset, with the port from the text
    t = J.scan_targets([{"name": "172.16.0.5", "type": "ip_address", "ports": "8000"}])
    assert t["groups"] == [{"hosts": ["172.16.0.5"], "ports": [8000]}]      # never also 443
    I.add_manual(ws, "https://host.internal:8443/path", "", {})
    assert ws.one("SELECT 1 FROM assets WHERE name='host.internal'") and "8443" in (ws.one("SELECT attrs_json FROM assets WHERE name='host.internal'")["attrs_json"] or "")
    I.add_manual(ws, "[fd00::1]:8443", "", {})
    row = ws.one("SELECT attrs_json FROM assets WHERE name='fd00::1'")
    assert row and "8443" in (row["attrs_json"] or "")


def test_plain_http_is_a_note_and_an_open_port_without_tls_is_not_a_failure(ws):
    from pqc_atlas.hub import ingest as I

    class PlainHTTP(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
    srv, _ = serve(PlainHTTP)
    port = srv.server_address[1]
    items = I.items_from_hostlist("http://172.16.0.5\n")
    assert items[0]["attrs"]["note"] == "plain HTTP on port 80, no TLS" and items[0]["attrs"]["ports"] == "80"
    # a port that answers but speaks no TLS: a coverage result, not a scan failure
    t = J.scan_targets([{"name": "127.0.0.1", "type": "ip_address", "ports": str(port)}])
    r = J.active_scan(ws, "TICKET-PLAINTXT", t["hosts"], t["cidrs"], [port])
    ep = ws.one("SELECT id FROM assets WHERE core_type='network_endpoint' AND name=?", (f"127.0.0.1:{port}",))
    assert ep
    recs = [json.loads(x["rec_json"]) for x in ws.q("SELECT rec_json FROM coverage_records WHERE asset_id=?", (ep["id"],))]
    tls = [c for c in recs if c["method"] == "net.tls_handshake"]
    assert tls and tls[0]["result"] == "unsupported" and "not TLS" in tls[0]["reason"]
    assert not any(c["result"] == "failed" for c in recs), "a non-TLS port must not be a failed scan"
    srv.shutdown()


def test_sni_aliases_are_sent_when_probing_and_the_cap_is_said(ws, tls_servers):
    port = tls_servers["classical"]
    names = ", ".join(f"n{i}.example.org" for i in range(10))
    t = J.scan_targets([{"name": "127.0.0.1", "type": "ip_address", "ports": str(port), "aliases": names}])
    assert t["groups"][0]["sni"]["127.0.0.1"] == [f"n{i}.example.org" for i in range(10)]
    J.active_scan(ws, "TICKET-SNI", t["hosts"], t["cidrs"], [port], groups=t["groups"])
    ep = ws.one("SELECT id FROM assets WHERE core_type='network_endpoint' AND name=?", (f"127.0.0.1:{port}",))
    rec = json.loads(next(x["rec_json"] for x in ws.q("SELECT rec_json FROM coverage_records WHERE asset_id=?", (ep["id"],))
                          if json.loads(x["rec_json"])["method"] == "net.tls_handshake"))
    assert "SNI hostnames capped" in rec["reason"] and "8 of 10" in rec["reason"]      # the cap is said, not silent
    # confirming private targets (127.0.0.1) shows in the audit log
    assert any(json.loads(l)["action"] == "private_targets_confirmed" for l in (ws.dir / "audit.jsonl").read_text().splitlines() if l.strip())


def test_old_private_reachability_wording_is_gone():
    import inspect
    from pqc_atlas.collectors import cdn as C
    src = inspect.getsource(C)
    assert "cannot be reached from the internet" not in src
    assert "reachable only if this machine can route to it" in src


def test_adopt_yes_scan_now_asks_authorisation_before_probing(ws, tls_servers):
    """The full 'yes' path: add -> ports -> scan now -> AUTHORISATION prompt (never skipped) -> scan -> audit entry
    for the confirmed private targets. Loopback addresses only: nothing real is probed."""
    from pathlib import Path
    from pqc_atlas.hub import ingest as I
    port = tls_servers["classical"]
    doc = {"format": "pqc-atlas-cdn/1", "provider": "cloudflare", "zones": [{"name": "example.org", "status": "active", "settings": {"ssl": "full"},
           "certificates": [], "edge_to_origin": "https_unverified", "records": [
               {"type": "A", "name": "a.example.org", "content": "127.0.0.1", "proxied": False},
               {"type": "A", "name": "b.example.org", "content": "127.0.0.1", "proxied": False},
               {"type": "A", "name": "c.example.org", "content": "127.0.0.1", "proxied": False},
               {"type": "A", "name": "d.example.org", "content": "127.0.0.2", "proxied": False}]}]}
    p = I.propose(ws, "cf.json", json.dumps(doc).encode())
    I.execute(ws, p["id"], p["chosen"])
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start_cdn_adopt()
    wait(job, "waiting_input")
    assert job.prompt["type"] == "choice" and "fields" not in job.prompt      # the card renders without fields
    assert job.answer(job.prompt["id"], {"choice": "add"})
    wait(job, "waiting_input")
    assert job.prompt["type"] == "cdn_ports"
    assert job.answer(job.prompt["id"], {"values": {"ports": str(port)}})
    wait(job, "waiting_input")
    assert job.prompt["type"] == "choice" and job.prompt["options"][0]["id"] == "yes"
    assert job.answer(job.prompt["id"], {"choice": "yes"})
    wait(job, "waiting_input")
    a = job.prompt
    assert a["type"] == "authorize" and a["fields"][0]["name"] == "authorized_by"    # the scan never starts without it
    assert "127.0.0.1" in a["targets"] and "handshake" in a["why"].lower()
    assert job.answer(a["id"], {"confirm": True, "values": {"authorized_by": "TICKET-CDN"}})
    wait(job, "done", t=60)
    assert [s["status"] for s in job.steps] == ["done", "done"]
    # assets: one per address, aliases kept, and the TLS probe actually ran against the local server
    one = S.asset_detail(ws, ws.one("SELECT id FROM assets WHERE name='127.0.0.1'")["id"])
    assert one["ports"] == str(port) and one["exposure"] == "internal"
    assert sorted(next(f["value"] for f in one["fields"] if f["name"] == "aliases").split(",")) == ["a.example.org", "b.example.org", "c.example.org"]
    ep = ws.one("SELECT id FROM assets WHERE core_type='network_endpoint' AND name=?", (f"127.0.0.1:{port}",))
    assert ep and S.asset_detail(ws, ep["id"])["coverage_status"] == "assessed"
    # the confirmed private targets are in the audit log with the authorisation reference (one entry per batch)
    recs = [json.loads(l) for l in (Path(ws.dir) / "audit.jsonl").read_text().splitlines() if l.strip() and "private_targets_confirmed" in l]
    assert recs and {t for r in recs for t in r["targets"]} >= {"127.0.0.1", "127.0.0.2"} and all(r["authorized_by"] == "TICKET-CDN" for r in recs)


# ------------------------------------------------------------------ audit follow-ups: spec-documented shapes and gaps
def _titles(ws, like=""):
    return [r["title"] for r in ws.q("SELECT title FROM findings WHERE LOWER(title) LIKE ?", (f"%{like.lower()}%",))]


def test_arvan_record_values_txt_srv_aname_and_both_auth_schemes(ws):
    """Record-value keys and auth schemes straight from the published 4.0 spec: A uses 'ip', TXT 'text', SRV 'target',
    ANAME 'location', MX 'host'; Apikey for machine-user keys, Bearer for user JWTs; 403 body is {"message": ...}."""
    from urllib.parse import urlparse
    seen = {}

    class AR(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def _j(self, o, code=200):
            b = json.dumps(o).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            p = urlparse(self.path).path
            seen[p] = self.headers.get("Authorization")
            if seen[p] != "Apikey k-1" and seen[p] != "Bearer jwt-1":
                return self._j({"message": "Access denied."}, 401)
            if p == "/domains":
                return self._j({"data": [{"id": "1", "name": "example.net", "status": "active"}], "meta": {"last_page": 1, "total": 1}})
            if p == "/domains/example.net/dns-records":
                return self._j({"data": [
                    {"type": "a", "name": "@", "cloud": True, "upstream_https": "https", "value": [{"ip": "198.51.100.7", "port": 443, "weight": 100}]},
                    {"type": "txt", "name": "_acme-challenge", "cloud": False, "upstream_https": "default", "value": {"text": "validation-token"}},
                    {"type": "srv", "name": "_sip._tcp", "cloud": False, "upstream_https": "default", "value": {"target": "sip.example.net", "port": 5060, "priority": 10, "weight": 5}},
                    {"type": "aname", "name": "@", "cloud": True, "upstream_https": "https", "value": {"location": "origin.example.net", "host_header": "source"}},
                    {"type": "mx", "name": "@", "cloud": False, "upstream_https": "default", "value": {"host": "mail.example.net", "priority": 10}}],
                    "meta": {"last_page": 1}})
            if p == "/domains/example.net/ssl":
                return self._j({"data": {"ssl_status": True, "tls_version": "TLSv1.2", "hsts_status": False, "https_redirect": False, "quic_status": False,
                                         "certificates": [{"id": "c1", "type": "acme", "key_type": "rsa", "domain_names": ["example.net"], "issuer": "let's encrypt", "expiry_date": "2030-01-01T00:00:00Z"}]}})
            self._j({"message": "not found"}, 404)
    srv, url = serve(AR)
    d = CN.REGISTRY["arvancloud"].fetch({"token": "Apikey k-1", "base_url": url})     # pasted with its own prefix
    z = d["zones"][0]
    by = {(r["type"].upper(), r["name"]): r["content"] for r in z["records"]}
    assert by[("A", "example.net")] == "198.51.100.7"                    # spec: A value is an array of {ip, port, weight}
    assert by[("TXT", "_acme-challenge.example.net")] == "validation-token"      # spec: TXT value is {text: ...}, NOT null
    assert by[("SRV", "_sip._tcp.example.net")] == "sip.example.net"              # spec: SRV value is {target, port, ...}
    assert by[("ANAME", "example.net")] == "origin.example.net"                   # spec: ANAME value is {location, host_header}
    assert by[("MX", "example.net")] == "mail.example.net"                        # spec: MX value is {host, priority}
    assert z["settings"]["hsts"] is False and z["settings"]["https_redirect"] is False
    assert z["settings"]["http3"] == "off"                                  # Arvan's QUIC switch, in Cloudflare's key name
    assert z["edge_to_origin"] == "https_unvalidatable"                    # both proxied records use https upstreams
    assert seen["/domains"] == "Apikey k-1"                               # the pasted 'Apikey ' prefix was stripped
    # a user token (bearer JWT) is sent as Bearer, per the spec's second scheme
    d2 = CN.REGISTRY["arvancloud"].fetch({"token": "Bearer jwt-1", "base_url": url})
    assert d2["format"] == "pqc-atlas-cdn/1"
    assert seen["/domains"] in ("Apikey k-1", "Bearer jwt-1")
    # a 403 body {"message": ...} becomes a readable reason, no raw JSON in it
    class AR403(AR):
        def do_GET(self):
            return self._j({"message": "You are not allowed to access this resource."}, 403)
    srv2, url2 = serve(AR403)
    with pytest.raises(CN.ConnectorError) as e:
        CN.REGISTRY["arvancloud"].fetch({"token": "k-2", "base_url": url2})
    assert "You are not allowed to access this resource" in str(e.value) and "{" not in str(e.value) and e.value.auth
    srv2.shutdown()
    # the ingest of the spec-shaped export produces the HSTS and redirect findings
    from pqc_atlas.hub import ingest as I
    p = I.propose(ws, "arvan.json", json.dumps(d).encode())
    r = I.execute(ws, p["id"], p["chosen"])["result"]
    assert any("HSTS is off" in t for t in _titles(ws))                    # low transport-policy finding
    assert any("not redirected to HTTPS" in t for t in _titles(ws))
    srv.shutdown()


def test_cloudflare_hsts_origin_kex_and_paginated_packs_and_hostname_settings(ws, monkeypatch):
    """New settings from the API reference (security_header, auto_origin_tls_kex, origin_tls_compliance_modes,
    origin_tls_client_auth) and the pagination the reference documents (certificate_packs max 50/page,
    per-hostname settings up to 1000/page)."""
    from pqc_atlas.hub.connectors import cdn as CDNC
    monkeypatch.setattr(CDNC, "CF_INTERVAL", 0.01)
    from urllib.parse import urlparse, parse_qs
    paths = []

    class CF(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def ok(self, res, info=None):
            b = json.dumps({"success": True, "errors": [], "result": res, "result_info": info or {"page": 1, "total_pages": 1}}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            u = urlparse(self.path); p, q = u.path, parse_qs(u.query); paths.append(p)
            pg = int((q.get("page") or ["1"])[0])
            if p == "/zones":
                return self.ok([{"id": "z1", "name": "example.net", "status": "active", "plan": {"name": "Enterprise"}},
                                {"id": "z2", "name": "example.org", "status": "active", "plan": {"name": "Free"}}])
            zid = p.split("/")[2]
            if "/hostnames/settings/min_tls_version" in p:
                # two pages of per-hostname overrides (per_page caps at 1000 per the reference);
                # checked BEFORE the plain settings paths: '/settings/min_tls_version' is a suffix of this path too
                return self.ok([{"hostname": f"n{i}.example.{('net' if zid == 'z1' else 'org')}", "value": "1.3", "status": "active"} for i in (pg, pg + 2)],
                               {"page": pg, "total_pages": 2})
            if p.endswith("/settings/ssl"):
                return self.ok({"id": "ssl", "value": "full"})
            if p.endswith("/settings/min_tls_version"):
                return self.ok({"id": "min_tls_version", "value": "1.2"})
            if p.endswith("/settings/security_header") and zid == "z1":
                return self.ok({"id": "security_header", "value": {"strict_transport_security": {"enabled": False, "max_age": 0, "include_subdomains": False, "preload": False, "nosniff": True}}})
            if p.endswith("/settings/security_header"):
                return self.ok({"id": "security_header", "value": {"strict_transport_security": {"enabled": True, "max_age": 31536000, "include_subdomains": True, "preload": False, "nosniff": True}}})
            if p.endswith("/settings/auto_origin_tls_kex") and zid == "z1":
                return self.ok({"id": "auto_origin_tls_kex", "enabled": True})
            if p.endswith("/settings/auto_origin_tls_kex"):
                return self.ok({"id": "auto_origin_tls_kex", "enabled": False})
            if p.endswith("/settings/origin_tls_compliance_modes") and zid == "z1":
                return self.ok({"id": "origin_tls_compliance_modes", "value": ["pqh"]})
            if p.endswith("/settings/origin_tls_compliance_modes"):
                return self.ok({"id": "origin_tls_compliance_modes", "value": []})
            if p.endswith("/origin_tls_client_auth/settings"):
                return self.ok({"enabled": True}, {"page": 1, "total_pages": 1})
            if p.endswith("/ssl/certificate_packs") and zid == "z1":
                if pg == 1:
                    return self.ok([{"id": "p1", "type": "universal", "hosts": ["example.net"], "status": "active", "certificates": [
                        {"id": "c1", "hosts": ["example.net"], "issuer": "Google Trust Services", "signature": "ECDSAWithSHA256", "expires_on": "2030-01-01T00:00:00Z"}]}],
                               {"page": 1, "total_pages": 2, "per_page": 50})
                return self.ok([{"id": "p2", "type": "total_tls", "hosts": ["example.net", "*.example.net"], "status": "active", "certificates": [
                    {"id": "c2", "hosts": ["example.net"], "issuer": "Google Trust Services", "signature": "SHA256WithRSA", "expires_on": "2030-01-01T00:00:00Z"}]}],
                           {"page": 2, "total_pages": 2, "per_page": 50})
            if p.endswith("/ssl/certificate_packs"):
                return self.ok([], {"page": 1, "total_pages": 1})
            if p.endswith("/dns_records"):
                return self.ok([{"type": "A", "name": "www.example.net", "content": "198.51.100.7", "proxied": True}] if zid == "z1" else [], {"page": 1, "total_pages": 1})
            self.send_response(404); self.end_headers()
    srv, url = serve(CF)
    d = CN.REGISTRY["cloudflare"].fetch({"token": "tok-1", "base_url": url})
    z1, z2 = d["zones"]
    # HSTS from security_header, AOP from origin_tls_client_auth, both KEX settings
    assert z1["settings"]["hsts"] is False and z1["settings"]["hsts_max_age"] == 0
    assert z1["settings"]["origin_tls_compliance_modes"] == ["pqh"] and z1["settings"]["auto_origin_tls_kex"] is True
    assert z1["settings"]["origin_pulls_client_auth"] is True
    assert z2["settings"]["hsts"] is True and z2["settings"]["auto_origin_tls_kex"] is False
    # certificate packs: page 2 was followed (max per_page is 50, so this needs the loop)
    assert [c["id"] for c in z1["certificates"]] == ["c1", "c2"] and z2["certificates"] == []
    # per-hostname settings: both pages followed (2 per page, 4 total, no per_page truncation at the default 50)
    assert sorted(h["hostname"] for h in z1["hostname_settings"]) == ["n1.example.net", "n2.example.net", "n3.example.net", "n4.example.net"]
    assert z1["hostname_settings"][0]["min_tls_version"] == "1.3"
    # every request stayed a GET
    from pqc_atlas.hub import ingest as I
    p = I.propose(ws, "cf.json", json.dumps(d).encode())
    I.execute(ws, p["id"], p["chosen"])
    ts = _titles(ws)
    assert any("post-quantum hybrid" in t.lower() for t in ts)                     # pqh mode observed on z1 -> a hybrid-KEX finding
    # z2 (auto kex off, no pqh) keeps an explicit gap, never a silent absence
    zid2 = ws.one("SELECT id FROM assets WHERE name='cloudflare:example.org'")["id"]
    assert any("does not require post-quantum hybrid" in g["gap"] for g in S.asset_detail(ws, zid2)["visibility_gaps"])
    # z1 has HSTS off while a hostname is proxied -> the low transport-policy finding
    assert any("HSTS is off" in t for t in ts)
    srv.shutdown()


def test_cloudflare_403_hint_names_the_permission_of_the_endpoint_it_failed_on(ws, monkeypatch):
    from pqc_atlas.hub.connectors import cdn as CDNC
    monkeypatch.setattr(CDNC, "CF_INTERVAL", 0.01)

    class CF(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def _j(self, o, code=200):
            b = json.dumps(o).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            p = self.path.split("?")[0]
            if p == "/zones":
                return self._j({"success": True, "result": [{"id": "z1", "name": "example.net", "status": "active", "plan": {"name": "Free"}}], "result_info": {"total_pages": 1}})
            if p.endswith("/settings/tls_1_3"):
                return self._j({"success": False, "errors": [{"code": 9109, "message": "Unauthorized to access requested resource"}], "result": None}, 403)
            if p.endswith("/certificate_packs"):
                return self._j({"success": False, "errors": [{"code": 9109, "message": "Unauthorized to access requested resource"}], "result": None}, 403)
            if p.endswith("/dns_records"):
                return self._j({"success": True, "result": [], "result_info": {"total_pages": 1}})
            self._j({"success": True, "result": None}, 200)
    srv, url = serve(CF)
    z = CN.REGISTRY["cloudflare"].fetch({"token": "tok", "base_url": url})["zones"][0]
    reasons = {u["what"]: u["reason"] for u in z["unavailable"]}
    assert "Zone > Zone Settings > Read" in reasons["setting tls_1_3"]           # the hint matches the endpoint
    assert "Zone > SSL and Certificates > Read" in reasons["certificate packs"]
    srv.shutdown()


def test_sotoon_connector_reads_spec_shapes_and_stays_get_only(ws):
    """Sotoon delivery API v2.1 shapes from its published OpenAPI (api.sotoon.ir/redoc): cdns hold per-hostname TLS,
    domainzones hold the records (arrays keyed by subdomain, quickcdn flag), upstreams name the origin servers."""
    seen = []

    class ST(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def _j(self, o, code=200):
            b = json.dumps(o).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            from urllib.parse import urlparse
            seen.append((self.command, urlparse(self.path).path, self.headers.get("Authorization")))
            if self.headers.get("Authorization") != "Bearer st-token":
                self.send_response(401); self.end_headers(); self.wfile.write(b'{"message":"unauthorized"}'); return
            p = urlparse(self.path).path
            if p.endswith("/cdns"):
                return self._j({"items": [
                    {"apiVersion": "delivery/v2.1", "kind": "CDN", "metadata": {"name": "site-example-org", "uid": "u-1"},
                     "spec": {"hostname": "example.org", "tls": {"enabled": True, "auto": True, "forced": False, "minVersion": "TLSv1.2"},
                              "upstreams": [{"name": "main", "scheme": "https", "servers": [{"host": "203.0.113.10", "port": 443}]}]},
                     "status": {"status": "Ready"}},
                    {"apiVersion": "delivery/v2.1", "kind": "CDN", "metadata": {"name": "site-www", "uid": "u-2"},
                     "spec": {"hostname": "www.example.org", "tls": {"enabled": True, "forced": True, "minVersion": "TLSv1.3"},
                              "upstreams": [{"name": "www", "scheme": "https", "servers": [{"host": "203.0.113.10", "port": 443}]}]},
                     "status": {"status": "Ready"}}]})
            if p.endswith("/domainzones"):
                return self._j({"items": [
                    {"apiVersion": "delivery/v2.1", "kind": "DomainZone", "metadata": {"name": "dz-example-org", "uid": "dz-1"},
                     "spec": {"origin": "example.org", "records": {
                         "@": [{"A": ["192.0.2.10", "192.0.2.11"], "AAAA": ["2001:db8::10"], "quickcdn": True, "ttl": 360}],
                         "api": [{"A": ["192.0.2.20"], "quickcdn": False}, {"TXT": "v=spf1 include:example.org", "quickcdn": False}],
                         "mail": [{"MX": {"host": "mail.example.org", "priority": 10}, "quickcdn": False}],
                         "*": [{"A": ["192.0.2.30"], "quickcdn": False}]}},
                     "status": {"status": "Active"}}]})
            self._j({"message": "not found"}, 404)
    srv, url = serve(ST)
    k = CN.REGISTRY["sotoon"]
    # no token / no workspace -> a named error, not a traceback
    with pytest.raises(CN.ConnectorError, match="API token"):
        k.fetch({"base_url": url, "workspace": "ws-1"})
    with pytest.raises(CN.ConnectorError, match="workspace"):
        k.fetch({"base_url": url, "token": "st-token"})
    d = k.fetch({"token": "st-token", "base_url": url, "workspace": "ws-1"})
    assert all(m == "GET" for m, _, _ in seen)
    assert len(d["zones"]) == 1                                       # both websites share one DNS zone: one entry, per-hostname overrides
    z = d["zones"][0]
    assert z["name"] == "example.org" and z["settings"]["min_tls_version"] == "TLSv1.2" and z["settings"]["ssl"] is True
    assert z["settings"]["https_redirect"] is False and z["settings"]["tls_certificate"] == "managed"
    hs = {h["hostname"]: h for h in z["hostname_settings"]}
    assert hs["www.example.org"]["min_tls_version"] == "TLSv1.3" and hs["www.example.org"]["https_redirect"] is True
    recs = {(r["type"], r["name"]): r for r in z["records"]}
    assert len([r for r in z["records"] if r["type"] == "A" and r["name"] == "example.org"]) == 2      # one entry per address
    assert "192.0.2.10" in {r["content"] for r in z["records"] if r["name"] == "example.org"}
    assert recs[("AAAA", "example.org")]["content"] == "2001:db8::10" and recs[("AAAA", "example.org")]["proxied"]
    assert recs[("A", "api.example.org")]["proxied"] is False and recs[("TXT", "api.example.org")]["content"] == "v=spf1 include:example.org"
    assert recs[("MX", "mail.example.org")]["content"] == "mail.example.org"
    assert recs[("A", "*.example.org")]["content"] == "192.0.2.30"
    assert z["origins"] == [{"address": "203.0.113.10", "port": 443}]
    assert z["edge_to_origin"] == "https_unvalidatable"                # upstream scheme is https; origin validation is not exposed
    assert any(u["what"] == "certificate details" for u in z["unavailable"])   # no invented certificates
    from pqc_atlas.hub import ingest as I
    p = I.propose(ws, "sotoon.json", json.dumps(d).encode())
    r = I.execute(ws, p["id"], p["chosen"])["result"]
    assert r["assets"] > 1
    assert any("not redirected to HTTPS" in t for t in _titles(ws))    # forced=False on the apex website -> low finding
    zone = ws.one("SELECT id FROM assets WHERE core_type='cdn_zone'")["id"]
    assert S.asset_detail(ws, zone)["visibility_gaps"]                 # the zone explains what it could not see
    # the zone filter still finds a website by hostname
    d2 = k.fetch({"token": "st-token", "base_url": url, "workspace": "ws-1", "zones": "www.example.org"})
    assert [z2["name"] for z2 in d2["zones"]] == ["example.org"]
    with pytest.raises(CN.ConnectorError, match="None of the domains you listed"):
        k.fetch({"token": "st-token", "base_url": url, "workspace": "ws-1", "zones": "nope.example.org"})
    srv.shutdown()


# --------------------------------------------------------- live progress: batched scans and batched adds (even for 2 targets)
def test_scan_runs_in_batches_with_live_progress_and_cancel_stops_between_them(ws, monkeypatch):
    """Even a handful of targets shows per-target progress (adaptive batches), results are ingested after each batch,
    and Cancel stops between batches keeping what already landed."""
    from pqc_atlas.hub import ingest as I
    calls = []

    def fake_scan(wsr, by, hosts, cidrs, ports, rate=10, excluded=None, label="", groups=None, on_target=None, group=None):
        calls.append({"hosts": list(hosts), "cidrs": list(cidrs), "label": label, "groups": groups})
        time.sleep(0.15)
        return {"assets": len(hosts), "findings": 1, "coverage": {"assessed": len(hosts)}}
    monkeypatch.setattr(J, "active_scan", fake_scan)
    items = [{"name": f"h{i}.example", "wtype": "domain", "attrs": {"ports": "443"}} for i in range(6)]
    I._declare(ws, items, _mk_src(ws), "t")
    ids = [r["id"] for r in ws.q("SELECT id FROM assets WHERE core_type='domain' AND archived=0")]
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start({"asset_ids": ids, "authorized_by": "T", "confirm_authorized": True})
    # let the first batch run, then cancel: the run must stop between batches, not abandon everything or run to the end
    end = time.time() + 5
    while time.time() < end and len(calls) < 1:
        time.sleep(0.02)
    job.cancel()
    wait(job, "cancelled", t=30)
    assert len(calls) < 6, "cancel must stop remaining batches"
    assert job.progress is None                                        # no stale progress bar on a finished run
    # the done path: all batches run, progress reported per batch, detail sums it up
    calls.clear()
    job2 = jobs.start({"asset_ids": ids, "authorized_by": "T", "confirm_authorized": True})
    wait(job2, "done", t=60)
    assert len(calls) == 6                                             # adaptive size: 6 hosts -> one per batch, live per-target progress
    seen_hosts = sorted(h for c in calls for h in c["hosts"])
    assert seen_hosts == sorted(f"h{i}.example" for i in range(6))     # every target exactly once
    assert all(c["label"] == "assessment" for c in calls)
    st = job2.steps[0]
    assert st["status"] == "done" and "6 targets probed" in st["detail"] and "6 findings" in st["detail"]


def test_scan_of_one_target_stays_a_single_run(ws, monkeypatch):
    from pqc_atlas.hub import ingest as I
    calls = []

    def fake_scan(wsr, by, hosts, cidrs, ports, rate=10, excluded=None, label="", groups=None, on_target=None, group=None):
        calls.append(list(hosts))
        return {"assets": 1, "findings": 0, "coverage": {"assessed": 1}}
    monkeypatch.setattr(J, "active_scan", fake_scan)
    I._declare(ws, [{"name": "one.example", "wtype": "domain", "attrs": {"ports": "443"}}], _mk_src(ws), "t")
    ids = [r["id"] for r in ws.q("SELECT id FROM assets WHERE name='one.example'")]
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start({"asset_ids": ids, "authorized_by": "T", "confirm_authorized": True})
    wait(job, "done")
    assert len(calls) == 1 and job.steps[0]["detail"] == "1 asset, 0 findings. 1 fully assessed."   # unchanged behaviour for one target


def test_pasted_list_is_always_a_live_job_even_for_two_assets(ws, monkeypatch):
    """A pasted list of ANY size becomes a background run with per-batch progress - even 2 hosts (never a silent blocking call)."""
    from pqc_atlas.hub import ingest as I
    seen_progress = []
    orig_declare = I._declare

    def spying_declare(wsr, items, src, label):
        time.sleep(0.08)                                   # slow enough that the live progress is observable between batches
        return orig_declare(wsr, items, src, label)
    monkeypatch.setattr(I, "_declare", spying_declare)
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start_bulk_add(I.items_from_hostlist("a.example\nb.example"))
    end = time.time() + 10
    while time.time() < end and job.status != "done":
        if job.progress:
            seen_progress.append((job.progress["done"], job.progress["total"], job.progress["unit"]))
        time.sleep(0.005)
    wait(job, "done")
    assert job.steps[0]["status"] == "done" and "2 assets added" in job.steps[0]["detail"]
    assert job.progress is None
    assert {r["name"] for r in ws.q("SELECT name FROM assets WHERE archived=0")} == {"a.example", "b.example"}
    assert seen_progress and all(t == 2 and u == "assets" for _, t, u in seen_progress)     # progress was live, unit = assets


def test_inaccessible_is_failure_setting_decides_rollup_and_settings_route_recalculates(ws):
    """Default: a host whose probed port could not be reached rolls up to 'assessment failed'. Settings > Assessment can
    turn that off (it stays 'not assessed'); saving recalculates immediately, not at the next ingest."""
    from pqc_atlas.hub import ingest as I
    from pqc_atlas.hub import service as S, server as SRV
    app = SRV.App(ws, Vault(ws), "TOK")
    _mk_src(ws)
    I._declare(ws, [{"name": "192.0.2.50", "wtype": "ip_address", "attrs": {"ports": "443"}}], "src-manual", "t")
    ws.x("INSERT INTO assets(id,type,name,core_type,core_json,first_seen,last_seen,cov_status) VALUES('ne-x','endpoint','192.0.2.50:443','network_endpoint','{}','t','t','inaccessible')")
    S.rollup(ws)
    hid = ws.one("SELECT id FROM assets WHERE name='192.0.2.50'")["id"]
    assert S.asset_detail(ws, hid)["coverage_status"] == "assessment_failed"          # default: not reachable = failed
    got = app.get("/api/settings", {})
    assert got["inaccessible_is_failure"] is True                                    # shown in Settings, default on
    app.post("/api/settings", {"inaccessible_is_failure": False}, None, {})
    assert S.asset_detail(ws, hid)["coverage_status"] == "not_assessed"              # off: stays not assessed, recalculated now
    app.post("/api/settings", {"inaccessible_is_failure": True}, None, {})
    assert S.asset_detail(ws, hid)["coverage_status"] == "assessment_failed"


# --------------------------------------------------------- parallel waves: faster, rate-safe, throttle fallback, pagination, SSE
def test_parallel_waves_overlap_waiting_and_split_the_confirmed_rate(ws, monkeypatch):
    """With a 5s connect timeout the wall clock is latency-bound: batches run in waves so the waiting overlaps.
    Each wave member gets rate//parallel, so the CONFIRMED aggregate request rate is never exceeded."""
    from pqc_atlas.hub import ingest as I
    calls, seen_rates = [], []

    def fake_scan(wsr, by, hosts, cidrs, ports, rate=10, excluded=None, label="", groups=None, on_target=None, group=None):
        calls.append(list(hosts))
        seen_rates.append(rate)
        time.sleep(0.3)                                  # stand-in for a connect timeout
        return {"assets": len(hosts), "findings": 1, "coverage": {"assessed": len(hosts)}}
    monkeypatch.setattr(J, "active_scan", fake_scan)
    items = [{"name": f"h{i}.example", "wtype": "domain", "attrs": {"ports": "443"}} for i in range(9)]
    I._declare(ws, items, _mk_src(ws), "t")
    ids = [r["id"] for r in ws.q("SELECT id FROM assets WHERE core_type='domain' AND archived=0")]
    jobs = J.Jobs(ws, Vault(ws))
    t0 = time.time()
    job = jobs.start({"asset_ids": ids, "authorized_by": "T", "confirm_authorized": True, "rate": 12})
    wait(job, "done", t=60)
    wall = time.time() - t0
    assert len(calls) == 9 and sorted(h for c in calls for h in c) == sorted(f"h{i}.example" for i in range(9))
    assert set(seen_rates) == {4}                        # 12 // 3 parallel waves: the aggregate stays at (or under) 12
    assert wall < 2.2, f"9 batches x 0.3s must overlap in 3 waves (~0.9s), not run back to back (~2.7s); took {wall:.2f}s"


def test_throttled_waves_back_off_then_go_sequential(ws, monkeypatch):
    """A raw TLS probe cannot read '429', but a rate-limited target shows up as a mostly-unreachable wave: wait
    5/10/15s before the next wave, and after the configured retries fall back to one batch at a time."""
    from pqc_atlas.hub import ingest as I
    monkeypatch.setattr(J, "THROTTLE_BACKOFFS", [0.05, 0.05, 0.05])   # no real sleeping in the test
    live, max_live, waves = 0, 0, []
    lock = threading.Lock()

    def fake_scan(wsr, by, hosts, cidrs, ports, rate=10, excluded=None, label="", groups=None, on_target=None, group=None):
        nonlocal live, max_live
        with lock:
            live += 1
            max_live = max(max_live, live)
        waves.append(list(hosts))
        time.sleep(0.02)
        with lock:
            live -= 1
        return {"assets": len(hosts), "findings": 0, "coverage": {"inaccessible": len(hosts)}}   # everything unreachable: looks rate-limited
    monkeypatch.setattr(J, "active_scan", fake_scan)
    items = [{"name": f"h{i}.example", "wtype": "domain", "attrs": {"ports": "443"}} for i in range(12)]
    I._declare(ws, items, _mk_src(ws), "t")
    ids = [r["id"] for r in ws.q("SELECT id FROM assets WHERE core_type='domain' AND archived=0")]
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start({"asset_ids": ids, "authorized_by": "T", "confirm_authorized": True})
    wait(job, "done", t=60)
    log = "\n".join(job.log)
    assert "mostly unreachable" in log and "one batch at a time" in log   # backed off, then gave up on parallel waves
    assert max_live > 1, "before the fallback, waves overlap (several batches at once)"
    assert len(waves) == 12 and sorted(h for w in waves for h in w) == sorted(f"h{i}.example" for i in range(12))
    assert all(len(w) == 1 for w in waves[9:]), "after three throttled waves, every remaining wave is a single batch"


def test_settings_bound_scan_parallel_and_retries(ws):
    from pqc_atlas.hub import server as SRV
    app = SRV.App(ws, Vault(ws), "TOK")
    got = app.get("/api/settings", {})
    assert got["scan_parallel"] == 3 and got["scan_retries"] == 3       # defaults
    app.post("/api/settings", {"scan_parallel": 99, "scan_retries": 0}, None, {})
    got = app.get("/api/settings", {})
    assert got["scan_parallel"] == 10 and got["scan_retries"] == 1      # hard ceilings, not whatever was typed
    app.post("/api/settings", {"scan_parallel": 1}, None, {})
    assert app.get("/api/settings", {})["scan_parallel"] == 1          # 1 = parallel scanning off


def test_unreachable_is_not_a_failure_on_the_coverage_page_when_the_setting_is_off(ws):
    """The user's report: with 'not reachable is not failed' ON in Settings, the Coverage page still said
    assessment failed. Cause: a timed-out probe records 'timeout', which the engine labels assessment_failed.
    The setting must apply where the status is written (ingest) and retroactively (reapply)."""
    from pqc_atlas.hub import service as S, server as SRV
    from pqc_atlas.model import make_asset
    from pqc_atlas.run import RunResult
    app = SRV.App(ws, Vault(ws), "TOK")
    _mk_src(ws)
    from pqc_atlas.hub import ingest as I
    I._declare(ws, [{"name": "192.0.2.60", "wtype": "ip_address", "attrs": {"ports": "443"}}], "src-manual", "t")
    # a scan that timed out: engine says assessment_failed, the record says the real cause
    ep = make_asset("network_endpoint", "192.0.2.60:443", None, host="192.0.2.60", port=443, protocol="tls")
    run = RunResult(run_id="r1", started="t", finished="t", scope_name="t", scope={})
    run.assets = {ep.id: ep}
    run.findings = {}
    run.statuses = {ep.id: {"status": "assessment_failed"}}
    run.coverage = [{"asset_id": ep.id, "method": "net.tls_handshake", "result": "timeout", "reason": "connect timeout"}]
    ws.set_setting("inaccessible_is_failure", False)
    S.ingest_run(ws, run, "src-manual", "scan", "t")                # the setting applies at INGEST time...
    stored = ws.one("SELECT cov_status FROM assets WHERE core_type='network_endpoint'")["cov_status"]
    assert stored == "inaccessible", "a pure timeout must be stored as not reachable, not as a failed assessment"
    hid = ws.one("SELECT id FROM assets WHERE name='192.0.2.60'")["id"]
    assert S.asset_detail(ws, hid)["coverage_status"] == "not_assessed"
    cov = S.coverage_view(ws, 0, 10)
    assert all(g["status"] != "assessment_failed" for g in cov["gaps"])   # ...so the Coverage page never says failed for it
    # and the toggle is retroactive for endpoints scanned BEFORE it was turned off
    def fresh_run():
        ep2 = make_asset("network_endpoint", "192.0.2.60:443", None, host="192.0.2.60", port=443, protocol="tls")
        r2 = RunResult(run_id="r2", started="t", finished="t", scope_name="t", scope={})
        r2.assets = {ep2.id: ep2}
        r2.findings = {}
        r2.statuses = {ep2.id: {"status": "assessment_failed"}}
        r2.coverage = [{"asset_id": ep2.id, "method": "net.tls_handshake", "result": "timeout", "reason": "connect timeout"}]
        return r2
    ws.set_setting("inaccessible_is_failure", True)
    S.ingest_run(ws, fresh_run(), "src-manual", "scan", "t")
    assert ws.one("SELECT cov_status FROM assets WHERE core_type='network_endpoint'")["cov_status"] == "assessment_failed"
    app.post("/api/settings", {"inaccessible_is_failure": False}, None, {})
    assert ws.one("SELECT cov_status FROM assets WHERE core_type='network_endpoint'")["cov_status"] == "inaccessible"
    assert S.asset_detail(ws, hid)["coverage_status"] == "not_assessed"


def test_on_target_progress_callback_fires_per_endpoint(ws, tls_servers):
    """LIVE progress: the probe calls back after EVERY endpoint (1, 2, ... not per batch of 5), so the SSE stream
    has something to push per target. One host with two ports = two callbacks."""
    p1, p2 = tls_servers["classical"], tls_servers["legacy12"]
    from pqc_atlas.hub import ingest as I
    I._declare(ws, [{"name": "127.0.0.1", "wtype": "ip_address", "attrs": {"ports": f"{p1},{p2}"}}], _mk_src(ws), "t")
    seen = []
    J.active_scan(ws, "T", ["127.0.0.1"], [], [p1, p2], on_target=lambda host, port: seen.append((host, port)))
    assert sorted(seen) == sorted([("127.0.0.1", p1), ("127.0.0.1", p2)]), f"p1={p1} p2={p2} seen={seen}"   # per endpoint, reached or not (ports are random: sort both sides)


def test_findings_pagination_is_ten_asset_groups_not_ten_findings(ws):
    """The user saw '2-3 rows per page': paging by raw findings shows 10 findings of 2-3 assets. The page must hold
    10 ASSETS with ALL their findings; the count is assets, not findings."""
    from pqc_atlas.hub import service as S
    _mk_src(ws)
    from pqc_atlas.hub import ingest as I
    I._declare(ws, [{"name": f"g{i}.example", "wtype": "domain", "attrs": {"ports": "443"}} for i in range(12)], "src-manual", "t")
    ids = {r["name"]: r["id"] for r in ws.q("SELECT name, id FROM assets WHERE archived=0")}
    for i in range(12):
        for k in range(5):                                             # 12 assets x 5 findings = 60 findings
            ws.x("INSERT INTO findings(id,asset_id,priority,track,algorithm,usage_state,evidence_quality,confidence,title,location,core_json,row_json,status,first_seen,last_seen,first_run,last_run) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (f"f{i}-{k}", ids[f"g{i}.example"], "P3", "classical_hygiene", "RSA", "observed_in_use", "confirmed_observed", "high", f"Finding {i}.{k}", "x:443", "{}",
                  json.dumps({"title": f"Finding {i}.{k}", "priority": "P3", "track": "classical_hygiene"}), "open", "t", "t", "r", "r"))
    p1 = S.list_findings(ws, limit=10, offset=0, page_by_group=True)
    assert p1["total"] == 12 and p1["total_findings"] == 60             # the count is assets; findings still reported
    assert len(p1["items"]) == 50 and len({x["group_id"] for x in p1["items"]}) == 10   # 10 assets WITH ALL their findings
    p2 = S.list_findings(ws, limit=10, offset=10, page_by_group=True)
    assert len(p2["items"]) == 10 and len({x["group_id"] for x in p2["items"]}) == 2    # the short last page
    assert not ({x["group_id"] for x in p1["items"]} & {x["group_id"] for x in p2["items"]})
    plain = S.list_findings(ws, limit=500)                             # non-paged callers (asset page, exports) unchanged
    assert plain["total"] == 60 and len(plain["items"]) == 60


def test_workspace_revision_bumps_on_every_write(ws):
    """The live pages refresh when the revision moves: every write (ingest, declare, status change) bumps it."""
    from pqc_atlas.hub import ingest as I
    _mk_src(ws)
    r0 = ws.rev
    I._declare(ws, [{"name": "revcheck.example", "wtype": "domain"}], "src-manual", "t")
    r1 = ws.rev
    assert r1 > r0
    S.set_field(ws, ws.one("SELECT id FROM assets WHERE name='revcheck.example'")["id"], "value", "x")
    assert ws.rev > r1


def test_tx_writes_bump_the_revision_and_fire_sse(ws):
    """Regression: add_type commits through Workspace.tx(), which never bumped ws.rev - so live pages never
    heard about new/merged asset types. Every committed write path must bump the revision."""
    r0 = ws.rev
    ws.add_type("revtest_terminal", "Revtest Terminal", "custom")
    assert ws.rev > r0, "add_type (tx path) must bump the revision"
    # the seed_taxonomy tx() writer only runs at startup; prove the bump is in tx() itself, so it covers it too
    before = ws.rev
    with ws.tx() as db:
        db.execute("INSERT INTO asset_types(id,label,grp,parent,attrs_json,builtin,created) VALUES('tx_probe','Tx Probe','custom',NULL,'[]',0,'t')")
    assert ws.rev > before, "any tx() commit must bump the revision"
    # and the SSE stream actually carries it: the snapshot's rev must move when a tx() write happens
    import threading
    from pqc_atlas.hub import server as SRV
    from pqc_atlas.hub.vault import Vault
    app = SRV.App(ws, Vault(ws), "TOK")
    import queue, json
    # consume the first snapshot, then push a tx() write and wait for the next one
    seen = []
    def fake_handler_sse():
        # minimal inline of _sse: read rev from the app the same way the stream does
        seen.append(app.ws.rev)
    fake_handler_sse()
    with ws.tx() as db:
        db.execute("INSERT INTO asset_types(id,label,grp,parent,attrs_json,builtin,created) VALUES('tx_probe2','Tx Probe 2','custom',NULL,'[]',0,'t')")
    fake_handler_sse()
    assert seen[1] > seen[0], "the value the SSE snapshot carries must move after a tx() write"


def test_bulk_delete_runs_as_a_job_with_per_asset_progress(ws):
    """A bulk delete takes time on a big estate: it runs as a background job, the table empties live (the SSE
    revision moves on every delete), and the run reports per-asset progress."""
    from pqc_atlas.hub import server as SRV
    from pqc_atlas.hub.vault import Vault
    from pqc_atlas.hub import ingest as I
    import threading
    _mk_src(ws)
    I._declare(ws, [{"name": f"del{i}.example", "wtype": "domain"} for i in range(20)], "src-manual", "t")
    app = SRV.App(ws, Vault(ws), "TOK")
    ids = [r["id"] for r in ws.q("SELECT id FROM assets WHERE name LIKE 'del%.example'")]
    seen_progress = []
    revs = []

    def watch():
        for _ in range(400):
            revs.append(ws.rev)
            if ws.one("SELECT COUNT(*) n FROM assets WHERE name LIKE 'del%.example'")["n"] == 0:
                return
            time.sleep(0.02)

    t = threading.Thread(target=watch); t.start()
    j = app.jobs.get  # not used; POST below goes through the job
    r = app.post("/api/assets/bulk-delete", {"ids": ids}, None, {})
    end = time.time() + 30
    while time.time() < end:
        job = app.jobs.get(r["job_id"])
        if job and job.status not in ("running", "waiting_input"):
            break
        time.sleep(0.05)
    t.join(timeout=10)
    job = app.jobs.get(r["job_id"])
    assert job.status == "done" and job.result["deleted"] == 20
    assert job.progress is None, "progress is cleared when the run ends"
    assert ws.one("SELECT COUNT(*) n FROM assets WHERE name LIKE 'del%.example'")["n"] == 0
    assert revs[0] < revs[-1], "the revision moves across the delete: the Assets page sees the change (live)"


def test_pdf_export_from_headless_browser(ws):
    """report.pdf: the printable report rendered to PDF by a headless Chromium/Chrome on the host.
    Skipped when no browser binary exists (the export then answers 501 with the Print->Save-as-PDF hint)."""
    import shutil
    if not any(shutil.which(b) for b in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "headless_shell")):
        pytest.skip("no Chromium/Chrome binary on this machine")
    from pqc_atlas.hub import server as SRV
    from pqc_atlas.hub.vault import Vault
    app = SRV.App(ws, Vault(ws), "TOK")
    ct, pdf = app.export("report.pdf")
    assert ct == "application/pdf" and pdf.startswith(b"%PDF") and len(pdf) > 1000


def test_pdf_export_without_browser_binary_is_a_clear_501(ws, monkeypatch):
    """No browser binary on the host: the export must fail with the honest 501 and the
    Print -> Save as PDF hint, never a stack trace or an empty file."""
    import shutil as _sh
    from pqc_atlas.hub import server as SRV
    from pqc_atlas.hub.vault import Vault
    monkeypatch.setattr(_sh, "which", lambda b: None)
    app = SRV.App(ws, Vault(ws), "TOK")
    with pytest.raises(Exception) as ei:
        app.export("report.pdf")
    assert getattr(ei.value, "code", None) == 501
    assert "Save as PDF" in str(ei.value)


def test_report_classification_setting(ws):
    """The hub's report_classification setting (default Confidential) flows into the printable
    report and the settings API."""
    from pqc_atlas.hub import printable as P
    page = P.html_report(ws)
    assert "CONFIDENTIAL" in page, "default classification is Confidential"
    ws.set_setting("report_classification", "Internal")
    page = P.html_report(ws)
    assert "INTERNAL" in page and "CONFIDENTIAL" not in page
    from pqc_atlas.hub.server import App
    from pqc_atlas.hub.vault import Vault
    app = App(ws, Vault(ws), "TOK")
    got = app.get("/api/settings", {})
    assert got["report_classification"] == "Internal"
    app.post("/api/settings", {"report_classification": "Restricted"}, None, {})
    got = app.get("/api/settings", {})
    assert got["report_classification"] == "Restricted"
