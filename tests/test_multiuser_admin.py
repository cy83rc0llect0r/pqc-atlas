"""Multi-user hub: user administration, login throttle, audit, disabled accounts, Origin behind an Ingress,
keep-alive state isolation. Synthetic example data only."""
import json
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from pqc_atlas.hub import server as SRV
from pqc_atlas.hub.accounts import Accounts, LastAdmin, LoginLocked
from pqc_atlas.hub.db import Workspace
from pqc_atlas.hub.vault import Vault


@pytest.fixture
def acc(tmp_path, monkeypatch):
    monkeypatch.setattr("pqc_atlas.hub.accounts.BAD_LOGIN_DELAY", 0)
    a = Accounts(tmp_path / "accounts.db")
    yield a
    a.close()


def test_last_admin_cannot_be_demoted_or_disabled(acc):
    a = acc.create_user("alice", "alice-password-1", is_admin=True)
    with pytest.raises(LastAdmin):
        acc.update_user(a["id"], disabled=True)
    with pytest.raises(LastAdmin):
        acc.update_user(a["id"], is_admin=False)
    b = acc.create_user("bob", "bob-password-1", is_admin=True)
    acc.update_user(a["id"], disabled=True)                       # allowed: bob is still an active admin
    with pytest.raises(LastAdmin):
        acc.update_user(b["id"], is_admin=False)


def test_disabled_user_loses_sessions_tokens_and_login(acc):
    acc.create_user("alice", "alice-password-1", is_admin=True)
    bob = acc.create_user("bob", "bob-password-1")
    sid = acc.open_session(bob["id"])
    tok = acc.issue_token(bob["id"], "ci")["token"]
    assert acc.session_user(sid) and acc.token_user(tok)
    acc.update_user(bob["id"], disabled=True)
    assert acc.session_user(sid) is None and acc.token_user(tok) is None
    assert acc.verify_login("bob", "bob-password-1") is None
    acc.update_user(bob["id"], disabled=False)
    assert acc.verify_login("bob", "bob-password-1")["username"] == "bob"


def test_login_throttle_locks_after_five_failures_per_user_and_address(acc):
    acc.create_user("alice", "alice-password-1", is_admin=True)
    for _ in range(5):
        assert acc.verify_login("alice", "wrong-password", "10.0.0.1") is None
    with pytest.raises(LoginLocked):
        acc.verify_login("alice", "alice-password-1", "10.0.0.1")       # even the right password waits
    assert acc.verify_login("alice", "alice-password-1", "10.0.0.2")["username"] == "alice"   # another address is not locked


def test_password_change_revokes_other_sessions(acc):
    u = acc.create_user("alice", "alice-password-1", is_admin=True)
    keep, other = acc.open_session(u["id"]), acc.open_session(u["id"])
    with pytest.raises(ValueError):
        acc.change_own_password(u["id"], "nope-nope-nope", "new-password-22", keep)
    acc.change_own_password(u["id"], "alice-password-1", "new-password-22", keep)
    assert acc.session_user(keep) and acc.session_user(other) is None
    assert acc.verify_login("alice", "new-password-22")


def test_audit_trail_records_and_never_holds_secrets(acc):
    acc.audit("alice", "user.create", "bob", "10.0.0.1", "user")
    ev = acc.list_audit()
    assert ev[0]["action"] == "user.create" and "password" not in json.dumps(ev).lower()


# ---- over real HTTP: admin API, Origin behind an Ingress hostname, keep-alive isolation
@pytest.fixture
def hub(tmp_path, monkeypatch):
    monkeypatch.setattr("pqc_atlas.hub.accounts.BAD_LOGIN_DELAY", 0)
    monkeypatch.setenv("PQC_ATLAS_ALLOWED_HOSTS", "atlas.example.com")
    root = tmp_path / "hub"
    (root / "users").mkdir(parents=True)
    accounts = Accounts(root / "accounts.db")
    ws = Workspace(root / "ph")
    app = SRV.App(ws, Vault(ws), "TOK", accounts=accounts, user_root=root / "users")
    app.bootstrap_token = "setup-once"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), None)
    srv.RequestHandlerClass = SRV.make_handler(app, lambda: srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    yield base, app, accounts
    srv.shutdown()
    srv.server_close()
    accounts.close()


def call(base, method, path, body=None, cookie="", host="atlas.example.com", origin="https://atlas.example.com"):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Host": host, "Content-Type": "application/json"}
    if cookie:
        h["Cookie"] = cookie
    if origin and method != "GET":
        h["Origin"] = origin
    req = urllib.request.Request(base + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"{}"), r.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), e.headers


def test_admin_creates_users_and_user_cannot_administer(hub):
    base, app, accounts = hub
    # Origin is the Ingress hostname (not loopback): must be accepted because it matches the Host header
    st, r, hd = call(base, "POST", "/api/auth/bootstrap", {"setup": "setup-once", "username": "admin", "password": "admin-password-1"},
                     origin="https://atlas.example.com")
    assert st == 200, r
    cookie = hd["Set-Cookie"].split(";")[0]
    st, r, _ = call(base, "POST", "/api/admin/users", {"username": "bob", "password": "bob-password-1"}, cookie)
    assert st == 200 and r["user"]["username"] == "bob" and not r["user"]["is_admin"]
    st, r, hd2 = call(base, "POST", "/api/auth/login", {"username": "bob", "password": "bob-password-1"})
    bob_cookie = hd2["Set-Cookie"].split(";")[0]
    assert call(base, "GET", "/api/admin/users", cookie=bob_cookie)[0] == 403
    assert call(base, "POST", "/api/admin/users", {"username": "eve", "password": "eve-password-1"}, bob_cookie)[0] == 403
    users = call(base, "GET", "/api/admin/users", cookie=cookie)[1]["users"]
    assert {u["username"] for u in users} == {"admin", "bob"}
    st, r, _ = call(base, "PATCH", f"/api/admin/users/{[u for u in users if u['username']=='bob'][0]['id']}", {"disabled": True}, cookie)
    assert st == 200 and call(base, "GET", "/api/summary", cookie=bob_cookie)[0] == 401      # disabled: session is dead
    st, r, _ = call(base, "PATCH", f"/api/admin/users/{[u for u in users if u['username']=='admin'][0]['id']}", {"disabled": True}, cookie)
    assert st == 400                                                  # cannot disable yourself
    ev = call(base, "GET", "/api/admin/audit", cookie=cookie)[1]["events"]
    assert {"user.create", "login.ok"} <= {e["action"] for e in ev}


def test_foreign_origin_is_refused_even_with_a_valid_session(hub):
    base, app, accounts = hub
    st, r, hd = call(base, "POST", "/api/auth/bootstrap", {"setup": "setup-once", "username": "admin", "password": "admin-password-1"})
    cookie = hd["Set-Cookie"].split(";")[0]
    st, r, _ = call(base, "POST", "/api/admin/users", {"username": "x1x", "password": "x-password-11"}, cookie, origin="https://evil.example.net")
    assert st == 403 and "cross-origin" in r["error"]
    assert call(base, "GET", "/api/summary", cookie=cookie, host="evil.example.net")[0] == 403       # unlisted Host


def test_cookie_is_secure_when_deployer_says_tls(hub, monkeypatch):
    base, app, accounts = hub
    monkeypatch.setenv("PQC_ATLAS_COOKIE_SECURE", "1")
    st, r, hd = call(base, "POST", "/api/auth/bootstrap", {"setup": "setup-once", "username": "admin", "password": "admin-password-1"})
    assert "Secure" in hd["Set-Cookie"] and "HttpOnly" in hd["Set-Cookie"] and "SameSite=Strict" in hd["Set-Cookie"]
    assert "Strict-Transport-Security" in hd


def test_probes_need_no_credentials_and_leak_nothing(hub):
    base, app, accounts = hub
    st, r, _ = call(base, "GET", "/api/health")
    assert st == 200 and set(r) == {"ok", "mode"}
    assert call(base, "GET", "/api/ready")[0] == 200


def test_state_does_not_leak_between_requests_on_one_connection(hub):
    """HTTP keep-alive: the same server thread handles consecutive requests. After an authenticated request,
    an anonymous one on the SAME connection must not see the previous user."""
    import http.client
    base, app, accounts = hub
    st, r, hd = call(base, "POST", "/api/auth/bootstrap", {"setup": "setup-once", "username": "admin", "password": "admin-password-1"})
    cookie = hd["Set-Cookie"].split(";")[0]
    c = http.client.HTTPConnection(base.split("//")[1])
    c.request("GET", "/api/auth/state", headers={"Host": "atlas.example.com", "Cookie": cookie})
    assert json.loads(c.getresponse().read())["user"]["username"] == "admin"
    c.request("GET", "/api/auth/state", headers={"Host": "atlas.example.com"})
    assert json.loads(c.getresponse().read())["user"] is None
    c.close()


def test_first_admin_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("PQC_ATLAS_ADMIN_USER", "root.admin")
    pwf = tmp_path / "pw"
    pwf.write_text("a-long-secret-1\n")
    monkeypatch.setenv("PQC_ATLAS_ADMIN_PASSWORD_FILE", str(pwf))
    root = tmp_path / "hub"
    (root / "users").mkdir(parents=True)
    accounts = Accounts(root / "accounts.db")
    ws = Workspace(root / "ph")
    app = SRV.App(ws, Vault(ws), "T", accounts=accounts, user_root=root / "users")
    assert SRV._seed_admin_from_env(app) == "root.admin"
    assert SRV._seed_admin_from_env(app) == ""                    # only while the hub has no users
    assert accounts.verify_login("root.admin", "a-long-secret-1")["is_admin"]
    accounts.close()


# ---- front end shell
def test_static_shell_is_csp_safe_and_complete():
    from pathlib import Path
    import re
    st = Path(SRV.__file__).parent / "static"
    html = (st / "index.html").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "no inline scripts: the CSP is default-src 'self'"
    for ref in re.findall(r'(?:src|href)="(/[^"#]+)"', html):
        assert (st / ref.lstrip("/")).is_file(), ref
    js = (st / "app.js").read_text()
    for view in ("accountView", "adminView", "loginView"):
        assert f"function {view}(" in js
    assert "tokenCard" not in js, "the undefined tokenCard helper crashed Settings in multi-user mode"
    for route in ("account:", "admin:"):
        assert route in js


def test_app_js_parses(tmp_path):
    import shutil
    import subprocess
    from pathlib import Path
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    p = Path(SRV.__file__).parent / "static" / "app.js"
    assert subprocess.run([node, "--check", str(p)], capture_output=True).returncode == 0


def test_background_job_runs_in_the_owners_workspace(tmp_path):
    """A job's closure reads app.ws on ITS OWN thread: it must see the user who started it, never the default workspace."""
    ws0 = Workspace(tmp_path / "default")
    app = SRV.App(ws0, Vault(ws0, None), "tok", accounts=None, user_root=tmp_path / "users")
    ctx = app.ctx_for("usr-alice")
    seen = {}
    app.bind(ctx)
    j = app.jobs.start_bg("probe", lambda job, st: seen.setdefault("dir", str(app.ws.dir)), "probe")
    for _ in range(100):
        if j.status != "running":
            break
        time.sleep(0.05)
    assert j.status == "done"
    assert seen["dir"] == str(ctx.ws.dir) and seen["dir"] != str(ws0.dir)
