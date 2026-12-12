"""Tenant isolation, end to end over HTTP: one user must never see, change or learn anything about another
user's assets, findings, groups, reports, jobs, tokens or live events. Synthetic example.test data only."""
import http.client
import json
import time
import urllib.error
import urllib.request

import pytest

from pqc_atlas.hub import groups as G
from test_asset_groups import _add_host, _fake_run
from test_multiuser_admin import call, hub  # noqa: F401  (hub is a fixture)

SECRET = "alice-secret-host"


def raw(base, path, cookie="", method="GET", body=None, headers=None):
    h = {"Host": "atlas.example.com", "Content-Type": "application/json", **(headers or {})}
    if cookie:
        h["Cookie"] = cookie
    if method != "GET":
        h["Origin"] = "https://atlas.example.com"
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, headers=h, method=method)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


@pytest.fixture
def two(hub):  # noqa: F811
    base, app, accounts = hub
    st, r, hd = call(base, "POST", "/api/auth/bootstrap", {"setup": "setup-once", "username": "admin", "password": "admin-password-1"})
    admin = hd["Set-Cookie"].split(";")[0]
    ids, cookies = {}, {}
    for name in ("alice", "bob"):
        st, r, _ = call(base, "POST", "/api/admin/users", {"username": name, "password": f"{name}-password-1"}, admin)
        ids[name] = r["user"]["id"]
        st, r, hd = call(base, "POST", "/api/auth/login", {"username": name, "password": f"{name}-password-1"})
        cookies[name] = hd["Set-Cookie"].split(";")[0]
    # alice's data, written straight into HER workspace; bob starts empty
    ws = app.ctx_for(ids["alice"]).ws
    g = G.create_group(ws, "Alice Prod")
    a = [_add_host(ws, f"{SECRET}-{i}.example.test:443", "Alice Prod") for i in range(2)]
    _fake_run(ws, a, g)
    info = G.generate_group_report(ws, g["id"])
    st, r, _ = call(base, "POST", f"/api/groups/{g['id']}/report", {}, cookies["alice"])
    finding = ws.one("SELECT id FROM findings LIMIT 1")["id"]
    return {"base": base, "app": app, "ids": ids, "c": cookies, "admin": admin, "asset": a[0], "group": g["id"], "finding": finding, "job": r.get("job_id", ""), "report": info}


GETS = ["/api/summary", "/api/assets", "/api/groups", "/api/findings", "/api/findings?include_closed=1", "/api/findings/causes", "/api/coverage", "/api/migration",
        "/api/sources", "/api/jobs", "/api/jobs/history", "/api/changes", "/api/owners", "/api/credentials", "/api/connectors", "/api/cdn-ranges", "/api/settings",
        "/api/llm", "/api/types", "/api/capabilities", "/api/export/findings.csv", "/api/export/inventory.csv", "/api/export/coverage.csv", "/api/export/state.json",
        "/api/export/sarif.json", "/api/export/cbom.json", "/api/export/siem.jsonl", "/api/export/report.html", "/api/export/report.md", "/api/export/summary.md",
        "/api/export/cmdb.csv", "/api/export/roadmap.json"]


def test_other_user_and_admin_see_nothing_of_alice_on_any_read_endpoint(two):
    t = two
    assert SECRET in raw(t["base"], "/api/assets", t["c"]["alice"])[1]                       # sanity: alice does see her own data
    for who in ("bob", "admin"):
        cookie = t["admin"] if who == "admin" else t["c"][who]
        for path in GETS:
            st, body = raw(t["base"], path, cookie)
            assert SECRET not in body and "Alice Prod" not in body and t["asset"] not in body and t["finding"] not in body, f"{who} saw alice's data on {path}"


def test_direct_ids_of_another_users_objects_do_not_resolve(two):
    t = two
    for path in (f"/api/assets/{t['asset']}", f"/api/findings/{t['finding']}", f"/api/groups/{t['group']}", f"/api/groups/{t['group']}/report",
                 f"/api/groups/{t['group']}/report/report.html", f"/api/groups/{t['group']}/report/report.md", f"/api/groups/{t['group']}/report/archive",
                 f"/api/jobs/{t['job']}"):
        st, body = raw(t["base"], path, t["c"]["bob"])
        assert st in (400, 404), f"{path} -> {st}"
        assert SECRET not in body
    assert raw(t["base"], f"/api/assets/{t['asset']}", t["c"]["alice"])[0] == 200


def test_other_user_cannot_change_or_delete_alices_objects(two):
    t = two
    b = t["c"]["bob"]
    raw(t["base"], f"/api/assets/{t['asset']}", b, "PATCH", {"owner": "mallory", "name": "hijacked"})
    raw(t["base"], f"/api/assets/{t['asset']}", b, "DELETE", {})
    raw(t["base"], "/api/assets/bulk-delete", b, "POST", {"ids": [t["asset"]]})
    raw(t["base"], f"/api/findings/{t['finding']}", b, "PATCH", {"status": "accepted_risk", "owner": "mallory"})
    raw(t["base"], "/api/findings/bulk", b, "POST", {"ids": [t["finding"]], "owner": "mallory"})
    raw(t["base"], f"/api/groups/{t['group']}", b, "DELETE", {})
    raw(t["base"], f"/api/groups/{t['group']}", b, "PATCH", {"name": "hijacked"})
    raw(t["base"], "/api/groups/assign", b, "POST", {"asset_ids": [t["asset"]], "group": ""})
    raw(t["base"], f"/api/jobs/{t['job']}/cancel", b, "POST", {})
    time.sleep(0.5)
    ws = t["app"].ctx_for(t["ids"]["alice"]).ws
    row = ws.one("SELECT name FROM assets WHERE id=?", (t["asset"],))
    assert row and "hijacked" not in row["name"]
    f = ws.one("SELECT status, owner FROM findings WHERE id=?", (t["finding"],))
    assert f and f["owner"] != "mallory" and f["status"] != "accepted_risk"
    assert G.get_group(ws, t["group"])["name"] == "Alice Prod"
    bws = t["app"].ctx_for(t["ids"]["bob"]).ws
    assert bws.one("SELECT COUNT(*) n FROM assets")["n"] == 0 and bws.one("SELECT COUNT(*) n FROM findings")["n"] == 0


def test_bobs_own_actions_land_in_bobs_workspace_only(two):
    t = two
    st, r, _ = call(t["base"], "POST", "/api/groups", {"name": "Bob Group"}, t["c"]["bob"])
    assert st == 200
    assert "Bob Group" not in raw(t["base"], "/api/groups", t["c"]["alice"])[1]
    assert "Bob Group" in raw(t["base"], "/api/groups", t["c"]["bob"])[1]


def test_background_job_results_land_with_the_starter(two):
    t = two
    st, r, _ = call(t["base"], "POST", "/api/assets/bulk-text", {"text": "bob-only-host.example.test:443"}, t["c"]["bob"])
    assert st == 200
    for _ in range(100):
        if "bob-only-host" in raw(t["base"], "/api/assets", t["c"]["bob"])[1]:
            break
        time.sleep(0.1)
    assert "bob-only-host" in raw(t["base"], "/api/assets", t["c"]["bob"])[1]
    assert "bob-only-host" not in raw(t["base"], "/api/assets", t["c"]["alice"])[1]
    assert "bob-only-host" not in raw(t["base"], "/api/assets", t["admin"])[1]


def test_live_event_stream_is_per_user(two):
    t = two
    port = int(t["base"].rsplit(":", 1)[1])
    for who, expect_job in (("bob", False), ("alice", True)):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        c.request("GET", "/api/events", headers={"Host": "atlas.example.com", "Cookie": t["c"][who]})
        r = c.getresponse()
        assert r.status == 200
        chunk = "".join(r.fp.readline().decode() for _ in range(4))        # retry hint, blank line, then the first snapshot
        c.close()
        assert SECRET not in chunk
        if expect_job and t["job"]:
            assert t["job"] in chunk
        if not expect_job:
            assert t["job"] not in chunk


def test_event_stream_ends_when_the_account_is_disabled(two, monkeypatch):
    t = two
    port = int(t["base"].rsplit(":", 1)[1])
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    c.request("GET", "/api/events", headers={"Host": "atlas.example.com", "Cookie": t["c"]["bob"]})
    r = c.getresponse()
    for _ in range(4):
        r.fp.readline()
    st, _, _ = call(t["base"], "PATCH", f"/api/admin/users/{t['ids']['bob']}", {"disabled": True}, t["admin"])
    assert st == 200
    end = time.time() + 12
    closed = False
    while time.time() < end:
        try:
            if not r.fp.readline():
                closed = True
                break
        except Exception:  # noqa: BLE001
            closed = True
            break
    assert closed, "a disabled user's live stream must be closed by the server"


def test_the_local_mode_url_token_does_not_open_a_multi_user_hub(two):
    t = two
    for h in ({"Authorization": "Bearer TOK"}, {"X-Token": "TOK"}, {"Cookie": "cs_token=TOK"}):
        st, _ = raw(t["base"], "/api/assets", headers=h)
        assert st == 401


def test_personal_token_opens_only_its_owners_workspace(two):
    t = two
    st, r, _ = call(t["base"], "POST", "/api/auth/tokens", {"label": "ci"}, t["c"]["bob"])
    tok = r["token"]["token"]
    st, body = raw(t["base"], "/api/assets", headers={"Authorization": f"Bearer {tok}"})
    assert st == 200 and SECRET not in body
    # alice cannot list or delete bob's token
    tid = call(t["base"], "GET", "/api/auth/tokens", cookie=t["c"]["bob"])[1]["tokens"][0]["id"]
    assert tok not in raw(t["base"], "/api/auth/tokens", t["c"]["alice"])[1]
    raw(t["base"], f"/api/auth/tokens/{tid}", t["c"]["alice"], "DELETE", {})
    assert raw(t["base"], "/api/assets", headers={"Authorization": f"Bearer {tok}"})[0] == 200


def test_requests_without_a_bound_user_never_reach_a_workspace(two):
    t = two
    from pqc_atlas.hub.server import ApiError
    with pytest.raises(ApiError):
        t["app"]._local.__dict__.pop("ctx", None)
        t["app"].ws                                              # noqa: B018  multi-user: no default workspace


def test_static_path_traversal_is_refused(two):
    t = two
    for p in ("/../accounts.db", "/..%2faccounts.db", "/static/../../accounts.db", "/%2e%2e/%2e%2e/etc/passwd"):
        st, body = raw(t["base"], p, t["c"]["bob"])
        assert st in (400, 404) and "SQLite" not in body


def test_uploads_are_private_to_the_uploader(two):
    t = two
    app = t["app"]
    assert app.ctx_for(t["ids"]["alice"]).ws.dir != app.ctx_for(t["ids"]["bob"]).ws.dir
    assert str(app.ctx_for(t["ids"]["alice"]).ws.dir).startswith(str(app.user_root))
    assert app.ctx_for(t["ids"]["alice"]).vault is not app.ctx_for(t["ids"]["bob"]).vault


# ---------------------------------------------------------------- MCP over HTTP: API key only, per-user workspace
def _mcp(base, key, msg, headers=None, cookie="", method="POST"):
    h = {"Host": "atlas.example.com", "Content-Type": "application/json", **({"Authorization": f"Bearer {key}"} if key else {}), **(headers or {})}
    if cookie:
        h["Cookie"] = cookie
    req = urllib.request.Request(base + "/mcp", data=json.dumps(msg).encode() if method == "POST" else None, headers=h, method=method)
    try:
        with urllib.request.urlopen(req) as r:
            body = r.read().decode()
            return r.status, (json.loads(body) if body else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def _key(t, who):
    st, r, _ = call(t["base"], "POST", "/api/auth/tokens", {"label": "mcp"}, t["c"][who])
    assert st == 200
    return r["token"]["token"]


def _tool(t, key, name, args):
    st, r = _mcp(t["base"], key, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
    assert st == 200
    return r["result"]


def test_mcp_needs_an_api_key_in_the_header(two):
    t = two
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert _mcp(t["base"], "", msg)[0] == 401                                   # nothing
    assert _mcp(t["base"], "pqc_wrong", msg)[0] == 401                          # wrong key
    assert _mcp(t["base"], "", msg, cookie=t["c"]["alice"])[0] == 401           # a browser session is NOT enough
    st, r = _mcp(t["base"], _key(t, "alice"), msg)
    assert st == 200 and len(r["result"]["tools"]) == 3
    assert _mcp(t["base"], _key(t, "alice"), None, method="GET")[0] == 405
    assert _mcp(t["base"], _key(t, "alice"), msg, headers={"Origin": "https://evil.example.org"})[0] == 403


def test_mcp_key_of_a_disabled_user_stops_working(two):
    t = two
    k = _key(t, "bob")
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert _mcp(t["base"], k, msg)[0] == 200
    st, _, _ = call(t["base"], "PATCH", f"/api/admin/users/{t['ids']['bob']}", {"disabled": True}, t["admin"])
    assert st == 200 and _mcp(t["base"], k, msg)[0] == 401


def test_mcp_results_never_cross_users(two):
    t = two
    ws = t["app"].ctx_for(t["ids"]["alice"]).ws
    host = "alice-mcp.example.test"
    g = G.create_group(ws, "mcp-" + host)
    a = _add_host(ws, host + ":443", "mcp-" + host)
    _fake_run(ws, [a], g)
    ka, kb = _key(t, "alice"), _key(t, "bob")
    mine = _tool(t, ka, "get_assessment_result", {"target": host})
    assert not mine["isError"] and mine["content"][1]["resource"]["mimeType"] == "application/zip"
    theirs = _tool(t, kb, "get_assessment_result", {"target": host})
    assert theirs["isError"] and "not been assessed" in theirs["content"][0]["text"] and host not in json.dumps(theirs).replace("alice-mcp.example.test has not", "")
    assert not t["app"].ctx_for(t["ids"]["bob"]).ws.q("SELECT 1 FROM assets")
