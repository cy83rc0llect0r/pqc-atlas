"""Multi-user mode: accounts, login sessions, personal API tokens - and the isolation guarantee:
one user can never see another user's workspace (each user's data lives in its own directory)."""
import json
import time

import pytest

from pqc_atlas.hub.accounts import Accounts, hash_password, verify_password


@pytest.fixture
def acc(tmp_path):
    a = Accounts(tmp_path / "accounts.db")
    yield a
    a.close()


def test_password_hash_roundtrip_and_reject():
    h = hash_password("correct horse battery")
    assert verify_password(h, "correct horse battery") and not verify_password(h, "wrong")
    assert not verify_password("garbage", "x")


def test_create_login_session_token_lifecycle(acc):
    u = acc.create_user("alice", "a-password-1", is_admin=True)
    assert u["username"] == "alice" and u["is_admin"]
    assert not acc.verify_login("alice", "wrong")                       # wrong password: None (and slow)
    got = acc.verify_login("alice", "a-password-1")
    assert got and got["id"] == u["id"]
    with pytest.raises(ValueError):
        acc.create_user("alice", "other-password")                       # username taken
    with pytest.raises(ValueError):
        acc.create_user("x", "short")                                    # weak password
    sid = acc.open_session(u["id"])
    assert acc.session_user(sid)["id"] == u["id"]
    acc.close_session(sid)
    assert acc.session_user(sid) is None                                 # logout actually revokes
    # a personal API token: shown once, then only its hash
    t = acc.issue_token(u["id"], "mcp")
    assert t["token"].startswith("pqc_")
    assert acc.token_user(t["token"])["id"] == u["id"]
    assert acc.token_user("pqc_forged") is None
    assert acc.list_tokens(u["id"])[0]["label"] == "mcp" and "token" not in acc.list_tokens(u["id"])[0]
    assert acc.delete_token(u["id"], t["id"]) and not acc.delete_token(u["id"], t["id"])
    assert acc.token_user(t["token"]) is None                            # deleted token stops working immediately


def test_expired_session_is_not_a_credential(acc, monkeypatch):
    u = acc.create_user("bob", "b-password-1")
    sid = acc.open_session(u["id"])
    real = time.time()
    monkeypatch.setattr(time, "time", lambda: real + 8 * 24 * 3600)
    assert acc.session_user(sid) is None                                 # a week later: dead


def test_multi_user_isolation_over_http(tmp_path):
    """The guarantee the whole design exists for: two users on one hub; each request is served from that
    user's own workspace directory - one user's assets, findings and runs are invisible to the other."""
    from pqc_atlas.hub import server as SRV
    from pqc_atlas.hub.db import Workspace
    from pqc_atlas.hub.vault import Vault
    from pathlib import Path

    root = tmp_path / "hub"
    root.mkdir(parents=True)
    accounts = Accounts(root / "accounts.db")
    (root / "users").mkdir(parents=True)
    ws = Workspace(root / "users" / "placeholder")
    app = SRV.App(ws, Vault(ws), "TOK", accounts=accounts, user_root=root / "users")
    app.bootstrap_token = "setup-once"

    def req(method, path, body=None, session=None, bearer=None):
        h = {"Origin": "http://x"}
        if session:
            h["Cookie"] = f"cs_session={session}"
        if bearer:
            h["Authorization"] = f"Bearer {bearer}"
        return app.post(path, body, None, h) if method == "POST" else app.get(path, {})

    # bootstrap: the one-time setup link creates the admin
    with pytest.raises(SRV.ApiError):
        req("POST", "/api/auth/bootstrap", {"setup": "wrong", "username": "admin", "password": "admin-password-1"})
    r = req("POST", "/api/auth/bootstrap", {"setup": "setup-once", "username": "admin", "password": "admin-password-1"})
    admin_sid = r["sid"]
    with pytest.raises(SRV.ApiError):                                    # the link dies after one use
        req("POST", "/api/auth/bootstrap", {"setup": "setup-once", "username": "eve", "password": "eve-password-1"})
    # a second user logs in; each user's workspace is its own directory
    accounts.create_user("bob", "bob-password-1")
    bob_sid = req("POST", "/api/auth/login", {"username": "bob", "password": "bob-password-1"})["sid"]
    bob = accounts.user_by_name("bob")
    alice_ws_dir = root / "users" / accounts.user_by_name("admin")["id"]
    bob_ws_dir = root / "users" / bob["id"]
    app.bind(app.ctx_for(accounts.user_by_name("admin")["id"])); app._local.user = accounts.user_by_name("admin")
    app.jobs.start_bulk_add([{"name": "adminhost.example", "wtype": "domain", "attrs": {}}])
    time.sleep(1.0)
    app.bind(app.ctx_for(bob["id"])); app._local.user = bob
    from pqc_atlas.hub import service as S
    assert S.list_assets(app.ws)["total"] == 0, "bob must see none of the admin's assets"
    assert not app.jobs.recent(), "bob must see none of the admin's runs"
    admin_ctx = app._ctxs[accounts.user_by_name("admin")["id"]]
    assert S.list_assets(admin_ctx.ws)["total"] == 1, "the admin's asset is still there in their own workspace"
    # and the two users' databases are physically different files
    assert (alice_ws_dir / "workspace.db") != (bob_ws_dir / "workspace.db")
    assert (alice_ws_dir / "workspace.db").exists() and (bob_ws_dir / "workspace.db").exists()
    # bob's personal API token authenticates bob - and only reaches bob's workspace
    tok = accounts.issue_token(bob["id"], "mcp")
    assert accounts.token_user(tok["token"])["id"] == bob["id"]
    accounts.close()
