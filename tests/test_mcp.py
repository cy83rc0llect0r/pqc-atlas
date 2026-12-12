"""MCP server: HTTP (/mcp with Bearer API keys) and stdio. Synthetic example.test hosts only; the scan itself is stubbed."""
import http.client
import io
import json
import threading
import zipfile
import base64

import pytest

from pqc_atlas.hub import groups as G
from pqc_atlas.hub import jobs as J
from pqc_atlas.hub import mcp as M
from pqc_atlas.hub.db import Workspace
from pqc_atlas.hub.server import App
from pqc_atlas.hub.vault import Vault
from test_asset_groups import _fake_run


def _rpc(method, params=None, i=1):
    return {"jsonrpc": "2.0", "id": i, "method": method, **({"params": params} if params is not None else {})}


@pytest.fixture
def app(tmp_path, monkeypatch):
    ws = Workspace(tmp_path / "ws")
    a = App(ws, Vault(ws), "tok")

    def fake_scan(self, job, st, req, g, net):             # stands in for the network probe: ingests a synthetic run for the group
        ids = [n["id"] for n in net]
        _fake_run(ws, ids, g)
    monkeypatch.setattr(J.Jobs, "_group_scan", fake_scan)
    yield a
    ws.close()


def _call(tools, name, args):
    r = M.handle(_rpc("tools/call", {"name": name, "arguments": args}), tools)
    return r["result"]


def test_handshake_and_tool_list(app):
    t = M.McpTools(app)
    r = M.handle(_rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "1"}}), t)
    assert r["result"]["protocolVersion"] == "2025-06-18" and "tools" in r["result"]["capabilities"]
    assert M.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, t) is None
    names = [x["name"] for x in M.handle(_rpc("tools/list"), t)["result"]["tools"]]
    assert names == ["assess_asset", "get_assessment_status", "get_assessment_result"]
    assert M.handle(_rpc("nope"), t)["error"]["code"] == -32601


@pytest.mark.parametrize("bad", ["a.example.test, b.example.test", "*.example.test", "10.0.0.0/24", "a.example.test b.example.test", ""])
def test_only_one_asset_per_call(app, bad):
    r = _call(M.McpTools(app), "assess_asset", {"target": bad, "authorized_by": "T-1", "confirm_authorized": True})
    assert r["isError"] is True


def test_authorisation_is_required(app):
    t = M.McpTools(app)
    assert _call(t, "assess_asset", {"target": "a.example.test", "authorized_by": "", "confirm_authorized": True})["isError"]
    assert _call(t, "assess_asset", {"target": "a.example.test", "authorized_by": "T-1", "confirm_authorized": False})["isError"]
    assert app.ws.q("SELECT 1 FROM assets") == []          # nothing was created without authorisation


def test_assess_then_fetch_zip_of_all_formats(app):
    t = M.McpTools(app)
    r = _call(t, "assess_asset", {"target": "https://A.example.test:8443/x", "authorized_by": "T-9", "confirm_authorized": True, "wait_seconds": 20})
    out = json.loads(r["content"][0]["text"])
    assert not r["isError"] and out["status"] == "done" and out["group"] == "mcp-a.example.test" and out["ports"] == [8443]
    res = _call(t, "get_assessment_result", {"target": "a.example.test"})
    assert not res["isError"]
    summary = json.loads(res["content"][0]["text"])
    assert summary["target"] == "a.example.test" and "findings_by_priority" in summary
    blob = res["content"][1]["resource"]
    assert blob["mimeType"] == "application/zip"
    names = zipfile.ZipFile(io.BytesIO(base64.b64decode(blob["blob"]))).namelist()
    assert any(n.endswith("/report.html") for n in names) and any(n.endswith("/cbom.cdx.json") for n in names) and any(n.endswith("/run.json") for n in names)
    st = _call(t, "get_assessment_status", {"job_id": out["job_id"]})
    assert json.loads(st["content"][0]["text"])["status"] == "done"


def test_result_before_assessment_is_a_clear_error(app):
    r = _call(M.McpTools(app), "get_assessment_result", {"target": "never.example.test"})
    assert r["isError"] and "not been assessed" in r["content"][0]["text"]


def test_an_asset_in_a_users_own_group_is_not_moved(app):
    from pqc_atlas.hub import ingest as I
    a = I.add_manual(app.ws, "mine.example.test", "", {}, "", "", "", "")
    G.create_group(app.ws, "Prod")
    G.assign_assets(app.ws, [a["id"]], "Prod")
    r = _call(M.McpTools(app), "assess_asset", {"target": "mine.example.test", "authorized_by": "T-1", "confirm_authorized": True})
    assert r["isError"] and "another group" in r["content"][0]["text"]
    assert app.ws.one("SELECT group_id FROM assets WHERE id=?", (a["id"],))["group_id"]


def test_private_targets_refused_when_the_hub_is_shared(app, monkeypatch):
    monkeypatch.setattr(J, "BLOCK_PRIVATE_TARGETS", True)
    for tgt in ("127.0.0.1", "169.254.169.254", "10.1.2.3", "[::1]"):
        r = _call(M.McpTools(app), "assess_asset", {"target": tgt, "authorized_by": "T-1", "confirm_authorized": True})
        assert r["isError"] and "private or internal" in r["content"][0]["text"], tgt


def test_stdio_transport(app):
    stdin = io.StringIO(json.dumps(_rpc("initialize", {"protocolVersion": "2025-03-26"})) + "\n" + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
                        + json.dumps(_rpc("tools/list", i=2)) + "\nnot json\n")
    out = io.StringIO()
    M.serve_stdio(app, stdin, out)
    lines = [json.loads(x) for x in out.getvalue().splitlines()]
    assert [x.get("id") for x in lines] == [1, 2, None] and lines[2]["error"]["code"] == -32700
    assert len(lines[1]["result"]["tools"]) == 3
