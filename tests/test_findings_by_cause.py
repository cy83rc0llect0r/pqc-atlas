"""Hub 'findings by root cause' + coverage overview: the same model as the report (example.test names only)."""
import pytest

from pqc_atlas.hub import groups as G
from pqc_atlas.hub import service as S
from pqc_atlas.hub.db import Workspace
from test_asset_groups import _add_host, _fake_run


@pytest.fixture
def ws(tmp_path):
    w = Workspace(tmp_path / "ws")
    yield w
    w.close()


def test_empty_workspace_is_honest(ws):
    v = S.root_cause_view(ws)
    assert v["cards"] == [] and v["coverage"]["probed"] == 0


def test_same_root_cause_is_one_card_and_matches_report(ws):
    g = G.create_group(ws, "Prod")
    ids = [_add_host(ws, f"h{i}.example.test:443", "Prod") for i in range(3)]
    _fake_run(ws, ids, g)
    v = S.root_cause_view(ws)
    assert len(v["cards"]) == 1                                   # 3 endpoints, one setting -> one finding
    c = v["cards"][0]
    assert c["id"] == "PQA-001" and len(c["affected"]) == 3 and c["tier"] in ("P0", "P1", "P2", "P3")
    assert v["coverage"]["probed"] == 3 and v["coverage"]["assessed"] == 3 and v["coverage"]["not_reached"] == 0
    # by group: the same card and the same id as the group's report
    vg = S.root_cause_view(ws, "Prod")
    assert [x["id"] for x in vg["cards"]] == ["PQA-001"] and len(vg["cards"][0]["affected"]) == 3
    info = G.generate_group_report(ws, g["id"])
    assert "PQA-001" in (__import__("pathlib").Path(info["folder"]) / "report.md").read_text()


def test_unassessed_group_has_no_cards(ws):
    G.create_group(ws, "Empty")
    v = S.root_cause_view(ws, "Empty")
    assert v["cards"] == [] and v["assessed_group"] is False


def test_cache_refreshes_after_write(ws):
    g = G.create_group(ws, "Prod")
    a = _add_host(ws, "a.example.test:443", "Prod")
    _fake_run(ws, [a], g)
    assert len(S.root_cause_view(ws)["cards"][0]["affected"]) == 1
    b = _add_host(ws, "b.example.test:443", "Prod")
    _fake_run(ws, [a, b], g)
    assert len(S.root_cause_view(ws)["cards"][0]["affected"]) == 2


def test_bulk_add_creates_a_missing_group(ws):
    from pqc_atlas.hub import jobs as J
    from pqc_atlas.hub.vault import Vault
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start_bulk_add([{"name": "a.example.test", "wtype": "domain", "attrs": {"value": "a.example.test"}, "reason": "t"}], "New Group")
    import time
    for _ in range(100):
        if job.status != "running":
            break
        time.sleep(0.05)
    assert job.status == "done"
    g = G.resolve_group(ws, "New Group")
    assert len(G.group_asset_ids(ws, g["id"])) == 1
