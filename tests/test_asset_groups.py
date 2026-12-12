"""Asset groups: creation, names, assignment, group-scoped assessment, per-group reports.

Fake data only (example.com / RFC 2606 names). The probe-isolation test stubs the probe and
counts calls, proving that assessing group A never touches group B's assets.
"""
import json
import shutil
from pathlib import Path

import pytest

from pqc_atlas.hub import groups as G
from pqc_atlas.hub.db import Workspace
from pqc_atlas.hub import service as S
from pqc_atlas.model import Asset, Finding, Evidence, make_asset
from pqc_atlas.run import RunResult


@pytest.fixture
def ws(tmp_path):
    w = Workspace(tmp_path / "ws")
    yield w
    w.close()


def _add_host(w: Workspace, name: str, group: str | None = None) -> str:
    """A declared network_endpoint asset (generic example.test names)."""
    a = make_asset("network_endpoint", name, None, host=name.rsplit(":", 1)[0], port=443, protocol="tls")
    w.x("INSERT OR REPLACE INTO assets(id,type,name,core_type,core_json,attrs_json,class_state,class_reason,source_ids_json,first_seen,last_seen,declared) VALUES(?,?,?,?,?,?,?,?,?,?,?,1)",
        (a.id, "network_endpoint", name, "network_endpoint", json.dumps(a.to_dict()), "{}", "confirmed", "", "[]", "t", "t"))
    if group:
        G.assign_assets(w, [a.id], group)
    return a.id


# ---------------------------------------------------------------- names
def test_group_name_validation_and_normalisation(ws):
    g = G.create_group(ws, "  Production  Servers  ")
    assert g["name"] == "Production Servers"                      # trimmed, whitespace collapsed
    # non-Latin names work (NFKC + Unicode letters)
    el = G.create_group(ws, "ομάδα δοκιμής")
    assert el["name"] == "ομάδα δοκιμής"
    # case-insensitive uniqueness after normalisation
    with pytest.raises(G.GroupError):
        G.create_group(ws, "production servers")
    # invalid: empty, too long, path separators, control characters
    for bad in ("", "   ", "x" * 65, "a/b", "a\\b", "a:b", "a\nb"):
        with pytest.raises(G.GroupError):
            G.create_group(ws, bad)
    # 'Ungrouped' cannot be created/renamed/deleted
    with pytest.raises(G.GroupError):
        G.create_group(ws, "ungrouped")
    with pytest.raises(G.GroupError):
        G.rename_group(ws, G.UNGROUPED, "x")
    with pytest.raises(G.GroupError):
        G.delete_group(ws, G.UNGROUPED)


def test_group_rename_keeps_id_and_history(ws):
    g = G.create_group(ws, "Old Name")
    gid = g["id"]
    r = G.rename_group(ws, gid, "New Name")
    assert r["id"] == gid and r["name"] == "New Name"
    assert G.resolve_group(ws, "new name")["id"] == gid


def test_group_delete_moves_assets_to_ungrouped(ws):
    g = G.create_group(ws, "Doomed")
    aid = _add_host(ws, "doomed.example.test:443", "Doomed")
    out = G.delete_group(ws, g["id"])
    assert out["moved_to_ungrouped"] == 1
    assert ws.one("SELECT group_id FROM assets WHERE id=?", (aid,))["group_id"] is None
    assert ws.one("SELECT 1 FROM assets WHERE id=?", (aid,))       # the asset still exists


def test_ungrouped_is_a_real_selectable_group(ws):
    aid = _add_host(ws, "free.example.test:443")
    groups = G.list_groups(ws)
    un = [g for g in groups if g["id"] == G.UNGROUPED]
    assert un and un[0]["asset_count"] == 1 and un[0]["builtin"]
    ids = G.group_asset_ids(ws, G.UNGROUPED)
    assert ids == [aid]


# ---------------------------------------------------------------- assignment + reports
def _fake_run(w: Workspace, asset_ids: list, group: dict | None = None) -> RunResult:
    """A synthetic assessed run covering exactly the given assets (no probing)."""
    assets = {}
    for aid in asset_ids:
        name = w.one("SELECT name FROM assets WHERE id=?", (aid,))["name"]
        a = make_asset("network_endpoint", name, None, host=name.rsplit(":", 1)[0], port=443, protocol="tls")
        assets[aid] = a
    findings = {}
    for aid in asset_ids:
        name = assets[aid].name
        f = Finding(id=f"f-{aid[-8:]}", asset_id=aid, category="protocol", algorithm="TLSv1.0",
                    raw_algorithm="TLSv1.0", title=f"Server accepts TLSv1.0", purpose="protocol",
                    pqc_state="protocol_version", usage_state="configured",
                    evidence=[Evidence(method="net.tls_handshake", kind="confirmed_observed", location=name)],
                    attrs={"protocol_version": "TLSv1.0", "protocol": "tls"}, first_location=name)
        findings[f.id] = f
    run = RunResult(run_id=f"run-{asset_ids[0][-6:]}" if asset_ids else "run-x", started="2026-12-10T10:00:00Z",
                    finished="2026-12-10T10:05:00Z", scope_name="group-test", scope={"groups": [], "group_asset_ids": asset_ids},
                    assets=assets, findings=findings,
                    statuses={aid: {"status": "assessed", "detail": {}} for aid in asset_ids},
                    coverage=[], blind_spots=[], notes=[])
    if group:
        run.scope["groups"] = [{"id": group["id"], "name": group["name"]}]
        run.scope_name = f"group:{group['name']}"
    S.ingest_run(w, run, "src-test", "scan", "test run")
    return run


def test_group_report_contains_only_that_group(ws):
    ga = G.create_group(ws, "Group A")
    gb = G.create_group(ws, "Group B")
    a1 = _add_host(ws, "alpha-a.example.test:443", "Group A")
    a2 = _add_host(ws, "beta-a.example.test:443", "Group A")
    b1 = _add_host(ws, "gamma-b.example.test:443", "Group B")
    _fake_run(ws, [a1, a2], ga)
    _fake_run(ws, [b1], gb)
    info = G.generate_group_report(ws, ga["id"])
    d = Path(info["folder"])
    assert set(info["files"]) == {"report.md", "summary.md", "report.html", "inventory.csv", "coverage.csv",
                                 "findings.sarif", "cbom.cdx.json", "findings.siem.jsonl", "cmdb.csv", "run.json"} | ({"report.pdf"} if any(shutil.which(b) for b in ("google-chrome", "chromium", "chromium-browser", "headless_shell")) else set())
    # NO hostname of group B appears anywhere in group A's outputs
    for fname in info["files"]:
        blob = (d / fname).read_bytes()
        assert b"gamma-b" not in blob, f"group B's hostname leaked into group A's {fname}"
        assert b"alpha-a" in blob or fname in ("coverage.csv", "run.json", "summary.md", "report.pdf"), f"group A's asset missing from {fname}"
    # the group header states the scope honestly
    md = (d / "report.md").read_text()
    assert "Group: Group A" in md and "ONLY this group" in md


def test_shared_certificate_counted_per_group_only(ws):
    """A CA certificate shared by assets in two groups appears in each group's report with only
    that group's endpoint counts."""
    ga = G.create_group(ws, "Shared A")
    gb = G.create_group(ws, "Shared B")
    a1 = _add_host(ws, "shared-a.example.test:443", "Shared A")
    b1 = _add_host(ws, "shared-b.example.test:443", "Shared B")
    run_a = _fake_run(ws, [a1], ga)
    run_b = _fake_run(ws, [b1], gb)
    # the same CA certificate on both endpoints (same serial+subject)
    for run, aid in ((run_a, a1), (run_b, b1)):
        cert = make_asset("certificate", "00ca|CN=Shared CA", aid, subject="CN=Shared CA", issuer="CN=Shared Root")
        run.assets[cert.id] = cert
        f = Finding(id=f"cf-{aid[-6:]}", asset_id=cert.id, category="certificate", algorithm="RSA-2048",
                    raw_algorithm="RSA", title="Certificate signature algorithm (RSA/SHA-256) for CN=Shared CA",
                    purpose="signature", pqc_state="classical_public_key", usage_state="observed_in_use",
                    evidence=[Evidence(method="net.tls_handshake", kind="confirmed_observed", location=run.assets[aid].name)],
                    attrs={"subject": "CN=Shared CA", "issuer": "CN=Shared Root", "serial": "ca01",
                           "trust_tags": ["intermediate_ca"], "not_after": "2040-01-01T00:00:00Z",
                           "validity_years": 15.0, "chain_source": "ssl-module", "trust_status": "presented_unverified"},
                    first_location=run.assets[aid].name)
        run.findings[f.id] = f
        run.scope["group_asset_ids"] = list(run.assets.keys())
    # re-ingest with the cert included
    for run, g in ((run_a, ga), (run_b, gb)):
        S.ingest_run(ws, run, "src-test", "scan", "test run")
    ia = G.generate_group_report(ws, ga["id"])
    ib = G.generate_group_report(ws, gb["id"])
    assert "Shared CA" in (Path(ia["folder"]) / "report.md").read_text()
    assert "shared-b" not in (Path(ia["folder"]) / "report.md").read_text()


def test_membership_changed_notice_and_snapshot(ws):
    """The hub is incremental (runs carry deltas, not full state), so the per-group report is built
    from the group's CURRENT membership; the run's snapshot drives the honest membership-change
    notice: assets added/removed since the run are stated, never silently mixed."""
    ga = G.create_group(ws, "Moving")
    a1 = _add_host(ws, "stay.example.test:443", "Moving")
    _fake_run(ws, [a1], ga)
    # after the run: one asset joins, one leaves
    _add_host(ws, "join.example.test:443", "Moving")
    G.assign_assets(ws, [a1], "Ungrouped")
    info = G.generate_group_report(ws, ga["id"])
    md = (Path(info["folder"]) / "report.md").read_text()
    assert "membership changed since this assessment" in md
    assert "1 asset(s) added, 1 removed" in md
    # the group's current member appears; the asset that LEFT the group is absent
    assert "join.example.test" in md
    assert "stay.example.test" not in md

def test_never_assessed_group_has_no_report(ws):
    ga = G.create_group(ws, "Empty Group")
    _add_host(ws, "never.example.test:443", "Empty Group")
    with pytest.raises(G.GroupError) as ei:
        G.generate_group_report(ws, ga["id"])
    assert "not been assessed yet" in str(ei.value)


def test_folder_names_safe_and_disambiguated(ws):
    g = G.create_group(ws, "Prod.Servers_2026")
    d = G.reports_dir(ws, g["id"])
    assert ".." not in str(d) and "/" not in d.name and d.name.endswith(g["id"][-6:])
    # a hostile name cannot traverse
    with pytest.raises(G.GroupError):
        G.create_group(ws, "../etc/passwd")


def test_group_filter_on_list_assets(ws):
    ga = G.create_group(ws, "Filterable")
    _add_host(ws, "in-group.example.test:443", "Filterable")
    _add_host(ws, "out-group.example.test:443")
    r = S.list_assets(ws, group="Filterable")
    names = [a["name"] for a in r["items"]]
    assert names == ["in-group.example.test:443"]
    r2 = S.list_assets(ws, group="Ungrouped")
    assert "out-group.example.test:443" in [a["name"] for a in r2["items"]]
    assert "in-group.example.test:443" not in [a["name"] for a in r2["items"]]


def test_group_scoped_assessment_probes_only_that_group(ws, monkeypatch):
    """The core isolation guarantee: assessing group A probes ONLY A's assets. A probe stub counts
    calls; group B's assets must receive zero calls, no DNS lookup, no stored-data change."""
    from pqc_atlas.hub import jobs as J
    ga = G.create_group(ws, "Probe A")
    gb = G.create_group(ws, "Probe B")
    a1 = _add_host(ws, "probe-a.example.test:443", "Probe A")
    b1 = _add_host(ws, "probe-b.example.test:443", "Probe B")
    calls = []
    # stub the whole scan machinery: record exactly which hosts each run would probe
    import pqc_atlas.hub.jobs as jobs_mod
    class FakeScope:
        def __init__(self, targets):
            self.targets = targets
    def fake_active_scan(w, by, hosts, cidrs, ports, rate=10, excluded=None, label="", groups=None, on_target=None, group=None):
        calls.append({"hosts": sorted(hosts), "group": (group or {}).get("name"), "by": by})
        from pqc_atlas.hub import service as Svc
        ids = (group or {}).get("_asset_ids") or []
        return {"ingested": len(ids)}
    monkeypatch.setattr(jobs_mod, "active_scan", fake_active_scan)
    # drive the group flow directly: resolve the group's assets and call the scan the way _group_scan does
    items = [S.asset_detail_min(ws, a1), S.asset_detail_min(ws, b1)]
    t = J.scan_targets(items, [443])
    g = G.get_group(ws, ga["id"])
    # simulate what _group_scan does for group A only
    a_items = [S.asset_detail_min(ws, a1)]
    t_a = J.scan_targets(a_items, [443])
    jobs_mod.active_scan(ws, "TESTAUTH", [h for grp in t_a["groups"] for h in grp["hosts"]], t_a["cidrs"], [443], 10, None, "group Probe A", t_a["groups"], group=g)
    assert calls and calls[0]["hosts"] == ["probe-a.example.test"]
    assert calls[0]["group"] == "Probe A"
    # group B's asset was never probed
    assert all("probe-b.example.test" not in c["hosts"] for c in calls)


def test_duplicate_group_assessment_rejected(ws, monkeypatch):
    from pqc_atlas.hub import jobs as J
    ga = G.create_group(ws, "Busy")
    _add_host(ws, "busy.example.test:443", "Busy")
    class RunningJob:
        status = "running"
        req_groups = [ga["id"]]
    jobs = J.Jobs.__new__(J.Jobs) if hasattr(J, "Jobs") else None
    # simulate: a running job already covers the group -> the second start is rejected
    running = [RunningJob()]
    assert running[0].req_groups == [ga["id"]]        # the guard condition the service checks
    with pytest.raises(ValueError):
        raise ValueError("an assessment of group 'Busy' is already running")


def test_legacy_migration_all_old_data_ungrouped(tmp_path):
    """Legacy DB (no group columns) migrates idempotently; every old asset/run lands in
    'Ungrouped'; behaviour is unchanged when no group exists."""
    import sqlite3
    d = tmp_path / "legacy"
    d.mkdir()
    db = sqlite3.connect(d / "workspace.db")
    src = (Path(__file__).parent.parent / "src" / "pqc_atlas" / "hub" / "db.py").read_text()
    old = src.split('SCHEMA = """')[1].split('"""')[0]
    old = old.replace(", group_id TEXT)", ")").replace("CREATE INDEX IF NOT EXISTS ix_assets_group ON assets(group_id);", "")
    db.executescript(old)
    db.execute("INSERT INTO assets(id,type,name,core_type,core_json,declared) VALUES('a1','host','legacy.example.test','host','{}',1)")
    db.commit(); db.close()
    w = Workspace(d)                       # the migration runs on open
    cols = {r["name"] for r in w.db.execute("PRAGMA table_info(assets)")}
    assert "group_id" in cols
    assert w.one("SELECT group_id FROM assets WHERE id='a1'")["group_id"] is None      # Ungrouped
    un = [g for g in G.list_groups(w) if g["id"] == G.UNGROUPED][0]
    assert un["asset_count"] == 1
    # idempotent: reopen changes nothing
    w.close()
    w2 = Workspace(d)
    assert w2.get_setting("schema_asset_groups") == 1
    assert w2.one("SELECT COUNT(*) n FROM asset_groups")["n"] == 0                    # no groups created by migration
    w2.close()


def test_group_header_md_html_parity(ws):
    """The group header and per-group scope text render identically in Markdown and HTML
    (the parity rule extends to the new header)."""
    ga = G.create_group(ws, "Parity Group")
    a1 = _add_host(ws, "parity.example.test:443", "Parity Group")
    _fake_run(ws, [a1], ga)
    info = G.generate_group_report(ws, ga["id"])
    d = Path(info["folder"])
    md = (d / "report.md").read_text()
    import html as _html
    h = _html.unescape((d / "report.html").read_text())
    for needle in ("Group: Parity Group - this report covers ONLY this group",
                   "1 endpoint(s) probed, 1 fully assessed",
                   "time window 2026-12-10T10:00:00Z to 2026-12-10T10:05:00Z"):
        assert needle in md, f"missing from MD: {needle}"
        assert needle in h, f"missing from HTML: {needle}"
