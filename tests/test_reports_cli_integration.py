import csv
import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import findings, run_with
from pqc_atlas.reports import core, diff, exports, render
from pqc_atlas.run import RunResult, merge_runs, update_run
from pqc_atlas.store import Store

SECRETS = ["TOPSECRET", "hunter2", "SuperSecretValue", "ROUTEKEYSECRET", "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY"]


@pytest.fixture(scope="module")
def full(env, tmp_path_factory):
    tp = tmp_path_factory.mktemp("full")
    return run_with(tp, {"hosts": [{"name": "web01", "path": str(env["host"])}], "repositories": [{"name": "shop", "path": str(env["repo"])}],
                         "kubernetes": [{"name": "k", "export_dir": str(env["k8s"])}], "storage": [{"name": "disk", "path": str(env["atrest"])}],
                         "cloud": [{"provider": "aws-kms", "name": "aws", "export": str(env["cloud"]["aws-kms.json"])}, {"provider": "gcp-kms", "name": "gcp", "export": str(env["cloud"]["gcp-kms.json"])}]},
                    collectors=["host", "repositories", "kubernetes", "storage", "cloud"],
                    context=[{"match": "web01", "criticality": "high", "retention_years": 15, "exposure": "external"}])


# ---------------------------------------------------------------- reports
def test_bundle_has_all_required_outputs(full):
    b = core.build_all(full)
    for k in ("inventory", "readiness", "risk", "coverage", "roadmap", "summary"):
        assert k in b, k
    assert b["inventory"] and len(b["inventory"]) == len(full.findings)


def test_readiness_report_uses_required_classes_and_never_ready(full):
    rr = core.readiness_report(full)
    assert set(rr["summary"]) <= set(core.READINESS_CLASSES)
    for c in ("uses_pqc", "hybrid", "supports_pqc", "classical", "not_ready", "cannot_be_assessed", "incomplete_evidence"):
        assert c in core.READINESS_CLASSES
    assert not any("ready" == c or c.endswith("_ready") and c != "not_ready" for c in core.READINESS_CLASSES)


def test_every_asset_has_an_explicit_status(full):
    cov = core.coverage_report(full)
    valid = {"assessed", "partially_assessed", "not_assessed", "inaccessible", "excluded", "assessment_failed", "unknown"}
    for aid in full.assets:
        assert full.statuses.get(aid, {}).get("status") in valid, full.assets[aid].name
    assert cov["blind_spots"] and cov["totals"]


def test_roadmap_never_claims_automatic_change(full):
    rm = core.roadmap(full)
    txt = json.dumps(rm).lower()
    assert "no automatic" in txt or "no changes are made" in txt or "does not change" in txt
    assert rm.get("phases") or rm.get("items")


def test_risk_report_sorted_by_priority(full):
    rr = core.risk_report(full)
    order = [core.TIER_ORDER[r["priority"]] for r in rr["top_findings"]]
    assert order and order == sorted(order)
    assert "NOT asserted" in rr["timeline_statement"] and "no single combined score" in rr["methodology"]
    assert set(rr["dimensions"]) >= {"classical_risk", "quantum_risk", "hndl", "migration_readiness"}


def test_inventory_search_and_filter(full):
    rows = core.inventory_rows(full)
    hits = core.filter_rows(rows, text="md5")
    assert hits and all("md5" in json.dumps(r, default=str).lower() for r in hits)
    p01 = core.filter_rows(rows, priority="P0,P1")
    assert all(r["priority"] in ("P0", "P1") for r in p01)
    assert core.filter_rows(rows, text="zzz-not-there") == []


# ---------------------------------------------------------------- exports
def test_json_roundtrip_is_lossless(full):
    back = RunResult.from_dict(json.loads(exports.to_json(full)))
    assert set(back.findings) == set(full.findings) and set(back.assets) == set(full.assets)
    assert back.statuses == full.statuses


def test_csv_parses_and_neutralises_formula_injection(full):
    rows = list(csv.DictReader(io.StringIO(exports.inventory_csv(full))))
    assert len(rows) == len(full.findings) and "quantum_risk" in rows[0] and "classical_risk" in rows[0]
    assert not any(v[:1] in ("=", "+", "@", "-") and not re.match(r"^-?\d", v) for r in rows for v in r.values() if v)
    assert exports._csv_safe("=cmd|' /C calc'!A0").startswith("'")
    assert exports._csv_safe("@SUM(A1)").startswith("'")
    assert exports._csv_safe("+1+1").startswith("'") or exports._csv_safe("+1+1") == "+1+1"
    cov = list(csv.DictReader(io.StringIO(exports.coverage_csv(full))))
    assert cov and {"asset_name", "status"} <= set(cov[0]) | {"asset"}


def test_sarif_structure(full):
    s = json.loads(exports.sarif(full))
    assert s["version"] == "2.1.0" and s["runs"][0]["tool"]["driver"]["name"]
    res = s["runs"][0]["results"]
    assert res and all(r["ruleId"] and r["message"]["text"] and r["level"] in ("none", "note", "warning", "error") for r in res)
    rule_ids = {r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in res} <= rule_ids


def test_cbom_structure(full):
    c = json.loads(exports.cbom(full))
    assert c["bomFormat"] == "CycloneDX" and c["specVersion"].startswith("1.")
    comps = [x for x in c["components"] if x["type"] == "cryptographic-asset"]
    assert comps and all("cryptoProperties" in x and x["cryptoProperties"]["assetType"] in ("algorithm", "certificate", "protocol", "related-crypto-material") for x in comps)
    assert len({x["bom-ref"] for x in c["components"]}) == len(c["components"])


def test_siem_jsonl_and_cmdb(full):
    lines = [json.loads(l) for l in exports.siem_jsonl(full).splitlines() if l.strip()]
    assert lines and all("finding_id" in l or "event" in l for l in lines)
    assert list(csv.DictReader(io.StringIO(exports.cmdb_csv(full))))


def test_no_secrets_in_any_export(full):
    blobs = [exports.to_json(full), exports.inventory_csv(full), exports.coverage_csv(full), exports.sarif(full), exports.cbom(full), exports.siem_jsonl(full), exports.cmdb_csv(full),
             render.markdown(full), render.html_report(full)]
    for b in blobs:
        for s in SECRETS:
            assert s not in b, s


def test_html_report_is_offline_and_escapes(full):
    h = render.html_report(full)
    # offline: no external scripts/stylesheets/resources of any kind (inline CSS/JS only)
    assert "<script src=" not in h and "<link rel=\"stylesheet\"" not in h and "https://" not in h
    # the redesign intentionally ADDS a CDN section to the report (spec: third-party dependencies);
    # what must never appear is an external CDN reference. The section renders only when CDN
    # attribution exists, and then the edge-not-origin caveat must be present with it.
    from pqc_atlas.reports import core as _core
    if _core.cdn_fronted(full):
        assert "CDN-fronted endpoints" in h and "cdn edge, not the origin" in h.lower()
    else:
        assert "CDN-fronted endpoints" not in h
    assert "not a statement of" in h.lower() or "not evidence" in h.lower() or "blind" in h.lower()


def test_markdown_states_limitations(full):
    m = render.markdown(full).lower()
    assert "blind spot" in m and "coverage" in m and "evidence" in m


def test_kubernetes_report_rendering(full):
    cl = [a for a in full.assets.values() if a.type == "k8s_cluster"][0]
    md = render.k8s_markdown(core.kubernetes_cluster_report(full, cl))
    assert "NOT fully assessed" in md and "control_plane" in md


# ---------------------------------------------------------------- diff / merge / incremental / store
def test_diff_new_and_resolved_and_status(env, tmp_path):
    import shutil
    repo = tmp_path / "repo"
    shutil.copytree(env["repo"], repo)
    t = {"repositories": [{"name": "shop", "path": str(repo)}]}
    r1 = run_with(tmp_path / "a" if (tmp_path / "a").mkdir() is None else tmp_path, t, collectors=["repositories"])
    (repo / "added.py").write_text("import hashlib\nhashlib.md5(b'x')\nhashlib.sha1(b'y')\n")
    r2 = run_with(tmp_path, t, collectors=["repositories"])
    d = diff.diff_runs(r1, r2)
    assert d["new_findings"] and not d["resolved_findings"]
    (repo / "added.py").unlink()
    r3 = run_with(tmp_path, t, collectors=["repositories"])
    d2 = diff.diff_runs(r2, r3)
    assert d2["resolved_findings"] and not d2["new_findings"]
    assert "markdown" and diff.markdown(d2)


def test_missing_asset_in_partial_run_is_not_reported_fixed(env, tmp_path):
    full = run_with(tmp_path, {"hosts": [{"name": "h", "path": str(env["host"])}], "repositories": [{"name": "r", "path": str(env["repo"])}]}, collectors=["host", "repositories"])
    part = run_with(tmp_path, {"repositories": [{"name": "r", "path": str(env["repo"])}]}, collectors=["repositories"])
    d = diff.diff_runs(full, part)
    assert not any(x["asset_name"] == "h" for x in d["resolved_findings"])
    assert d["findings_on_assets_absent_from_new_run"] > 0 and "h" in d["assets_removed"]


def test_merge_shards_unions_without_duplication(env, tmp_path):
    a = run_with(tmp_path, {"hosts": [{"name": "h", "path": str(env["host"])}]}, collectors=["host"])
    b = run_with(tmp_path, {"repositories": [{"name": "r", "path": str(env["repo"])}]}, collectors=["repositories"])
    m = merge_runs([a, b])
    assert set(m.findings) == set(a.findings) | set(b.findings) and set(m.assets) == set(a.assets) | set(b.assets)
    m2 = merge_runs([a, a])
    assert set(m2.findings) == set(a.findings) and len(m2.coverage) <= len(a.coverage) * 2


def test_update_run_replaces_reassessed_and_carries_over_rest(env, tmp_path):
    base = run_with(tmp_path, {"hosts": [{"name": "h", "path": str(env["host"])}], "repositories": [{"name": "r", "path": str(env["repo"])}]}, collectors=["host", "repositories"])
    new = run_with(tmp_path, {"repositories": [{"name": "r", "path": str(env["repo"])}]}, collectors=["repositories"])
    up = update_run(base, new)
    host = [a for a in up.assets.values() if a.name == "h"][0]
    assert host.id in up.statuses
    assert any(f.asset_id == host.id for f in up.findings.values())
    assert any("carried_over_from_run" in json.dumps(v, default=str) for v in list(up.statuses.values()) + up.coverage + list(up.notes)) or up.notes


def test_store_history_trend_compare(env, tmp_path):
    import shutil
    repo = tmp_path / "repo"
    shutil.copytree(env["repo"], repo)
    t = {"repositories": [{"name": "shop", "path": str(repo)}]}
    s = Store(tmp_path / "h.db")
    r1 = run_with(tmp_path, t, collectors=["repositories"])
    s.save_run(r1)
    with pytest.raises(ValueError):
        s.save_run(r1)         # append-only
    (repo / "n.py").write_text("import hashlib\nhashlib.md5(b'1')\n")
    r2 = run_with(tmp_path, t, collectors=["repositories"])
    s.save_run(r2)
    assert len(s.runs()) == 2 and s.resolve("latest") == r2.run_id and s.resolve("previous") == r1.run_id
    assert s.load("latest").run_id == r2.run_id and set(s.load(r1.run_id[:8]).findings) == set(r1.findings)
    new_f = set(r2.findings) - set(r1.findings)
    assert new_f and len(s.finding_history(next(iter(new_f)))) == 1
    assert len(s.trend()) == 2
    assert s.compare()["new_findings"]
    s.close()


# ---------------------------------------------------------------- CLI
def cli(*args, cwd=None):
    return subprocess.run([sys.executable, "-m", "pqc_atlas.cli", *map(str, args)], capture_output=True, text=True, cwd=cwd)


@pytest.fixture
def scope_file(env, tmp_path):
    p = tmp_path / "scope.toml"
    p.write_text(f'''[run]
name = "cli-test"
workers = 2
[authorization]
[[targets.hosts]]
name = "web01"
path = "{env['host']}"
[[targets.repositories]]
name = "shop"
path = "{env['repo']}"
[[targets.kubernetes]]
name = "k"
export_dir = "{env['k8s']}"
''')
    return p


def test_cli_full_cycle(scope_file, tmp_path):
    out = tmp_path / "o1"
    db = tmp_path / "c.db"
    r = cli("scan", "--scope", scope_file, "--out", out, "--store", db)
    assert r.returncode == 0, r.stderr
    for f in ("run.json", "audit.jsonl", "report.md", "report.html"):
        assert (out / f).exists(), f
    run = out / "run.json"
    assert cli("audit-verify", out / "audit.jsonl").returncode == 0
    q = cli("query", "--run", run, "--text", "md5", "--json")
    assert q.returncode == 0 and isinstance(json.loads(q.stdout), list)
    e = cli("export", "--run", run, "--format", "sarif")
    assert json.loads(e.stdout)["version"] == "2.1.0"
    assert cli("export", "--run", run, "--format", "cbom").returncode == 0
    out2 = tmp_path / "o2"
    r2 = cli("scan", "--scope", scope_file, "--out", out2, "--store", db, "--only", "repositories", "--baseline", run)
    assert r2.returncode == 0, r2.stderr
    assert cli("diff", run, out2 / "run.json").returncode == 0
    h = cli("history", "--store", db, "--compare")
    assert h.returncode == 0 and "run" in h.stdout.lower()
    m = cli("merge", run, out2 / "run.json", "--out", tmp_path / "m.json")
    assert m.returncode == 0 and (tmp_path / "m.json").exists()
    assert cli("kb").returncode == 0


def test_cli_tampered_audit_detected(scope_file, tmp_path):
    out = tmp_path / "o"
    assert cli("scan", "--scope", scope_file, "--out", out, "--only", "repositories").returncode == 0
    p = out / "audit.jsonl"
    lines = p.read_text().splitlines()
    lines[1] = lines[1].replace("scan", "xxxx", 1) if "scan" in lines[1] else lines[1][:-3] + "0}\n"
    p.write_text("\n".join(lines) + "\n")
    assert cli("audit-verify", p).returncode != 0


def test_cli_bad_scope_is_an_error_not_a_crash(tmp_path):
    p = tmp_path / "bad.toml"
    p.write_text("this is not = [valid")
    r = cli("scan", "--scope", p, "--out", tmp_path / "o")
    assert r.returncode == 2 and "Traceback" not in r.stderr


# ---------------------------------------------------------------- integration with live TLS endpoints
def test_integration_mixed_estate_with_live_tls(env, tmp_path, tls_servers):
    AUTH = {"active_scan": True, "authorized_by": "test-suite", "allowed_networks": ["127.0.0.0/8"]}
    targets = {"hosts": [{"name": "web01", "path": str(env["host"])}], "repositories": [{"name": "shop", "path": str(env["repo"])}],
               "kubernetes": [{"name": "k", "export_dir": str(env["k8s"])}],
               "network": [{"host": "127.0.0.1", "ports": [tls_servers["classical"], tls_servers["hybrid"], tls_servers["legacy12"]], "protocol": "tls"}]}
    r = run_with(tmp_path, targets, auth=AUTH, collectors=["host", "repositories", "kubernetes", "network"])
    rows = {x["asset_name"]: x for x in core.readiness_by_asset(r)}
    cl, hy, lg = (rows[f"127.0.0.1:{tls_servers[k]}"] for k in ("classical", "hybrid", "legacy12"))
    assert cl["readiness_class"] == "classical"
    assert lg["readiness_class"] in ("classical", "not_ready"), "TLS1.2/static-RSA is never 'ready'; it is classical (or not_ready), and cannot carry PQ key exchange"
    assert any(f.algorithm == "RSA" and f.purpose == "key_establishment" and f.classical_risk.level in ("medium", "high") for f in r.findings.values() if f.asset_id and core.root_of(r, f.asset_id) == lg["asset_id"]), "static RSA key exchange flagged"
    import ssl
    if "3.5" in ssl.OPENSSL_VERSION or "3.6" in ssl.OPENSSL_VERSION:
        assert hy["readiness_class"] == "hybrid" and any("certificate chain/signatures" in c for c in hy["caveats"])
        assert hy["pq_scope"]["signature"].get("classical")
    assert next(x for x in rows.values() if x["asset_type"] == "k8s_cluster")["coverage_status"] == "partially_assessed"
    assert {x["readiness_class"] for x in rows.values()} <= set(core.READINESS_CLASSES)
    blob = json.dumps(r.to_dict(), default=str)
    assert not any(s in blob for s in SECRETS)


def test_cli_classification_option(scope_file, tmp_path):
    """--classification (default Confidential) flows into report.html, report.md and summary.md."""
    out = tmp_path / "o-cls"
    r = cli("scan", "--scope", scope_file, "--out", out, "--classification", "Internal")
    assert r.returncode == 0, r.stderr
    html = (out / "report.html").read_text()
    assert "INTERNAL" in html and 'content:"Internal"' in html and "CONFIDENTIAL" not in html
    md = (out / "report.md").read_text()
    assert "**Internal**" in md and "**Confidential**" not in md
    assert "Internal" in (out / "summary.md").read_text()
    # default stays Confidential without the flag
    out2 = tmp_path / "o-def"
    assert cli("scan", "--scope", scope_file, "--out", out2).returncode == 0
    assert "CONFIDENTIAL" in (out2 / "report.html").read_text()
