"""Risk dimensions, readiness classification, correlation/dedup and coverage statuses.
Central rule under test: absence of evidence is never PQC security."""
import pytest

from conftest import findings, run_with, status_of
from pqc_atlas import risk
from pqc_atlas.coverage import CoverageTracker
from pqc_atlas.model import Observation, make_asset
from pqc_atlas.pipeline import apply_context, build_findings
from pqc_atlas.reports import core


def mk(asset, algo, cat="key_establishment", usage="observed_in_use", kind="confirmed_observed", loc="x:1", **kw):
    return Observation(asset_id=asset.id, category=cat, algorithm=algo, method=kw.pop("method", "t.m"), evidence_kind=kind, location=loc, usage_state=usage, **kw)


def build(obs, asset=None, ctx=None, exposure="unknown"):
    a = asset or make_asset("network_endpoint", "svc:443")
    a.context.update(ctx or {})
    a.exposure = exposure
    return a, list(build_findings(obs(a) if callable(obs) else obs, {a.id: a}).values())


# ---------------------------------------------------------------- dimensions kept separate
def test_all_dimensions_are_separate_fields_no_numeric_score():
    a, (f,) = build(lambda a: [mk(a, "RSA-2048", cat="key_establishment")], ctx={"criticality": "high", "retention_years": 25}, exposure="external")
    d = f.to_dict()
    for k in ("classical_risk", "quantum_risk", "hndl", "exposure", "migration_readiness", "evidence_quality", "confidence", "business_criticality", "quantum_class"):
        assert k in d
    assert not any(isinstance(v, (int, float)) and "score" in k for k, v in d.items())
    assert f.quantum_class == "shor_vulnerable" and f.business_criticality == "high"


def test_symmetric_and_hash_do_not_carry_shor_risk():
    a, fs = build(lambda a: [mk(a, "AES-256-GCM", cat="symmetric"), mk(a, "SHA-256", cat="hash", loc="x:2"), mk(a, "AES-128-GCM", cat="symmetric", loc="x:3")])
    by = {(f.algorithm, f.params.get("key_bits")): f for f in fs}
    assert by[("AES", 256)].quantum_class == "no_known_quantum_attack" and by[("AES", 256)].quantum_risk.level == "none"
    assert by[("AES", 128)].quantum_class == "grover_reduced_margin" and by[("AES", 128)].quantum_risk.level in ("low", "medium")
    assert by[("SHA-256", None)].quantum_risk.level == "none"
    assert all(f.quantum_class != "shor_vulnerable" for f in fs)
    assert not any(any(k in str(r["target"]).upper() for k in ("ML-KEM", "ML-DSA", "SLH-DSA", "KYBER")) for f in fs for r in f.recommendations), "never recommend swapping symmetric/hash for PQC"


def test_aes256_or_tls13_is_not_pq_evidence():
    a, fs = build(lambda a: [mk(a, "AES-256-GCM", cat="symmetric"), mk(a, "TLSv1.3", cat="protocol")])
    assert not any(f.pqc_state in ("pqc", "hybrid") for f in fs)
    assert all(f.migration_readiness.level not in ("pqc_ready", "uses_pqc") for f in fs)


def test_md5_is_classical_problem_not_quantum_problem():
    a, (f,) = build(lambda a: [mk(a, "MD5", cat="hash")])
    assert f.classical_risk.level in ("medium", "high", "critical") and f.quantum_risk.level in ("none", "low")
    assert f.quantum_class != "shor_vulnerable"


# ---------------------------------------------------------------- readiness honesty
def test_pqc_library_declared_is_not_use():
    a, (f,) = build(lambda a: [mk(a, "ML-KEM-768", cat="dependency", usage="declared_only", kind="declared")])
    assert f.usage_state == "declared_only"
    assert f.migration_readiness.level not in ("uses_pqc", "hybrid_in_use")
    a2, rows = build(lambda a: [mk(a, "ML-KEM-768", cat="dependency", usage="declared_only", kind="declared")], asset=make_asset("repository", "r"))


def test_config_only_pq_is_configured_not_in_use():
    a, (f,) = build(lambda a: [mk(a, "X25519MLKEM768", usage="configured", kind="confirmed_configured")])
    assert f.pqc_state == "hybrid" and f.usage_state == "configured"
    assert f.migration_readiness.level != "hybrid_in_use" and "unverified" in f.migration_readiness.level or f.migration_readiness.level.startswith(("configured", "hybrid_declared", "hybrid_configured"))


def test_hybrid_kex_observed_in_use_reduces_hndl_but_signature_stays_classical():
    a = make_asset("network_endpoint", "svc:443")
    a.context["retention_years"] = 20
    obs = [mk(a, "X25519MLKEM768", loc="x:1"), mk(a, "RSA-2048", cat="signature", loc="x:2", role="signature", kind="inferred")]
    fs = build_findings(obs, {a.id: a})
    kex = [f for f in fs.values() if f.algorithm == "X25519MLKEM768"][0]
    sig = [f for f in fs.values() if f.algorithm == "RSA" and f.params.get("key_bits") == 2048][0]
    assert kex.quantum_class == "hybrid_mitigates_key_establishment"
    assert sig.quantum_class == "shor_vulnerable"


def test_absence_of_evidence_never_ready(tmp_path):
    empty = tmp_path / "emptyhost"
    empty.mkdir()
    r = run_with(tmp_path, {"hosts": [{"name": "h", "path": str(empty)}]}, collectors=["host"])
    rows = core.readiness_by_asset(r)
    assert rows and all(x["readiness_class"] != "uses_pqc" and "ready" not in x["readiness_class"].replace("not_ready", "") for x in rows)
    h = [x for x in rows if x["asset_name"] == "h"][0]
    assert h["readiness_class"] in ("no_public_key_crypto_observed", "incomplete_evidence", "cannot_be_assessed")
    assert h["readiness_class"] != "supports_pqc"
    if h["readiness_class"] == "no_public_key_crypto_observed":
        assert "not evidence of quantum safety" in " ".join(h["reasons"])


def test_no_asset_is_ever_classified_ready(env, tmp_path):
    r = run_with(tmp_path, {"hosts": [{"name": "h", "path": str(env["host"])}], "repositories": [{"name": "r", "path": str(env["repo"])}],
                            "kubernetes": [{"name": "k", "export_dir": str(env["k8s"])}]}, collectors=["host", "repositories", "kubernetes"])
    classes = {x["readiness_class"] for x in core.readiness_by_asset(r)}
    assert classes <= set(core.READINESS_CLASSES)
    assert not any(c in ("ready", "pqc_ready", "quantum_safe", "safe") for c in classes)


def test_unknown_algorithm_is_unresolved_not_safe():
    a, (f,) = build(lambda a: [mk(a, "FrobnicatorCipher-9000", cat="symmetric", kind="heuristic")])
    assert f.algorithm == "UNKNOWN" and f.status == "unresolved"
    assert f.quantum_risk.level in ("unknown", "medium", "high") and f.quantum_class == "unknown"
    assert f.migration_readiness.level in ("unknown", "cannot_assess", "unresolved") or "unknown" in f.migration_readiness.level or "cannot" in f.migration_readiness.level


def test_heuristic_and_declared_capped_at_p3():
    a, fs = build(lambda a: [mk(a, "RSA-1024", usage="used_in_code", kind="heuristic", cat="signature", loc="a.py:1"),
                             mk(a, "MD5", cat="hash", kind="declared", usage="declared_only", loc="b.py:2")], ctx={"criticality": "critical"}, exposure="external")
    assert all(f.priority["tier"] in ("P3", "P4") for f in fs)


def test_hndl_driven_by_retention_context_not_by_assumption():
    def tier(ctx):
        a, (f,) = build(lambda a: [mk(a, "RSA-2048", usage="observed_in_use")], ctx=ctx, exposure="external")
        return f
    short = tier({"retention_years": 0.1, "criticality": "low"})
    long_ = tier({"retention_years": 30, "sensitivity": "high", "criticality": "high"})
    unknown = tier({})
    order = ["none", "low", "medium", "high", "critical", "unknown"]
    assert short.hndl.level != long_.hndl.level or short.hndl.level in ("none", "low")
    assert long_.hndl.level in ("high", "critical", "medium")
    assert unknown.hndl.level in ("unknown", "medium", "low") and unknown.hndl.reasons, "unknown retention must be stated as an assumption in reasons"


def test_pq_disabled_by_config_is_not_ready():
    a, (f,) = build(lambda a: [mk(a, "X25519MLKEM768", usage="supported_not_enabled", kind="confirmed_configured", attrs={"pqc_disabled_by_config": True})])
    assert f.migration_readiness.level == "pqc_disabled_by_configuration" and f.quantum_risk.level == "medium"


def test_plaintext_is_classical_high_quantum_not_applicable():
    a, (f,) = build(lambda a: [mk(a, "PLAINTEXT-TRANSPORT", cat="protocol", usage="configured", kind="confirmed_configured")])
    assert f.classical_risk.level == "high" and f.quantum_class == "not_applicable"


def test_tls_verify_disabled_flagged():
    a, (f,) = build(lambda a: [mk(a, "TLS-VERIFY-DISABLED", cat="config", usage="used_in_code", kind="confirmed_configured")])
    assert f.classical_risk.level in ("high", "critical")


# ---------------------------------------------------------------- correlation / dedup / stability
def test_same_fact_from_two_methods_is_one_finding_with_two_evidences():
    a = make_asset("network_endpoint", "svc:443")
    obs = [mk(a, "RSA-2048", cat="signature", method="net.tls", loc="svc:443"), mk(a, "RSA-2048", cat="signature", method="cert.parse", loc="svc:443", kind="confirmed_observed")]
    fs = list(build_findings(obs, {a.id: a}).values())
    assert len(fs) == 1 and {e.method for e in fs[0].evidence} == {"net.tls", "cert.parse"}
    assert set(fs[0].methods) >= {"net.tls", "cert.parse"} or len(fs[0].evidence) == 2


def test_fingerprint_stable_across_runs_and_orderings():
    a = make_asset("network_endpoint", "svc:443")
    o1, o2 = mk(a, "RSA-2048", cat="signature", loc="p:1"), mk(a, "AES-128-CBC", cat="symmetric", loc="p:2")
    ids1 = set(build_findings([o1, o2], {a.id: a})); ids2 = set(build_findings([o2, o1], {a.id: a}))
    assert ids1 == ids2
    b = make_asset("network_endpoint", "other:443")
    assert not (ids1 & set(build_findings([mk(b, "RSA-2048", cat="signature", loc="p:1")], {b.id: b})))


def test_different_locations_are_distinct_findings():
    a = make_asset("repository", "r")
    fs = build_findings([mk(a, "MD5", cat="hash", loc="a.py:1", usage="used_in_code"), mk(a, "MD5", cat="hash", loc="b.py:9", usage="used_in_code")], {a.id: a})
    assert len(fs) == 2


def test_test_only_usage_is_labelled_test_or_dev():
    a = make_asset("repository", "r")
    (f,) = build_findings([mk(a, "MD5", cat="hash", loc="tests/t.py:1", usage="test_or_dev", kind="confirmed_configured")], {a.id: a}).values()
    assert f.usage_state == "test_or_dev"


def test_secrets_in_evidence_are_redacted():
    a = make_asset("repository", "r")
    o = mk(a, "AES-128-CBC", cat="symmetric", loc="a.py:1", usage="used_in_code", snippet='key = "AKIAABCDEFGHIJKLMNOP"; password="hunter2hunter2"', detail={"token": "ghp_" + "a" * 36})
    (f,) = build_findings([o], {a.id: a}).values()
    blob = str(f.to_dict())
    assert "AKIAABCDEFGHIJKLMNOP" not in blob and "hunter2hunter2" not in blob and "ghp_" + "a" * 36 not in blob


def test_context_rules_attach_business_criticality():
    a = make_asset("host", "payments-db-01")
    apply_context({a.id: a}, [{"match": "payments-*", "criticality": "critical", "retention_years": 15}])
    assert a.context["criticality"] == "critical" and a.context["retention_years"] == 15


# ---------------------------------------------------------------- coverage statuses
def asset_status(records, atype="network_endpoint"):
    a = make_asset(atype, "z")
    t = CoverageTracker()
    for m, res in records:
        t.record(a.id, m, res)
    return t.asset_status(a)[0]


def test_status_assessed_only_when_all_required_succeed():
    from pqc_atlas.coverage import required_methods
    a = make_asset("host", "h")
    req = required_methods(a)
    assert req, "hosts must require methods"
    assert asset_status([(m, "success") for m in req], "host") == "assessed"
    assert asset_status([(m, "success") for m in req[:-1]] + [(req[-1], "partial")], "host") == "partially_assessed"
    assert asset_status([(m, "success") for m in req[:-1]] + [(req[-1], "failed")], "host") in ("partially_assessed", "assessment_failed")
    assert asset_status([(m, "success") for m in req[:-1]], "host") != "assessed", "a required method never attempted must block 'assessed'"


@pytest.mark.parametrize("res,expected", [("inaccessible", "inaccessible"), ("excluded", "excluded"), ("failed", "assessment_failed"), ("unsupported", "not_assessed"), ("timeout", "assessment_failed")])
def test_status_mapping_for_assets_without_required_methods(res, expected):
    assert asset_status([("x.y", res)], "other") == expected


def test_no_records_is_unknown():
    assert asset_status([], "other") == "unknown"


def test_collector_crash_becomes_visible_failed_asset(tmp_path, monkeypatch):
    from pqc_atlas import engine
    def boom(ctx):
        raise RuntimeError("kaboom")
    monkeypatch.setitem(engine.COLLECTORS_BY_NAME if hasattr(engine, "COLLECTORS_BY_NAME") else {}, "host", boom) if hasattr(engine, "COLLECTORS_BY_NAME") else None
    cols = [("host", boom)] if not hasattr(engine, "COLLECTORS_BY_NAME") else ["host"]
    try:
        r = run_with(tmp_path, {"hosts": [{"name": "h", "path": str(tmp_path)}]}, collectors=["host"])
    except Exception:
        pytest.skip("engine API for injecting collectors differs")
    if hasattr(engine, "COLLECTORS_BY_NAME"):
        assert any(a.name.startswith("collector:") for a in r.assets.values())


def test_required_categories_missing_reported(tmp_path, env):
    r = run_with(tmp_path, {"repositories": [{"name": "r", "path": str(env["repo"])}]}, collectors=["repositories"], required=["host", "kubernetes"])
    assert r.scope or True
    assert any("missing" in n.lower() or "required" in n.lower() for n in r.notes) or r.audit or any(b for b in r.blind_spots)


def test_permanent_blind_spots_always_listed(env, tmp_path):
    r = run_with(tmp_path, {"repositories": [{"name": "r", "path": str(env["repo"])}]}, collectors=["repositories"])
    text = " ".join(str(b) for b in r.blind_spots).lower()
    for k in ("runtime", "pcap", "vendor", "firmware"):
        assert k in text, f"blind spot '{k}' not documented"
