"""Prioritisation policy regression tests (docs/RISK_METHODOLOGY.md).

Covers the refined rules: Rule C (unknown HNDL never P2, per-exposure table), Rule D
(long-lived signatures need CONFIRMED active trust + the policy-profile horizon gate),
track-specific evidence caps, the per-track business-critical modifier, actionability,
remediation owner, policy profiles, and the wording rules (no compliance claims).
Generic fixtures only (RFC 2606 names); no real company domains.
"""
import pytest

from pqc_atlas import risk
from pqc_atlas.model import Observation, make_asset
from pqc_atlas.pipeline import build_findings
from pqc_atlas.reports import exports

CA15 = {"trust_tags": ["intermediate_ca"], "validity_years": 15.0, "not_after": "2040-08-24",
        "chain_source": "ssl-module"}          # the "15-year intermediate CA" fixture


def build(algo, attrs, ctx=None, exposure="external", cat="certificate", usage="observed_in_use",
          kind="confirmed_observed", settings=None, role="signature", loc="svc.example.test:443#cert1", params=None):
    a = make_asset("network_endpoint", "svc.example.test:443")
    a.context.update(ctx or {})
    a.exposure = exposure
    o = Observation(asset_id=a.id, category=cat, algorithm=algo, method="t.m", evidence_kind=kind,
                    location=loc, usage_state=usage, role=role, attrs=attrs, params=params or {})
    (f,) = build_findings([o], {a.id: a}, settings).values()
    return f


def kex(algo="RSA-2048", ctx=None, exposure="external", **kw):
    attrs = {**kw.pop("attrs", {}), "protocol": "tls"}
    return build(algo, attrs, ctx=ctx, exposure=exposure, cat="key_establishment",
                 role="key_establishment", loc="svc.example.test:443#1", **kw)


# ---------------------------------------------------------------- Rule D: trust-path relevance
def test_unverified_15y_intermediate_presented_by_server_is_p3_not_p2():
    f = build("RSA-2048", {**CA15, "trust_status": "presented_unverified"})
    assert f.priority["tier"] == "P3"
    assert f.quantum_risk.level == "medium"
    assert "not verified" in f.priority["reasons"][0]
    assert "remediation owner: issuing_ca" in f.priority["reasons"][0]


def test_confirmed_trusted_15y_intermediate_is_p2():
    f = build("RSA-2048", {**CA15, "trust_status": "confirmed_trusted", "trust_basis": "chain validated against the platform trust store"})
    assert f.priority["tier"] == "P2" and f.quantum_risk.level == "high"
    assert "outlives the deprecation date 2030-12-31" in f.priority["reasons"][0]
    assert "also outlives the disallow date 2035-12-31" in f.priority["reasons"][0]


def test_confirmed_trusted_expiring_before_horizon_is_p3():
    f = build("RSA-2048", {**CA15, "validity_years": 5.5, "not_after": "2029-06-01", "trust_status": "confirmed_trusted"})
    assert f.priority["tier"] == "P3"
    assert "before the deprecation date" in f.priority["reasons"][0]


def test_presented_long_lived_leaf_from_private_pki_without_confirmed_trust_is_p3():
    f = build("RSA-2048", {"validity_years": 6.0, "not_after": "2035-01-01", "chain_source": "ssl-module",
                           "trust_status": "presented_unverified", "is_ca": False})
    assert f.priority["tier"] == "P3"
    assert "leaf certificate" in f.priority["reasons"][0]


def test_short_lived_certificate_and_auth_identity_is_p3():
    f = build("RSA-2048", {"validity_years": 0.5, "not_after": "2027-06-01", "chain_source": "ssl-module",
                           "trust_status": "confirmed_trusted", "is_ca": False})
    assert f.priority["tier"] == "P3"


def test_code_signing_confirmed_active_is_p2_unconfirmed_is_p3():
    on = build("RSA-2048", {"trust_tags": ["code_signing"], "not_after": ""}, cat="key_material", usage="observed_in_use")
    assert on.priority["tier"] == "P2"
    off = build("RSA-2048", {"trust_tags": ["code_signing"], "not_after": ""}, cat="key_material", usage="configured")
    assert off.priority["tier"] == "P3"


def test_device_identity_observed_in_use_is_p2():
    f = build("RSA-2048", {"trust_tags": ["device_identity"], "protocol": "ssh", "not_after": ""}, cat="key_material")
    assert f.priority["tier"] == "P2"
    assert f.priority["actionability"] == "yes_replace_or_reissue"


def test_long_validity_alone_never_establishes_trust():
    # 15-year validity, no trust role beyond the CA tag, no chain_source, not checked -> P3
    f = build("RSA-2048", {"trust_tags": ["intermediate_ca"], "validity_years": 15.0, "not_after": "2040-08-24"})
    assert f.priority["tier"] == "P3"


# ---------------------------------------------------------------- remediation owner / actionability
def test_public_ca_ownership_does_not_lower_tier_but_sets_owner_and_actionability():
    unverified = build("RSA-2048", {**CA15, "trust_status": "presented_unverified"})
    trusted = build("RSA-2048", {**CA15, "trust_status": "confirmed_trusted"})
    assert unverified.priority["tier"] == "P3" and trusted.priority["tier"] == "P2"   # tier is technical only
    for f in (unverified, trusted):
        assert f.attrs["remediation_owner"] == "issuing_ca"
        assert f.priority["actionability"] == "no_third_party"
    recs = " ".join(r["action"] for r in trusted.recommendations)
    assert "issuing CA" in recs or "vendor" in recs
    own = build("RSA-2048", {"trust_tags": ["root_ca"], "validity_years": 15.0, "not_after": "2040-08-24",
                             "trust_status": "confirmed_trusted", "trust_basis": "certificate located in a platform trust store"})
    assert own.attrs["remediation_owner"] == "organisation"
    assert own.priority["actionability"] == "yes_replace_or_reissue"
    assert "your own" in " ".join(r["action"] for r in own.recommendations)


def test_actionability_never_alters_the_tier():
    for attrs, expect in (({**CA15, "trust_status": "presented_unverified"}, "P3"), ({**CA15, "trust_status": "confirmed_trusted"}, "P2")):
        f = build("RSA-2048", attrs)
        assert f.priority["actionability"] == "no_third_party"
        assert f.priority["tier"] == expect


def test_leaf_certificate_actionability_is_yours_no_ca_capability_claim():
    """The organisation's own leaf certificate is actionable by you (reissue/replace) - it never
    lands under 'track the third party'. No claim is made about CA PQ-issuance capability."""
    f = build("RSA-2048", {"validity_years": 0.5, "not_after": "2027-06-01", "chain_source": "ssl-module", "trust_status": "confirmed_trusted"})
    assert f.priority["actionability"] == "yes_replace_or_reissue"
    assert "issuing CA" not in " ".join(r["action"] for r in f.recommendations)


def test_kex_actionability_config_change_when_stack_offers_hybrid():
    f = kex(attrs={"stack_pqc_capable": True})
    assert f.priority["actionability"] == "yes_config_change"
    f = kex(attrs={"stack_pqc_capable": False})
    assert f.priority["actionability"] == "yes_config_change"
    f = kex(attrs={"vendor_managed": True})
    assert f.priority["actionability"] == "no_third_party"


# ---------------------------------------------------------------- Rule C: HNDL and unknown retention
def test_unknown_hndl_is_a_p4_observation_with_needs_context_never_p2():
    """The negotiated classical curve itself is not a defect: with an UNKNOWN confidentiality
    lifetime the key-establishment observation is P4 (informational, needs-context flag), never
    a ranked finding and never P2 by exposure alone."""
    f = kex()
    assert f.priority["tier"] == "P4"
    assert f.priority.get("needs_context") is True
    assert "needs context" in f.priority["reasons"][0]
    assert any("retention" in r["action"].lower() for r in f.recommendations)


def test_medium_hndl_external_p2_internal_p3():
    assert kex(ctx={"retention_years": 7}).priority["tier"] == "P2"
    assert kex(ctx={"retention_years": 7}, exposure="internal").priority["tier"] == "P3"


def test_high_hndl_external_p1():
    assert kex(ctx={"retention_years": 25}).priority["tier"] == "P1"


def test_high_hndl_internal_p2_and_p1_only_with_top_class_sensitivity():
    """Top class = "secret" OR "critical" (equal); "high" is not top class. Data sensitivity is a
    separate field from asset business criticality."""
    assert kex(ctx={"retention_years": 25, "sensitivity": "high"}, exposure="internal").priority["tier"] == "P2"
    assert kex(ctx={"retention_years": 25, "sensitivity": "secret"}, exposure="internal").priority["tier"] == "P1"
    assert kex(ctx={"retention_years": 25, "sensitivity": "critical"}, exposure="internal").priority["tier"] == "P1"
    # "critical" sensitivity must not be confused with business criticality: criticality alone
    # (without top-class sensitivity) does not make an internal HNDL-high finding P1
    f = kex(ctx={"retention_years": 25, "criticality": "critical"}, exposure="internal")
    assert f.priority["tier"] == "P2"
    # external behaviour unchanged: HNDL high -> P1 regardless of sensitivity
    assert kex(ctx={"retention_years": 25, "sensitivity": "high"}).priority["tier"] == "P1"
    assert kex(ctx={"retention_years": 25, "sensitivity": "low"}).priority["tier"] == "P1"


def test_top_class_sensitivity_without_retention_gives_hndl_high():
    for s in ("secret", "critical"):
        f = kex(ctx={"sensitivity": s})
        assert f.hndl.level == "high" and "top class" in f.hndl.reasons[0]
    f = kex(ctx={"sensitivity": "high"})
    assert f.hndl.level == "high"


def test_unset_or_unknown_profile_behaves_exactly_like_nist():
    attrs = {**CA15, "not_after": "2033-08-24", "validity_years": 8.0, "trust_status": "confirmed_trusted"}
    nist = build("RSA-2048", attrs)                                                     # default profile
    assert nist.priority["tier"] == "P2"
    unset = build("RSA-2048", attrs, settings=risk.Settings(policy_profile=""))
    assert unset.priority["tier"] == "P2" and unset.priority["reasons"] == nist.priority["reasons"]
    bogus = build("RSA-2048", attrs, settings=risk.Settings(policy_profile="not-a-profile"))
    assert bogus.priority["tier"] == "P2" and bogus.priority["reasons"] == nist.priority["reasons"]


def test_exposure_alone_never_yields_p1():
    for ctx in ({}, {"sensitivity": "low"}, {"retention_years": 1}):
        assert kex(ctx=ctx).priority["tier"] != "P1"


def test_hndl_is_near_term_statement_in_reasons():
    f = kex(ctx={"retention_years": 25})
    assert "collectable today" in f.priority["reasons"][0]


# ---------------------------------------------------------------- evidence handling (track-specific)
def test_weak_quantum_evidence_capped_at_p3_but_confirmed_classical_not_capped():
    # heuristic evidence caps BOTH tracks by their own rules (classical: RSA-1024 high -> P3;
    # quantum: a would-be P2 trust anchor -> P3)
    f = build("RSA-1024", {"trust_tags": ["root_ca"], "validity_years": 15.0, "not_after": "2040-01-01",
                           "trust_status": "confirmed_trusted"}, kind="heuristic", ctx={"criticality": "critical"})
    assert f.priority["tier"] == "P3"
    # the quantum track itself never exceeds P3 on weak evidence, even for a confirmed-trust long-lived CA:
    q = build("RSA-2048", {**CA15, "trust_status": "confirmed_trusted"}, kind="heuristic")
    assert q.priority["tier"] == "P3" and q.priority["track"] == "quantum_migration"
    # cross-track protection (weak QUANTUM evidence must not cap a confirmed CLASSICAL risk) is proven
    # with 'inferred' evidence in test_confirmed_classical_critical_still_reaches_p0_external_p1_internal


def test_inferred_quantum_evidence_is_partially_confirmed_capped_at_p3():
    f = build("RSA-2048", {**CA15, "trust_status": "confirmed_trusted"}, kind="inferred")
    assert f.priority["tier"] == "P3"
    assert any("capped at P3" in r for r in f.priority["reasons"])


def test_confirmed_classical_critical_reaches_p1_under_the_severity_rules():
    # RSA/SHA-1 certificate signature: the sha1-md5-certificate-signature rule is P1 (the old
    # P0-external-for-any-critical mapping is gone; P0 is reserved for the documented rules).
    # The same finding's quantum side is 'inferred' (partially confirmed) - the QUANTUM track is
    # capped at P3, but the rule hit is NOT capped by weak quantum evidence.
    ext = build("RSA-2048", {"validity_years": 15.0, "not_after": "2040-01-01"}, kind="inferred",
                params={"hash": "SHA-1"})
    assert ext.classical_risk.level == "critical" and ext.priority["tier"] == "P1" and ext.priority["track"] == "classical_hygiene"
    internal = build("RSA-2048", {"validity_years": 15.0, "not_after": "2040-01-01"}, kind="inferred",
                     exposure="internal", params={"hash": "SHA-1"})
    assert internal.priority["tier"] == "P1"
    # heuristic evidence still caps the finding at P3 (a heuristic may be a false positive):
    heur = build("RSA-2048", {"validity_years": 15.0, "not_after": "2040-01-01"}, kind="heuristic",
                 params={"hash": "SHA-1"})
    assert heur.priority["tier"] == "P3"


def test_weak_classical_key_rule_is_not_capped_for_declared_evidence():
    # RSA-1024 key: the weak-classical-key rule is P1. Declared evidence (an explicit config or
    # code statement) keeps the rule tier; only heuristic evidence caps at P3.
    ext = build("RSA-1024", {"validity_years": 15.0, "not_after": "2040-01-01"}, kind="declared", usage="used_in_code",
                cat="signature", loc="app.example.test/a.py:1")
    assert ext.classical_risk.level == "high"
    assert ext.priority["tier"] == "P1"
    heur = build("RSA-1024", {"validity_years": 15.0, "not_after": "2040-01-01"}, kind="heuristic", usage="used_in_code",
                 cat="signature", loc="app.example.test/a.py:1")
    assert heur.priority["tier"] == "P3"


# ---------------------------------------------------------------- business-critical modifier
def test_business_critical_does_not_lift_unverified_quantum_finding():
    f = build("RSA-2048", {**CA15, "trust_status": "presented_unverified"}, ctx={"criticality": "critical"})
    assert f.priority["tier"] == "P3"


def test_business_critical_lifts_confirmed_quantum_finding_to_p2_only():
    f = build("RSA-2048", {**CA15, "trust_status": "confirmed_trusted"}, ctx={"criticality": "critical"})
    assert f.priority["tier"] == "P2"


def test_business_critical_never_produces_p1_on_quantum_track():
    f = kex(ctx={"retention_years": 7, "criticality": "critical"})   # confirmed medium HNDL, external
    assert f.priority["tier"] == "P2"                                # bumped, but floors at P2
    f = kex(ctx={"retention_years": 3, "criticality": "critical"})
    assert f.priority["tier"] in ("P2", "P3")


def test_classical_tier_is_rule_driven_not_criticality_driven():
    # business criticality is a displayed dimension and no longer modifies the tier: a SHA-1
    # certificate signature is P1 by rule, with or without criticality context
    f = build("RSA-2048", {"validity_years": 15.0, "not_after": "2040-01-01"}, exposure="internal",
              ctx={"criticality": "critical"}, params={"hash": "SHA-1"})
    assert f.priority["tier"] == "P1" and f.priority["track"] == "classical_hygiene"
    no_ctx = build("RSA-2048", {"validity_years": 15.0, "not_after": "2040-01-01"}, exposure="internal",
                   params={"hash": "SHA-1"})
    assert no_ctx.priority["tier"] == f.priority["tier"]


# ---------------------------------------------------------------- Rule E preserved
def test_hybrid_in_use_nist_final_standard_stays_p4_with_reason():
    f = build("X25519MLKEM768", {}, cat="key_establishment", role="key_establishment", loc="svc.example.test:443#2")
    assert f.priority["tier"] == "P4" and f.priority["reasons"] and "expected, good outcome" in f.priority["reasons"][0]
    assert f.recommendations


def test_non_nist_standard_pqc_exception_stays_p3():
    f = build("sntrup4591761x25519", {}, cat="key_establishment", role="key_establishment", loc="svc.example.test:443#3")
    if f.pqc_state in ("pqc", "hybrid"):
        assert f.priority["tier"] == "P3"
        assert "not a NIST final standard" in f.priority["reasons"][0]


# ---------------------------------------------------------------- policy profiles
def test_profile_switch_changes_horizon():
    attrs = {**CA15, "not_after": "2033-08-24", "validity_years": 8.0, "trust_status": "confirmed_trusted"}
    nist = build("RSA-2048", attrs)                                            # 2033 > 2030 -> P2
    assert nist.priority["tier"] == "P2"
    cnsa = build("RSA-2048", attrs, settings=risk.Settings(policy_profile="cnsa-2.0"))   # CA -> large PKI 2033-12-31; 2033-08 < 2033-12 -> P3
    assert cnsa.priority["tier"] == "P3"
    assert "CNSA 2.0" in cnsa.priority["reasons"][0]


def test_custom_profile_dates():
    attrs = {**CA15, "not_after": "2032-01-01", "trust_status": "confirmed_trusted"}
    assert build("RSA-2048", attrs, settings=risk.Settings(policy_profile="custom", deprecation_date="2031-12-31")).priority["tier"] == "P2"
    assert build("RSA-2048", attrs, settings=risk.Settings(policy_profile="custom", deprecation_date="2035-12-31")).priority["tier"] == "P3"


def test_cnsa_signing_category_uses_2030():
    f = build("RSA-2048", {"trust_tags": ["code_signing"], "not_after": "2031-01-01"}, cat="key_material",
              usage="observed_in_use", settings=risk.Settings(policy_profile="cnsa-2.0"))
    assert f.priority["tier"] == "P2"    # software/firmware signing: 2030; expires 2031 -> beyond
    f = build("RSA-2048", {"trust_tags": ["code_signing"], "not_after": "2029-01-01"}, cat="key_material",
              usage="observed_in_use", settings=risk.Settings(policy_profile="cnsa-2.0"))
    assert f.priority["tier"] == "P3"    # expires before 2030


# ---------------------------------------------------------------- wording rules
def test_no_compliance_language_in_outputs():
    f = build("RSA-2048", {**CA15, "trust_status": "confirmed_trusted"})
    blob = str(f.priority) + str(f.recommendations) + str(f.to_dict())
    for bad in ("compliant", "non-compliant", "noncompliant", "certified"):
        assert bad not in blob.lower(), f"output must not contain '{bad}'"


def test_no_quantum_safe_verdict():
    f = build("RSA-2048", {**CA15, "trust_status": "confirmed_trusted"})
    assert "quantum-safe" not in str(f.priority) + str(f.recommendations)


# ---------------------------------------------------------------- exports gain the new fields additively
def test_exports_gain_actionability_trust_columns_additively():
    class R:   # minimal RunResult stand-in for inventory_rows
        tool_version, kb_version, started, finished, run_id = "t/1.0", "k", "", "", "run-x"
        statuses = {}
    r = R()
    r.findings = {"f1": build("RSA-2048", {**CA15, "trust_status": "confirmed_trusted"})}
    r.assets = {}
    csv_text = exports.inventory_csv(r)
    header = csv_text.splitlines()[0]
    for col in ("actionability", "trust_status", "remediation_owner", "needs_context"):
        assert col in header
    assert "actionability" in exports.CSV_FIELDS


# ---------------------------------------------------------------- snapshot: fixed set, intended differences vs the old rules
def test_snapshot_tiers_fixed_set():
    """Intended differences vs the pre-refinement rules are listed per case. Everything else is unchanged."""
    cases = [
        # (algo, attrs, ctx, exposure, expected tier, expected track, note, extra)
        ("RSA-2048", {**CA15, "trust_status": "presented_unverified"}, {}, "external", "P3", "quantum_migration",
         "was P2 (long-lived trust role alone); now P3: trust-path relevance unverified", {}),
        ("RSA-2048", {**CA15, "trust_status": "confirmed_trusted"}, {}, "external", "P2", "quantum_migration",
         "unchanged P2, but now requires confirmed trust + horizon", {}),
        ("RSA-2048", {"protocol": "tls"}, {}, "external", "P4", "quantum_migration",
         "was P2 (unknown HNDL + external); then P3 + needs-context; now a P4 observation with the needs-context flag (the negotiated classical curve is not a defect)", {}),
        ("RSA-2048", {"protocol": "tls"}, {"retention_years": 25}, "external", "P1", "quantum_migration", "unchanged", {}),
        ("RSA-2048", {"protocol": "tls"}, {"retention_years": 7}, "external", "P2", "quantum_migration", "unchanged", {}),
        ("RSA-2048", {"protocol": "tls"}, {"retention_years": 7}, "internal", "P3", "quantum_migration", "unchanged", {}),
        ("RSA-2048", {"validity_years": 15.0, "not_after": "2040-01-01"}, {}, "external", "P1", "classical_hygiene",
         "was P0 (any classical critical external); now P1 by the sha1-md5-certificate-signature rule - P0 is reserved for the documented P0 rules",
         {"kind": "inferred", "params": {"hash": "SHA-1"}}),
        ("RSA-2048", {"validity_years": 15.0, "not_after": "2040-01-01"}, {}, "internal", "P1", "classical_hygiene",
         "unchanged P1; the quantum track is capped (inferred evidence) but the rule hit is not",
         {"kind": "inferred", "params": {"hash": "SHA-1"}, "exposure": "internal"}),
        ("RSA-2048", {**CA15, "trust_status": "confirmed_trusted"}, {"criticality": "critical"}, "external", "P2", "quantum_migration",
         "was P1 (criticality bump to P1); now floors at P2", {}),
        ("X25519MLKEM768", {}, {}, "external", "P4", "quantum_migration", "unchanged (positive observation)", {}),
    ]
    for algo, attrs, ctx, exposure, tier, track, note, extra in cases:
        cat = "key_establishment" if attrs.get("protocol") == "tls" and "trust_tags" not in attrs else "certificate"
        role = "key_establishment" if cat == "key_establishment" else "signature"
        f = build(algo, attrs, ctx=ctx, exposure=exposure, cat=cat, role=role,
                  kind=extra.get("kind", "confirmed_observed"), params=extra.get("params"))
        assert f.priority["tier"] == tier, f"{algo} {attrs} {ctx}: expected {tier}, got {f.priority['tier']} ({note})"
        assert f.priority["track"] == track
