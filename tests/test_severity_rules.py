"""Severity-rule tests: the single rules table, its generated documentation, and the
rule conditions that the e2e TLS servers cannot cover locally (EXPORT/RC4/3DES suites cannot
be served by this interpreter's OpenSSL build, so their detection is asserted at the
classification level and their severity through the pipeline).
"""
import socket
from pathlib import Path

import pytest

from pqc_atlas import kb, risk
from pqc_atlas.collectors import tlswire as W
from pqc_atlas.model import Observation, make_asset
from pqc_atlas.pipeline import build_findings

DOC = Path(__file__).parent.parent / "docs" / "RISK_METHODOLOGY.md"


def build(algo, attrs=None, params=None, cat="symmetric", usage="configured", exposure="internal",
          kind="confirmed_observed", role="", purpose=None, settings=None):
    a = make_asset("network_endpoint", "svc.example.test:443")
    a.exposure = exposure
    o = Observation(asset_id=a.id, category=cat, algorithm=algo, method="t.m", evidence_kind=kind,
                    location="svc.example.test:443", usage_state=usage, role=role,
                    attrs=attrs or {}, params=params or {})
    (f,) = build_findings([o], {a.id: a}, settings).values()
    return f


# ------------------------------------------------------------------ the table itself

def test_severity_labels_are_p0_to_p4():
    assert risk.SEVERITY_LABELS == {"P0": "Critical", "P1": "High", "P2": "Medium", "P3": "Low", "P4": "Info"}


def test_rules_table_has_external_internal_split_and_ids():
    ids = [r["id"] for r in risk.SEVERITY_RULES]
    assert len(ids) == len(set(ids))
    for r in risk.SEVERITY_RULES:
        assert len(r["tiers"]) == 2, "every rule states (external, internal) tiers"
        assert r["tiers"][0] in risk.SEVERITY_LABELS and r["tiers"][1] in risk.SEVERITY_LABELS
        assert r["condition"] and r["label"]
    for rid in ("expired-certificate", "null-anon-export-cipher", "sslv2-sslv3", "hostname-mismatch",
                "self-signed-placeholder", "untrusted-chain", "expires-14-days", "weak-classical-key",
                "sha1-md5-certificate-signature", "rc4-3des", "hmac-md5", "tls10-tls11", "expires-30-days",
                "static-rsa-key-transport", "no-hybrid-external", "hndl-high-key-establishment",
                "cbc-suites", "hmac-sha1", "quantum-signature-no-urgent-driver",
                "other-classical-weakness", "minor-classical-weakness", "unresolved-algorithm",
                "component-without-pqc-offering", "component-capability-unknown",
                "pqc-non-nist-standard", "positive-observation", "informational-observation"):
        assert rid in ids, f"rule {rid} must exist in the table"


def test_methodology_doc_is_generated_from_the_same_table():
    assert risk.severity_rules_markdown() in DOC.read_text(), \
        "docs/RISK_METHODOLOGY.md must contain the rules section generated from risk.SEVERITY_RULES"


def test_report_appendix_is_generated_from_the_same_table():
    from pqc_atlas.reports import model as rm
    tables = rm.definition_tables()
    sev = next(t for t in tables if t["title"] == "Severity rules")
    assert len(sev["rows"]) == len(risk.SEVERITY_RULES), "one appendix row per rule in the code's table"
    for row, r in zip(sev["rows"], risk.SEVERITY_RULES):
        assert row[0] == r["label"] and row[2] == r["tiers"][0]
        assert row[3] == ("—" if r.get("external_only") else r["tiers"][1])
        assert r["id"] not in row[0], "no rule ids in the report appendix"
    tiers = next(t for t in tables if t["title"] == "Tiers")
    assert [r[0] for r in tiers["rows"]] == ["P0", "P1", "P2", "P3", "P4"]
    assert all(risk.SEVERITY_LABELS[r[0]] in r[1] for r in tiers["rows"])


# ------------------------------------------------------------------ hostname exposure resolution (defect 3)

def test_classify_ip_exposure_resolves_hostnames(monkeypatch):
    from pqc_atlas.collectors.base import classify_ip_exposure

    def fake_resolve(ips):
        def g(host, *a, **k):
            return [(socket.AF_INET, None, None, "", (ip, 0)) for ip in ips]
        return g

    monkeypatch.setattr(socket, "getaddrinfo", fake_resolve(["93.184.216.34"]))
    lvl, basis = classify_ip_exposure("service.example.com")
    assert lvl == "external" and "publicly routable" in basis
    monkeypatch.setattr(socket, "getaddrinfo", fake_resolve(["10.1.2.3", "192.168.1.4"]))
    lvl, basis = classify_ip_exposure("internal.example.com")
    assert lvl == "internal" and "private" in basis.lower()
    monkeypatch.setattr(socket, "getaddrinfo", fake_resolve(["10.0.0.9", "93.184.216.34"]))
    assert classify_ip_exposure("mixed.example.com")[0] == "external", "any public address = external"

    def boom(host, *a, **k):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    assert classify_ip_exposure("gone.example.com")[0] == "unknown"


def test_classify_ip_exposure_ip_addresses_unchanged():
    from pqc_atlas.collectors.base import classify_ip_exposure
    assert classify_ip_exposure("127.0.0.1")[0] == "internal"
    assert classify_ip_exposure("10.0.0.1")[0] == "internal"
    assert classify_ip_exposure("93.184.216.34")[0] == "external"


# ------------------------------------------------------------------ weak suite detection (defect 2)

@pytest.mark.parametrize("code,name", [
    (0x003B, "TLS_RSA_WITH_NULL_SHA256"),
    (0x0002, "TLS_RSA_WITH_NULL_SHA"),
    (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"),
    (0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA"),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
])
def test_probe_offers_and_kb_names_weak_suites(code, name):
    assert code in W.TLS12_SUITES, f"the probe must offer {name}"
    assert kb.decompose_cipher_suite(name), f"the KB must decompose {name}"


def test_kb_decompose_classifies_weak_suite_families():
    null = kb.decompose_cipher_suite("TLS_RSA_WITH_NULL_SHA256")
    assert null["enc"] == "NULL-CIPHER"
    anon = kb.decompose_cipher_suite("TLS_DH_anon_WITH_AES_128_CBC_SHA")
    assert anon["kex"] == "DH_anon"
    exp = kb.decompose_cipher_suite("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA")
    assert exp.get("export") and exp["enc"] == "DES" and (exp["enc_params"] or {}).get("key_bits") == 40
    exp_rc4 = kb.decompose_cipher_suite("TLS_RSA_EXPORT_WITH_RC4_40_MD5")
    assert exp_rc4.get("export") and exp_rc4["enc"] == "RC4"


@pytest.mark.parametrize("cls", ["null", "anon", "export"])
def test_weak_suite_class_severity(cls):
    internal = build("NULL-CIPHER" if cls == "null" else "DH" if cls == "anon" else "DES",
                     attrs={"weak_suite_class": cls, "protocol": "tls"}, cat="symmetric")
    external = build("NULL-CIPHER" if cls == "null" else "DH" if cls == "anon" else "DES",
                     attrs={"weak_suite_class": cls, "protocol": "tls"}, cat="symmetric", exposure="external")
    assert internal.priority["tier"] == "P1"
    assert external.priority["tier"] == "P0"


def test_rc4_and_3des_severity():
    for algo in ("RC4", "3DES"):
        f = build(algo, attrs={"protocol": "tls"}, usage="configured")
        assert f.priority["tier"] == "P1", f"{algo} accepted/offered is High (internal)"
        assert build(algo, attrs={"protocol": "tls"}, usage="configured", exposure="external").priority["tier"] == "P1"


def test_sslv2_sslv3_severity():
    for v in ("SSLv2", "SSLv3"):
        f = build(v, cat="protocol", attrs={"protocol_version": v, "protocol": "tls"}, usage="configured")
        assert f.priority["tier"] == "P1"      # internal loopback; P0 external
        assert build(v, cat="protocol", attrs={"protocol_version": v, "protocol": "tls"},
                     usage="configured", exposure="external").priority["tier"] == "P0"


# ------------------------------------------------------------------ certificate rules (defect 1)

def test_certificate_validity_rule_conditions():
    expired = build("CERT-EXPIRED", cat="certificate", attrs={"protocol": "tls"})
    assert expired.priority["tier"] == "P1"
    assert build("CERT-EXPIRED", cat="certificate", attrs={"protocol": "tls"}, exposure="external").priority["tier"] == "P0"
    assert build("CERT-NOT-YET-VALID", cat="certificate", attrs={"protocol": "tls"}).priority["tier"] == "P1"
    assert build("CERT-UNTRUSTED-CHAIN", cat="certificate",
                 attrs={"protocol": "tls", "verify_error": "self-signed certificate"}).priority["tier"] == "P1"


def test_expiring_soon_severity_split():
    for days, tier in ((3, "P1"), (10, "P1"), (20, "P2"), (29, "P2")):
        f = build("CERT-EXPIRING-SOON", cat="certificate", attrs={"protocol": "tls", "days_remaining": days})
        assert f.priority["tier"] == tier, f"expires in {days} days must be {tier}"


def test_sha1_md5_signature_on_leaf_or_intermediate_is_high_root_self_sig_exempt():
    leaf = build("RSA", cat="certificate", role="signature", params={"hash": "SHA-1"},
                 attrs={"protocol": "tls", "trust_tags": []})
    assert leaf.priority["tier"] == "P1"
    inter = build("RSA", cat="certificate", role="signature", params={"hash": "MD5"},
                  attrs={"protocol": "tls", "trust_tags": ["intermediate_ca"]})
    assert inter.priority["tier"] == "P1"
    root = build("RSA", cat="certificate", role="signature", params={"hash": "SHA-1"},
                 attrs={"protocol": "tls", "trust_tags": ["root_ca"], "self_signed": True})
    assert root.priority["tier"] == "P3", "a trust anchor's self-signature is hygiene, not an exploitable weakness"


# ------------------------------------------------------------------ grouping (defect 4)

def _mini_run():
    """Two endpoints with the same finding title but different facts: RSA-1024 vs RSA-2048 SSH host keys."""
    from pqc_atlas.run import RunResult
    assets, obs = {}, []
    for name, bits in (("a.example.test:22", 1024), ("b.example.test:22", 2048), ("c.example.test:22", 2048)):
        a = make_asset("network_endpoint", name)
        a.exposure = "internal"
        assets[a.id] = a
        obs.append(Observation(asset_id=a.id, category="key_material", algorithm="RSA", method="t.m",
                               evidence_kind="confirmed_observed", location=name, usage_state="configured",
                               role="signature", params={"key_bits": bits},
                               attrs={"trust_tags": ["device_identity"]},
                               title=f"SSH host_key key ssh-rsa {bits}"))
    from pqc_atlas.engine import run_scan  # noqa: F401  (import check only)
    findings = build_findings(obs, assets)
    r = RunResult(run_id="run-mini", started="2026-01-01T00:00:00Z", scope_name="mini")
    r.assets, r.findings = assets, findings
    return r


def test_groups_never_mix_severities_or_facts():
    from pqc_atlas.reports.model import build_model
    m = build_model(_mini_run())
    rsa1024 = [g for g in m.groups if any(f.params.get("key_bits") == 1024
                                          for f in m.run.findings.values() if f.id in g.finding_ids)]
    assert rsa1024, "the RSA-1024 fact must be present"
    g1024 = rsa1024[0]
    assert g1024.tier == "P1"
    assert set(g1024.affected) == {"a.example.test:22"}, \
        "the RSA-1024 group must list ONLY the endpoint with the 1024-bit key"
    for g in m.groups:
        bits = {m.run.findings[fid].params.get("key_bits") for fid in g.finding_ids}
        assert len(bits) == 1, f"a group must hold ONE fact, found key sizes {bits} in {g.title!r}"
        tiers = {m.run.findings[fid].priority["tier"] for fid in g.finding_ids}
        assert len(tiers) == 1, f"a group must hold ONE severity, found {tiers} in {g.title!r}"


# ------------------------------------------------------------------ actionability + recommendation (defects 5, 9)

def test_own_weak_key_is_actionable_not_third_party():
    f = build("RSA", cat="certificate", role="signature", params={"key_bits": 1024},
              attrs={"protocol": "tls", "trust_tags": []}, usage="observed_in_use")
    assert f.priority["actionability"] == "yes_replace_or_reissue", \
        "the organisation's own weak certificate key must be actionable by you"
    recs = f.recommendations
    assert recs and "2048" in recs[0]["action"], "the first recommendation must be the classical reissue"
    assert not any("ML-DSA" in r["action"] and r is recs[0] for r in recs)


def test_own_expired_certificate_is_actionable():
    f = build("CERT-EXPIRED", cat="certificate", attrs={"protocol": "tls"})
    assert f.priority["actionability"].startswith("yes_")


# ------------------------------------------------------------------ prose-free logic (defect 7)

def test_hndl_statement_uses_structured_fields_not_prose():
    """A key-establishment group with UNKNOWN HNDL whose reason text contains the word
    'confidentiality' must NOT be counted as ranked."""
    from pqc_atlas.reports import render
    from pqc_atlas.reports.model import build_model
    r = _mini_run()
    # a classical kex with unknown retention: its why contains 'confidentiality lifetime not provided'
    a = make_asset("network_endpoint", "kex.example.test:443")
    a.exposure = "internal"
    r.assets[a.id] = a
    f = build_findings([Observation(asset_id=a.id, category="key_establishment", algorithm="X25519",
                                    method="net.tls_handshake", evidence_kind="confirmed_observed",
                                    location="kex.example.test:443", usage_state="observed_in_use",
                                    role="key_establishment", attrs={"protocol": "tls"},
                                    title="TLS 1.3 key exchange group selected by server: x25519")], r.assets)
    r.findings.update(f)
    m = build_model(r)
    stmt = render._hndl_statement(m)
    assert "not ranked" in stmt and "carry an evidence-backed" not in stmt, \
        f"unknown-HNDL groups must never be counted as ranked: {stmt!r}"


# ------------------------------------------------------------------ CBC / HMAC-SHA-1 (defect 8)

def test_aes_cbc_suites_are_low_findings_not_positive_observations():
    f = build("AES", params={"key_bits": 256, "mode": "CBC", "integrity": True},
              attrs={"protocol": "tls"}, usage="configured")
    assert f.priority["tier"] == "P3", "CBC-mode suites are Low findings, never P4 observations"


def test_hmac_sha1_is_a_low_finding():
    f = build("HMAC", params={"hash": "SHA-1"}, cat="mac", attrs={"protocol": "ssh"}, usage="configured")
    assert f.priority["tier"] == "P3"


# ------------------------------------------------------------------ every finding has a table rule (A4)

def test_hmac_md5_is_high_with_a_table_rule_and_clean_why():
    """HMAC-MD5 was High with NO rule in the table and a garbled why ('classical weakness:
    HMAC-MD5'): it now has the hmac-md5 rule and a clean reason."""
    f = build("HMAC", params={"hash": "MD5"}, cat="mac", attrs={"protocol": "ssh"}, usage="configured")
    assert f.priority["tier"] == "P1", "HMAC-MD5 is High"
    assert f.priority["rule"] == "hmac-md5", "the severity must come from the table's rule"
    why = " ".join(f.priority["reasons"])
    assert "HMAC-MD5" in why and "MD5 is broken" in why, f"clean why text, got: {why!r}"
    assert not why.startswith("classical weakness: HMAC-MD5"), "no circular/garbled reason text"
    # the TLS record-MAC family form (algorithm MD5 with the hmac attr) hits the same rule
    tls_form = build("MD5", cat="hash", attrs={"protocol": "tls", "hmac": True}, usage="configured")
    assert tls_form.priority["tier"] == "P1" and tls_form.priority["rule"] == "hmac-md5"


@pytest.mark.parametrize("algo,attrs,params,cat,expected_rule", [
    ("UNKNOWN", {"ambiguous": True}, {}, "symmetric", "unresolved-algorithm"),
    ("RSA-2048", {"pqc_capability": "not_capable"}, {}, "library", "component-without-pqc-offering"),
    ("RSA-2048", {"pqc_capability": "unknown"}, {}, "library", "component-capability-unknown"),
    ("X25519MLKEM768", {}, {}, "key_establishment", "positive-observation"),
    ("sntrup761x25519-sha512", {}, {}, "key_establishment", "pqc-non-nist-standard"),
    ("SHA-1", {}, {}, "hash", "minor-classical-weakness"),
    ("MD5", {}, {"hash": "MD5"}, "signature", "other-classical-weakness"),
])
def test_every_outcome_carries_a_rule_from_the_table(algo, attrs, params, cat, expected_rule):
    """A4: no finding is rated outside the table - fallbacks and quantum outcomes carry table
    rules too (their tiers come from the same rows)."""
    f = build(algo, attrs=attrs, params=params, cat=cat, role="key_establishment" if cat == "key_establishment" else "")
    assert f.priority["rule"] == expected_rule, f"{algo}: expected rule {expected_rule}, got {f.priority.get('rule')!r}"
    assert f.priority["rule"] in {r["id"] for r in risk.SEVERITY_RULES}


def test_informational_findings_carry_the_informational_rule():
    f = build("AES", params={"key_bits": 256, "mode": "GCM"}, attrs={"protocol": "tls"}, usage="configured")
    assert f.priority["rule"] == "informational-observation" and f.priority["tier"] == "P4"


def test_tls_record_mac_hmac_sha1_is_low():
    f = build("SHA-1", cat="hash", attrs={"protocol": "tls", "hmac": True}, usage="configured")
    assert f.priority["tier"] == "P3"


# ------------------------------------------------------------------ trust status per presented chain (defect 6)

def test_cert_table_trust_is_per_presentation_not_first_endpoint():
    """The same root CA can be 'confirmed_trusted' on one endpoint (chain validated) and
    'not_trusted' on another (chain failed): the certificate row must show BOTH outcomes, never
    whichever endpoint came first."""
    from pqc_atlas.reports.model import build_model
    from pqc_atlas.run import RunResult

    def cert_obs(ep_id, trust, loc):
        return Observation(asset_id=ep_id, category="certificate", algorithm="RSA", method="net.tls_handshake",
                           evidence_kind="confirmed_observed", location=loc, usage_state="observed_in_use",
                           role="signature", params={"hash": "SHA-256"},
                           attrs={"subject": "CN=Shared Root CA", "issuer": "CN=Shared Root CA", "serial": "ca01",
                                  "trust_tags": ["root_ca"], "chain_source": "ssl-module",
                                  "trust_status": trust, "verify_error": "self-signed certificate" if trust == "not_trusted" else ""},
                           title="Certificate signature algorithm (RSA/SHA-256) for CN=Shared Root CA")

    assets, obs = {}, []
    for name, trust in (("ok.example.test:443", "confirmed_trusted"), ("bad.example.test:443", "not_trusted")):
        a = make_asset("network_endpoint", name)
        a.exposure = "internal"
        assets[a.id] = a
        obs.append(cert_obs(a.id, trust, f"{name}#cert0"))
    r = RunResult(run_id="run-trust", started="2026-01-01T00:00:00Z", scope_name="t")
    r.assets, r.findings = assets, build_findings(obs, assets)
    m = build_model(r)
    row = next(c for c in m.certs if c.name == "Shared Root CA")
    assert set(row.trust_by_endpoint.values()) == {"confirmed_trusted", "not_trusted"}, \
        "both presentations are recorded per endpoint"
    assert "confirmed_trusted" in row.trust_status and "not_trusted" in row.trust_status, \
        f"the row shows BOTH outcomes, never the first endpoint's: {row.trust_status!r}"
    assert "presentation" in row.trust_status


def test_cert_table_uniform_trust_stays_clean():
    from pqc_atlas.reports.model import build_model
    from pqc_atlas.run import RunResult
    assets, obs = {}, []
    for name in ("a.example.test:443", "b.example.test:443"):
        a = make_asset("network_endpoint", name)
        assets[a.id] = a
        obs.append(Observation(asset_id=a.id, category="certificate", algorithm="RSA", method="net.tls_handshake",
                               evidence_kind="confirmed_observed", location=f"{name}#cert0", usage_state="observed_in_use",
                               role="signature", params={"hash": "SHA-256"},
                               attrs={"subject": "CN=Leaf", "issuer": "CN=CA", "serial": "l1", "trust_tags": [],
                                      "chain_source": "ssl-module", "trust_status": "confirmed_trusted"},
                               title="Certificate signature algorithm (RSA/SHA-256) for CN=Leaf"))
    r = RunResult(run_id="run-trust2", started="2026-01-01T00:00:00Z", scope_name="t")
    r.assets, r.findings = assets, build_findings(obs, assets)
    row = next(c for c in build_model(r).certs if c.name == "Leaf")
    assert row.trust_status == "confirmed_trusted", "uniform trust stays a single clean value"


# ------------------------------------------------------------------ P2 conditions

def test_static_rsa_key_transport_is_medium():
    f = build("RSA", cat="key_establishment", role="key_establishment",
              attrs={"protocol": "tls", "static_rsa_key_transport": True}, usage="observed_in_use")
    assert f.priority["tier"] == "P2"


def test_no_hybrid_on_external_endpoint_is_medium():
    f = build("X25519", cat="key_establishment", role="key_establishment", exposure="external",
              attrs={"protocol": "tls", "endpoint_hybrid_observed": False}, usage="observed_in_use")
    assert f.priority["tier"] == "P2"
    internal = build("X25519", cat="key_establishment", role="key_establishment", exposure="internal",
                     attrs={"protocol": "tls", "endpoint_hybrid_observed": False}, usage="observed_in_use")
    assert internal.priority["tier"] != "P2" or "external" in " ".join(internal.priority["reasons"])


def test_hybrid_present_is_not_flagged_as_no_hybrid():
    f = build("X25519", cat="key_establishment", role="key_establishment", exposure="external",
              attrs={"protocol": "tls", "endpoint_hybrid_observed": True}, usage="observed_in_use")
    assert "no hybrid" not in " ".join(f.priority["reasons"]).lower()
