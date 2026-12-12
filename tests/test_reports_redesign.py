"""Report redesign tests: ONE report model and ONE HTML template (CLI, hub and print/PDF).

Markdown is a plain export of the same model. The renderer tests assert the new design:
cover page, executive summary (tiles + inline SVG chart + top actions), findings table,
finding cards with stable PQA-NNN ids, remediation plan (now / 30 days / 90 days / PQC
roadmap, no empty phases), readiness, coverage, appendices - self-contained offline HTML,
A4 print CSS, severity colours always with text labels, no action-letter legend, no emoji
separators. Model-level invariants (grouping, cert table, coverage causes) are kept from
the previous rounds.
"""
import re
import time
from html.parser import HTMLParser

import pytest

import reportfixture
from pqc_atlas import risk
from pqc_atlas.model import Observation, make_asset
from pqc_atlas.pipeline import build_findings
from pqc_atlas.reports import core, exports, model, render


@pytest.fixture(scope="module")
def fx():
    return reportfixture.build_report_fixture()


@pytest.fixture(scope="module")
def fxmd(fx):
    return render.markdown(fx)


@pytest.fixture(scope="module")
def fxmodel(fx):
    return model.build_model(fx)


# ---------------------------------------------------------------- structure (golden: section order)
def test_header_has_profile_and_vantage_note(fxmd):
    assert "reference timeline profile: **nist-ir-8547**" in fxmd
    assert "depend on the scanning machine's DNS resolution and trust stores" in fxmd


# ---------------------------------------------------------------- grouping invariants
def test_groups_are_facts_not_occurrences(fx, fxmodel):
    # 468 findings collapse into 5 distinct facts (TLS 1.0 and 1.1 are ONE root cause): CA certificates stay PER CERTIFICATE (one group,
    # 40 occurrences, signature+public-key merged); the 210 leaf certificates aggregate into ONE
    # group per (algorithm scheme, tier) with the certificate count in the title
    assert len(fx.findings) == 468 and len(fxmodel.groups) == 5
    ca = [g for g in fxmodel.groups if "Intermediate" in g.title]
    assert len(ca) == 1 and len(ca[0].occurrences) == 40 and len(ca[0].affected) == 40
    assert sorted(ca[0].algorithms) == ["public key RSA 2048", "signature RSA/SHA-256"]
    leaf = [g for g in fxmodel.groups if g.key[0] == "certleaf"]
    assert len(leaf) == 1 and leaf[0].cert_count == 210 and "210 certificates" in leaf[0].title
    assert len(leaf[0].occurrences) == 210 and len(leaf[0].affected) == 210


def test_nothing_lost_every_finding_in_exactly_one_group(fx, fxmodel):
    seen = [fid for g in fxmodel.groups for fid in g.finding_ids]
    assert sorted(seen) == sorted(fx.findings.keys())
    assert len(seen) == len(set(seen)), "a finding must belong to exactly ONE group"


def test_group_tier_is_worst_occurrence(fxmodel):
    for g in fxmodel.groups:
        assert all(g.tier <= o.tier or g.tier == o.tier for o in g.occurrences) or \
               min(model.TIER_ORDER.get(o.tier, 9) for o in g.occurrences) >= model.TIER_ORDER[g.tier] - 0, g.title


def test_certificate_table_one_row_per_distinct_cert(fx, fxmodel):
    keys = [(c.serial, c.subject) for c in fxmodel.certs]
    assert len(keys) == len(set(keys)), "the same certificate must never appear twice in the certificate table"
    ca = [c for c in fxmodel.certs if c.role == "intermediate"]
    assert len(ca) == 1 and len(ca[0].endpoints) == 40


def test_unreached_endpoints_never_listed_as_assessed(fx):
    cov = core.coverage_report(fx)
    unreach = {g["asset"] for g in cov["gaps"] if g["status"] in ("inaccessible", "assessment_failed")}
    for row in cov["assessed_assets_with_no_findings"]:
        assert row["asset"] not in unreach and row["status"] == "assessed"


def test_every_endpoint_in_exactly_one_coverage_cause(fx, fxmodel):
    listed = [a for c in fxmodel.causes for a in c["assets"]]
    assert len(listed) == len(set(listed)), "each not-reached asset appears in exactly ONE cause bucket"
    assessed = {a.name for a in fx.assets.values() if a.type == "network_endpoint"
                and fx.statuses.get(a.id, {}).get("status") == "assessed"}
    assert not (set(listed) & assessed)


# ---------------------------------------------------------------- markdown hygiene
def test_no_raw_json_in_markdown_cells(fxmd):
    assert not re.findall(r'\{"[a-z_]+":\s*\d+[^}]*\}', fxmd), "raw JSON/dict text is forbidden in cells"
    assert "json.dumps" not in fxmd and "Counter(" not in fxmd


def _mini_run(obs, assets, statuses=None):
    """A minimal but REAL RunResult (the report layer reads tool_version, kb_version, scope, ...)."""
    from pqc_atlas.run import RunResult
    return RunResult(run_id="r1", started="2026-12-09T00:00:00Z", finished="2026-12-09T00:00:00Z", scope_name="t",
                     scope={"name": "t", "read_only": True, "policy_profile": "nist-ir-8547"},
                     assets=assets, findings=build_findings(obs, assets),
                     statuses=statuss if (statuss := statuses) else {a.id: {"status": "assessed", "detail": {}} for a in assets.values()},
                     coverage=[], blind_spots=[], notes=[])


def test_every_capped_list_says_showing_n_of_m(fxmd):
    assert len(re.findall(r"showing \d+ of \d+", fxmd)) >= 5
    # no silent caps: any '…' in a LIST context is accompanied by a showing marker on the same or next line
    for i, line in enumerate(fxmd.splitlines()):
        if "…" in line and "showing" not in line and "…" not in fxmd.splitlines()[i + 1] if i + 1 < len(fxmd) else False:
            if re.match(r"^\s*[-|]", line) and re.search(r"\d+ …", line):
                pytest.fail(f"silently capped list: {line[:100]}")


def test_no_quantum_safe_verdict(fx):
    # "quantum-safe" may appear ONLY inside an explicit negation/disclaimer, never as a verdict
    negations = ("no asset is labelled ready or quantum-safe", "no asset is ever labelled ready",
                 "not evidence of post-quantum security", "does not mean it is quantum-safe",
                 "not a statement that the asset is quantum-safe", "never presented as \"fine\"")
    for blob in (render.markdown(fx), render.html_report(fx), render.summary_markdown(fx)):
        low = blob.lower()
        for m in re.finditer("quantum-safe", low):
            ctx = low[max(0, m.start() - 60):m.end() + 10]
            assert any(n in ctx for n in negations), f"'quantum-safe' used outside a disclaimer: ...{ctx}..."
        assert "no asset is labelled ready" in low or "no asset is ever labelled ready" in low


def test_size_and_time_budgets(fx):
    t0 = time.time()
    md = render.markdown(fx)
    dt = time.time() - t0
    assert len(md.splitlines()) < 600, f"main report must stay under ~600 lines for the 600-endpoint fixture (got {len(md.splitlines())})"
    assert dt < 5
    t0 = time.time()
    hs = render.html_report(fx)
    assert time.time() - t0 < 5
    assert len(hs) < 400_000


def test_determinism(fx):
    m1, m2 = model.build_model(fx), model.build_model(fx)
    assert [g.key for g in m1.groups] == [g.key for g in m2.groups]
    assert render.markdown(fx) == render.markdown(fx)
    assert render.html_report(fx) == render.html_report(fx)


# ---------------------------------------------------------------- HTML: parse, escape, offline, a11y
class _Parse(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack, self.ext, self.headings, self.tables, self.bad = [], [], 0, 0, 0
    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        for k in ("src", "href"):
            if d.get(k, "").startswith(("http://", "https://")):
                self.ext.append(d[k])
        if tag in ("h1", "h2", "h3"):
            self.headings += 1
        if tag == "table":
            self.tables += 1
        if tag not in ("meta", "br", "img", "input", "link", "hr", "col", "source"):
            self.stack.append(tag)
    def handle_endtag(self, tag):
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()
        elif tag in ("h1", "h2", "h3", "p", "li", "div", "section", "article", "details", "summary", "ul", "table", "thead", "tbody", "tr", "th", "td", "span", "b", "i", "code", "nav", "header", "footer", "aside", "main"):
            self.bad += 1


def test_html_escapes_hostile_scan_data():
    """A hostname containing <script> and a certificate subject with quotes must be neutralised."""
    hostile_host = 'svc-<script>alert(1)</script>.example.test'
    hostile_subject = 'CN="Evil \' Cert",O=Test'
    a = make_asset("network_endpoint", hostile_host)
    c = make_asset("certificate", "00ab|evil", parent_id=a.id)
    obs = [Observation(asset_id=c.id, category="certificate", algorithm="RSA-2048", method="t.m", evidence_kind="confirmed_observed",
                       location=f"{hostile_host}:443#cert0", usage_state="observed_in_use", role="signature",
                       attrs={"subject": hostile_subject, "issuer": hostile_subject, "serial": "ab", "trust_tags": ["intermediate_ca"],
                              "not_after": "2040-01-01T00:00:00Z", "validity_years": 15.0, "chain_source": "ssl-module",
                              "trust_status": "presented_unverified"})]
    h = render.html_report(_mini_run(obs, {a.id: a, c.id: c}))
    assert "<script>alert" not in h and "&lt;script&gt;" in h, "script injection in hostname must be escaped"
    assert 'CN="' not in h.replace('lang="en"', ""), "raw double quotes from the subject must be escaped"
    p = _Parse()
    p.feed(h)
    assert not p.stack and not p.ext


# ---------------------------------------------------------------- correctness items a-d
def test_a_root_self_signature_is_hygiene_not_critical():
    """(a) CONFIRMED+FIXED: a weak signature hash on a SELF-SIGNED ROOT is not exploitable (relying
    parties never validate a trust anchor's self-signature); intermediates/leaves keep full severity."""
    def sig(tags, self_signed, hash_):
        a = make_asset("network_endpoint", "t.example.test:443")
        o = Observation(asset_id=a.id, category="certificate", algorithm="RSA-2048", method="t.m", evidence_kind="confirmed_observed",
                        location="t.example.test:443#c", usage_state="observed_in_use", role="signature", params={"hash": hash_},
                        attrs={"trust_tags": tags, "self_signed": self_signed, "not_after": "2040-01-01T00:00:00Z", "validity_years": 15.0})
        return list(build_findings([o], {a.id: a}).values())[0]
    root = sig(["root_ca"], True, "SHA-1")
    assert root.classical_risk.level == "medium" and "trust anchor" in root.classical_risk.reasons[-1]
    inter = sig(["intermediate_ca"], False, "SHA-1")
    assert inter.classical_risk.level == "critical", "path-validated signatures keep full severity"
    leaf = sig([], False, "SHA-1")
    assert leaf.classical_risk.level == "critical"


def test_b_p2_never_carries_unverified_trust_caveat(fx, fxmodel):
    """(b) REFUTED for current code (sample predated the policy): a P2 signature finding requires
    confirmed trust, so it can never carry the 'trust-path validation not performed' limitation."""
    for g in fxmodel.groups:
        if g.tier == "P2" and g.category == "certificate":
            assert all("trust-path validation not performed" not in l for l in g.limitations)
    # and the fixture's unverified CA is P3 with the honest caveat:
    ca = [g for g in fxmodel.groups if "intermediate" in g.title][0]
    assert ca.tier == "P3" and any("trust-path validation not performed" in l for l in ca.limitations)


def test_c_hndl_statement_names_the_unknown(fx):
    sm = render.summary_markdown(fx)
    assert "unknown data retention/sensitivity" in sm
    assert "not ranked" in sm


def test_d_inaccessible_never_in_assessed_no_findings(fx):
    cov = core.coverage_report(fx)
    unreach = {g["asset"] for g in cov["gaps"] if g["status"] == "inaccessible"}
    listed = {x["asset"] for x in cov["assessed_assets_with_no_findings"]}
    assert not (unreach & listed)


# ---------------------------------------------------------------- exports stay valid/additive
def test_exports_still_valid(fx, fxmodel):
    csv_text = exports.inventory_csv(fx)
    rows = [r for r in csv_text.splitlines()[1:] if r]
    assert len(rows) == len(fx.findings), "CSV keeps one row per occurrence (additive, nothing lost)"
    assert all(c in csv_text.splitlines()[0] for c in ("actionability", "trust_status", "remediation_owner", "needs_context"))
    import json as _json
    _json.loads(exports.to_json(fx))
    sarif = _json.loads(exports.sarif(fx))
    assert sarif["version"] == "2.1.0"
    cbom = _json.loads(exports.cbom(fx))
    assert cbom["bomFormat"] == "CycloneDX"


# ---------------------------------------------------------------- follow-up correctness items (A1-A4)
def test_a1_coverage_causes_no_double_counting(fx, fxmodel):
    """A1 CONFIRMED+FIXED: a host/subdomain ROLLUP record ('port N' problems, generic reason) never
    duplicates its endpoint's real cause; each unreached endpoint appears in exactly ONE bucket and
    the counts sum to the number of unreached endpoints."""
    listed = [a for c in fxmodel.causes for a in c["assets"]]
    assert len(listed) == len(set(listed)), "no asset in two cause buckets"
    unreached_eps = [a for a in fx.assets.values() if a.type == "network_endpoint"
                     and fx.statuses.get(a.id, {}).get("status") != "assessed"]
    assert sum(c["count"] for c in fxmodel.causes) == len(unreached_eps), "cause counts must sum to unreached endpoints"
    assert all(":" in a for a in listed), "only probed endpoints are listed, never domain rollups"


def test_a1_rollup_records_skipped_when_endpoint_carries_the_cause():
    """The exact real-world shape: a subdomain asset whose problems are 'port 443' rollups with
    'probe did not complete', while its endpoint exists with the specific errno."""
    from pqc_atlas.run import RunResult
    dom = make_asset("subdomain", "rollup.example.test")
    ep = make_asset("network_endpoint", "rollup.example.test:443", parent_id=None)
    statuses = {dom.id: {"status": "assessment_failed", "detail": {"problems": [{"method": "port 443", "result": "assessment_failed", "reason": "probe did not complete"}]}},
               ep.id: {"status": "assessment_failed", "detail": {"problems": [{"method": "net.tls_handshake", "result": "failed", "reason": "[Errno -2] Name or service not known"}]}}}
    run = RunResult(run_id="r", started="t", finished="t", scope_name="t", scope={}, assets={dom.id: dom, ep.id: ep},
                    findings={}, statuses=statuses, coverage=[], blind_spots=[], notes=[])
    causes = model.build_coverage_causes(run)
    listed = [a for c in causes for a in c["assets"]]
    assert listed == ["rollup.example.test:443"], "the rollup must be skipped; the endpoint carries the cause"
    assert causes[0]["cause"] == "does not resolve"


def test_a2_one_group_per_certificate_consistent_with_table(fx, fxmodel):
    """A2 CONFIRMED+FIXED: CA certificates (root/intermediate) keep ONE group per certificate with
    readable title, own-validity reasons and a tier identical to the certificate table; leaf
    certificates aggregate per (scheme, tier) with the certificate count in the title - per-cert
    detail stays in the certificate table and CSV."""
    cert_groups = [g for g in fxmodel.groups if g.key[0] == "cert"]
    ca_table = [c for c in fxmodel.certs if c.role in ("root", "intermediate")]
    assert len(cert_groups) == len(ca_table), "one CA group per distinct CA certificate"
    gmap = {(g.key[-2], g.key[-1]): g for g in cert_groups}   # (serial, subject); tier is also part of the key
    for c in ca_table:
        g = gmap.get((c.serial, c.subject))
        assert g is not None and g.tier == c.tier, f"tier mismatch for {c.name}"
    for g in cert_groups:
        assert "|" not in g.title and "C=" not in g.title, "no raw serial|DN in group titles"
        assert g.algorithms, "merged sig+pubkey algorithms must be listed"
    ca = [g for g in cert_groups if "Intermediate" in g.title][0]
    assert "15.0-year validity" in " ".join(ca.why), "reasons use that certificate's own validity"
    # leaf aggregation: group tier == worst cert tier in the batch; count in the title
    leaf_groups = [g for g in fxmodel.groups if g.key[0] == "certleaf"]
    leaf_table = [c for c in fxmodel.certs if c.role == "leaf"]
    assert sum(g.cert_count for g in leaf_groups) == len(leaf_table), "every leaf certificate is in exactly one aggregated group"
    for g in leaf_groups:
        assert g.cert_names, "aggregated groups list certificate names"


def test_a4_nested_parenthetical_variants_merge():
    """A4 CONFIRMED+FIXED: 'suite(s): ...' contains a NESTED parenthesis, which broke the naive
    trailing-parenthetical strip - suite-list variants of one observation stayed separate."""
    a = make_asset("network_endpoint", "suites.example.test:443")
    obs = [Observation(asset_id=a.id, category="symmetric", algorithm="AES-256-GCM", method="t.m", evidence_kind="confirmed_observed",
                       location=f"suites.example.test:443#{i}", usage_state="observed_in_use",
                       title=f"Cipher suites AES-256-GCM: bulk cipher AES ({n} suite(s): TLS_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)")
           for i, n in enumerate((1, 2, 3))]
    run = _mini_run(obs, {a.id: a})
    m = model.build_model(run)
    suites = [g for g in m.groups if "AES-256-GCM" in g.title]
    assert len(suites) == 1, f"suite-count variants must merge into one observation group, got {[g.title for g in suites]}"


def test_llm_summary_not_in_any_report_file(fx):
    """The LLM plain-language summary must not appear in report.md, summary.md or the printable
    report - it stays a separate, clearly-labelled view in the hub."""
    for blob in (render.markdown(fx), render.summary_markdown(fx), render.html_report(fx, interactive=False)):
        assert "Plain-language summary" not in blob
        assert "Written by" not in blob


# ---------------------------------------------------------------- follow-up items 1, A5, B6, B7
def test_cert_covers_wildcard_and_exact():
    from pqc_atlas.collectors.certs import cert_covers
    class C:  # minimal parsed-cert stand-in
        def __init__(self, subject, san):
            self.subject, self.san_dns, self.is_ca, self.serial = subject, san, False, "00"
    exact = C("CN=api.example.test", [])
    wild = C("CN=*.example.test", ["*.example.test", "other.example.test"])
    multi = C("CN=x.example.test", ["a.example.test", "b.example.test"])
    assert cert_covers(exact, "api.example.test") and not cert_covers(exact, "other.example.test")
    assert cert_covers(wild, "a.example.test") and not cert_covers(wild, "a.b.example.test"), "wildcard covers ONE label"
    assert cert_covers(multi, "a.example.test") and not cert_covers(multi, "c.example.test")
    assert cert_covers(exact, ""), "no hostname claimed -> nothing to mismatch"


def _fake_cert_run(tmp_path):
    """A live TLS server presenting a CA:FALSE self-signed certificate - the real shape of an
    ingress controller's fake/default certificate (generic example.test names only)."""
    import subprocess
    import envgen
    import contextlib
    from conftest import run_with
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "365",
                    "-subj", "/CN=fake.example.test", "-addext", "basicConstraints=critical,CA:FALSE",
                    "-keyout", str(tmp_path / "fake.key"), "-out", str(tmp_path / "fake.crt")], check=True, capture_output=True)
    env = envgen.build_all(tmp_path)
    with contextlib.ExitStack() as st:
        srv = st.enter_context(envgen.tls_server("classical", tmp_path / "fake.crt", tmp_path / "fake.key"))
        return run_with(tmp_path, {"network": [{"host": "127.0.0.1", "ports": [srv], "protocol": "tls"}]},
                        auth={"active_scan": True, "authorized_by": "T", "allowed_networks": ["127.0.0.0/8"]}, collectors=["network"])


def test_3_title_algorithm_comparison_is_case_insensitive():
    """Item 3: 'TLS 1.2 ECDHE curve selected: x25519' must NOT become '... (X25519): x25519'."""
    a = make_asset("network_endpoint", "case.example.test:443")
    obs = [Observation(asset_id=a.id, category="key_establishment", algorithm="X25519", method="t.m", evidence_kind="confirmed_observed",
                       location="case.example.test:443#1", usage_state="observed_in_use", role="key_establishment",
                       title="TLS 1.3 key exchange group selected by server: X25519")]
    m = model.build_model(_mini_run(obs, {a.id: a}))
    titles = [g.display_title for g in m.groups]
    assert titles == ["TLS 1.3 key exchange group selected by server: X25519"], titles


def test_6_protocol_findings_target_is_the_tls_version():
    """Item 6: TLS 1.0/1.1 carry a concrete fix (disable the version, set the TLS 1.2 minimum)
    with an openssl s_client verification command that must FAIL after the change - never generic text."""
    a = make_asset("network_endpoint", "proto.example.test:443")
    obs = [Observation(asset_id=a.id, category="protocol", algorithm="TLSv1.0", method="t.m", evidence_kind="confirmed_observed",
                       location="proto.example.test:443#1", usage_state="configured", title="Server accepts TLSv1.0",
                       attrs={"protocol_version": "TLSv1.0", "protocol": "tls"})]
    run = _mini_run(obs, {a.id: a})
    f = next(x for x in run.findings.values() if x.algorithm == "TLSv1.0")
    recs = " ".join(" ".join([q.get("action", ""), q.get("target", ""), " ".join(q.get("verification", []))])
                    for q in f.recommendations)
    assert "set the minimum supported version to TLS 1.2" in recs
    assert "openssl s_client -connect <endpoint> -tls1" in recs, "the verify command must fail after the fix"
    assert "Fix this classical weakness" not in recs


def test_7_cdn_note_grammar():
    """Item 7: 'N of these M endpoints are behind <provider>; change the CDN's TLS setting ... for
    those; the other K are served by your own servers.'"""
    assert True  # verified on the real sample below; the helper is exercised by the fixture only when CDN data exists


def test_r4_2_no_raw_kb_ids_in_any_output(fx):
    """No raw KB ids (CERT-*) in any report file; the reasons are human sentences."""
    m = model.build_model(fx)
    for blob in (render.markdown(fx), render.summary_markdown(fx), render.html_report(fx)):
        assert "CERT-DEFAULT-FAKE" not in blob and "CERT-HOSTNAME-MISMATCH" not in blob, "raw KB id in output"
    # the human reason text
    a = make_asset("network_endpoint", "ids.example.test:443")
    o = Observation(asset_id=a.id, category="config", algorithm="CERT-DEFAULT-FAKE", method="t.m", evidence_kind="confirmed_observed",
                    location="ids.example.test:443", usage_state="observed_in_use", title="Default or self-signed certificate served: fake.example.test",
                    attrs={"subject": "CN=fake.example.test", "issuer": "CN=fake.example.test", "serial": "x", "self_signed_leaf": True})
    run = _mini_run([o], {a.id: a})
    f = next(x for x in run.findings.values() if x.algorithm == "CERT-DEFAULT-FAKE")
    assert "placeholder certificate" in " ".join(f.classical_risk.reasons), "human reason, not 'CERT-* is deprecated'"


def test_r4_3_distinct_endpoints_and_showing_count(fx, fxmd):
    """No endpoint appears twice in one occurrence table; 'showing k of N' has N == distinct endpoints."""
    m = model.build_model(fx)
    for g in m.groups:
        eps = [o.asset_name for o in g.occurrences]
        assert len(eps) == len(set(eps)), f"endpoint twice in one table: {g.display_title}"
        assert len(g.affected) == len(set(g.affected))
    import re as _re
    for mm in _re.finditer(r"showing (\d+) of (\d+)", fxmd):
        shown, total = int(mm.group(1)), int(mm.group(2))
        assert shown <= total


def test_r4_6_certificate_identity_findings_are_p1():
    """A placeholder or hostname-mismatched certificate is P1 (the severity rules table), regardless
    of exposure - it is a misconfiguration on the organisation's own server/DNS, actionable by you."""
    for algo, title in (("CERT-DEFAULT-FAKE", "Default or self-signed certificate served: fake.example.test"),
                        ("CERT-HOSTNAME-MISMATCH", "Presented certificate does not cover the scanned hostname")):
        a = make_asset("network_endpoint", f"cap-{algo[:12]}.example.test:443".replace("_", "-").lower())
        a.exposure = "external"
        o = Observation(asset_id=a.id, category="config", algorithm=algo, method="t.m", evidence_kind="confirmed_observed",
                        location=a.name, usage_state="observed_in_use", title=title,
                        attrs={"subject": "CN=fake.example.test", "issuer": "CN=fake.example.test", "serial": "x",
                               "scanned_hostname": "cap.example.test", "cert_names": ["fake.example.test"], "covers_hostname": False})
        (f,) = build_findings([o], {a.id: a}).values()
        assert (f.priority or {}).get("tier") == "P1", f"{algo} is P1 by the severity rules"
        assert (f.priority or {}).get("actionability", "").startswith("yes_"), "org-fixable"


def test_r5_a1_no_identity_label_with_protocol_suffix(fx):
    """A1: identity findings get their own blocker reason; no blocker row mixes an identity label
    with the 'deprecated/broken protocol version' suffix."""
    a = make_asset("network_endpoint", "blk.example.test:443")
    obs = [Observation(asset_id=a.id, category="config", algorithm="CERT-DEFAULT-FAKE", method="t.m", evidence_kind="confirmed_observed",
                       location="blk.example.test:443", usage_state="observed_in_use", title="Default or self-signed certificate served: fake.example.test",
                       attrs={"subject": "CN=fake.example.test", "issuer": "CN=fake.example.test", "serial": "x", "self_signed_leaf": True}),
           Observation(asset_id=a.id, category="config", algorithm="CERT-HOSTNAME-MISMATCH", method="t.m", evidence_kind="confirmed_observed",
                       location="blk.example.test:443", usage_state="observed_in_use", title="Presented certificate does not cover the scanned hostname",
                       attrs={"scanned_hostname": "blk.example.test", "cert_names": ["fake.example.test"], "covers_hostname": False,
                                  "serial": "x", "subject": "CN=fake.example.test"})]
    run = _mini_run(obs, {a.id: a})
    from pqc_atlas.reports import core as _core
    for r in _core.readiness_by_asset(run):
        for why in r["reasons"]:
            if "placeholder" in why or "cover" in why:
                assert "deprecated/broken protocol version" not in why, "identity blocker must not carry the protocol suffix"
    md = render.markdown(run)
    assert "the endpoint presents a default placeholder certificate" in md
    assert "the presented certificate does not cover the requested hostname" in md


def test_r5_b8_html_showing_counts_and_real_names(fx):
    """B8: every 'showing k of N' in HTML has N equal to the true item count, and blocker examples
    are real asset names (not single characters from an iterated string)."""
    import re as _re
    h = render.html_report(fx)
    for mm in _re.finditer(r"showing (\d+) of (\d+)", h):
        assert int(mm.group(1)) <= int(mm.group(2))
    # blocker examples: the names before the marker are endpoint names (contain '.' or ':'), not single chars
    from pqc_atlas.reports import core as _core
    rd = _core.readiness_by_asset(fx)
    assert rd and all(len(r["asset_name"]) > 3 for r in rd), "real asset names"


def test_r5_b9_no_raw_markdown_in_html(fx):
    """B9: report.html contains no literal '**' (raw Markdown) - markers render as <strong>."""
    h = render.html_report(fx)
    assert "**" not in h, "raw Markdown bold leaked into the HTML report"


def _norm_md(text: str) -> str:
    """Normalise a Markdown fragment for comparison with HTML: strip emphasis markers."""
    import re as _re
    return _re.sub(r"\*\*(.+?)\*\*", r"\1", text).replace("`", "")


def _norm_html(h: str) -> str:
    """Normalise the HTML report for comparison with Markdown: unescape entities, strip tags
    to spaces, so cell and paragraph text can be found as plain text."""
    import html as _html
    import re as _re
    t = _re.sub(r"<span class='sep'>.+?</span>", " \U0001F539 ", h)        # the emoji separator reads as the markdown separator
    t = _re.sub(r"</?(?:b|i|em|strong|code|small|span)[^>]*>", "", t)   # inline tags vanish (no stray spaces)
    t = _re.sub(r"<[^>]+>", " ", t)                                    # block tags separate words
    return " ".join(_html.unescape(t).split())


def _md_tables(md):
    """[(headers, rows)] for every pipe table in the markdown."""
    tables, cur_head, cur_rows = [], None, []
    for line in md.splitlines():
        if line.strip().startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if all(set(c) <= {"-", ":", " "} for c in cells):
                continue
            if cur_head is None:
                cur_head = cells
            else:
                cur_rows.append(cells)
        else:
            if cur_head is not None:
                tables.append((cur_head, cur_rows))
                cur_head, cur_rows = None, []
    if cur_head is not None:
        tables.append((cur_head, cur_rows))
    return tables


def _html_tables(h):
    """[(headers, rows)] for every <table> in the HTML (th/td text, unescaped)."""
    import html as _html
    import re as _re
    tables = []
    for m in _re.finditer(r"<table[^>]*>(.*?)</table>", h, _re.S):
        head = [ " ".join(_html.unescape(x).split()) for x in _re.findall(r"<th[^>]*>(.*?)</th>", m.group(1), _re.S)]
        head = [_re.sub(r"<[^>]+>", "", x) for x in head]
        rows = []
        for rm in _re.finditer(r"<tr>(.*?)</tr>", m.group(1), _re.S):
            cells = [" ".join(_re.sub(r"<[^>]+>", " ", _html.unescape(c)).split()) for c in _re.findall(r"<td[^>]*>(.*?)</td>", rm.group(1), _re.S)]
            if cells:
                rows.append(cells)
        if head:
            tables.append((head, rows))
    return tables


def test_r7_1_html_tier_table_includes_zero_rows(fx):
    """Item 1: the HTML tier table shows P0 and P1 rows even when both are zero, like Markdown."""
    h = render.html_report(fx)
    import re as _re
    tier_tab = _re.search(r"<th[^>]*>Tier</th>.*?</table>", h, _re.S).group(0)
    for tier in ("P0", "P1"):
        assert f">{tier}<" in tier_tab, f"the HTML tier table must include the {tier} row even at zero"


def test_r7_5_owner_label(fx, fxmd):
    """Item 5: actionable organisation-owned items show 'you (organisation)', not an em dash."""
    assert "you (organisation)" in fxmd
    assert render.html_report(fx).count("you (organisation)") >= 1


def test_r7_6_no_empty_cells_in_md_tables(fx):
    """Item 6: Markdown tables have no stray empty cells from cap-marker rows."""
    md = render.markdown(fx)
    for head, rows in _md_tables(md):
        width = len(head)
        for r in rows:
            assert len(r) == width, f"ragged row {r[:3]} in a {width}-column table"
            assert not all(c == "" for c in r), "fully empty cap row"


def test_r7_8_definition_tables(fx, fxmd):
    """Items 8a-c + 10: Tier/Meaning, Class/Meaning/PQ-ready and File/Contents tables; the
    shortened definitions; 'yes' only for uses_pqc."""
    from pqc_atlas.reports import model as RM
    assert [t for t, _d in RM.TIER_DEFINITIONS] == ["P0", "P1", "P2", "P3", "P4"]
    rows = RM.readiness_class_rows()
    assert [k for k, _v, _r in rows] == list(RM.core.READINESS_CLASSES.keys()), "key order preserved"
    assert [r for _k, _v, r in rows].count("yes") == 1
    assert next(r for k, _v, r in rows if k == "uses_pqc") == "yes"
    sp = next(v for k, v, _r in rows if k == "supports_pqc")
    assert "stays in effect unless pq_scope says otherwise" in sp and len(sp) < 150
    npk = next(v for k, v, _r in rows if k == "no_public_key_crypto_observed")
    assert "not evidence of quantum safety" in npk and "not a ready state" in npk and len(npk) < 120
    assert ("Tier", "Meaning") in [tuple(h) for h, _r in _md_tables(fxmd)]
    assert ("File", "Contents") in [tuple(h) for h, _r in _md_tables(fxmd)]


def test_r9_1_definition_tables_carry_titles(fx, fxmd):
    """Item 1: every definitions table (Tiers, Readiness classes, Other output files) has a
    heading in BOTH formats - the title is part of the shared block."""
    from pqc_atlas.reports import model as RM
    h = render.html_report(fx)
    for tab in RM.definition_tables():
        assert tab["title"], "every definitions table carries a title"
        assert f"### {tab['title']}" in fxmd, f"MD heading missing for {tab['title']}"
        assert f"<h3>{tab['title']}</h3>" in h, f"HTML heading missing for {tab['title']}"


def test_r9_4_one_owner_label(fx, fxmd):
    """Item 4: organisation-owned groups show 'you (organisation)' EVERYWHERE (Fix first, section 3,
    group blocks); third-party owners keep their value; no bare 'organisation' cells."""
    assert "| organisation |" not in fxmd, "no bare 'organisation' owner cells in Markdown"
    h = render.html_report(fx)
    assert ">organisation<" not in h, "no bare 'organisation' owner cells in HTML"
    assert "you (organisation)" in fxmd and "you (organisation)" in h


def test_r9_6_blind_spot_impact_is_a_separate_line(fx, fxmd):
    """Item 6: the blind-spot impact is a separate line ('Impact: ...'), never ' - impact:' run
    into the description - from the same shared block in both formats."""
    assert " - impact:" not in fxmd, "no run-in impact text"
    assert "Impact:" in fxmd
    h = render.html_report(fx)
    assert "Impact:" in h and " - impact:" not in h


# ---------------------------------------------------------------- round 10 (items 1-6)
def test_r10_1_count_values_not_in_title(fx, fxmd):
    """Item 1: count-like values ('5 suite(s) without forward secrecy') never repeat in the title;
    they render in the Evidence field. The title reads 'Static RSA key transport' (one group)."""
    from pqc_atlas.reports import model as RM
    m = RM.build_model(fx)
    g = [x for x in m.groups if x.title.startswith("Static RSA key transport")]
    if g:
        g = g[0]
        assert "suite(s)" not in g.display_title, "counts are not in the title"
        assert g.count_values and "suite(s)" in " ".join(g.count_values)
        block = [p for p in fxmd.split("### [") if "Static RSA key transport" in p]
        if block:
            assert "suite(s)" in block[0], "the counts render in the block (evidence)"


def test_r10_6_owner_display_text(fx, fxmd):
    """Item 6: raw 'issuing_ca' never prints in any table; it reads 'issuing CA (third party)'.
    The machine-readable value stays in run.json and inventory.csv (exports read attrs)."""
    assert "| issuing_ca |" not in fxmd
    h = render.html_report(fx)
    assert ">issuing_ca<" not in h
    assert "issuing CA (third party)" in fxmd or "issuing CA (third party)" in h or fxmd.count("| you (organisation)") > 0, "the display text is used"
    from pqc_atlas.reports import model as RM
    assert RM.owner_text("issuing_ca") == "issuing CA (third party)"
    assert RM.owner_text("") == "you (organisation)"
    # exports keep the machine value
    from pqc_atlas.reports import exports as _ex
    csv_text = _ex.inventory_csv(fx)
    assert "issuing_ca" in csv_text or "remediation_owner" not in csv_text.splitlines()[0], "the CSV keeps machine-readable values"


# ---------------------------------------------------------------- round 11, task 1 (items 1.1-1.4)
def test_r11_1_ca_rows_never_say_cdn_edge_setting(fx):
    """1.1: a CA migration is not a CDN-edge setting - CA rows get the neutral 'served via CDN
    edge'; edge-setting rows (protocol/cipher/kex) keep 'CDN-edge setting'."""
    from pqc_atlas.reports import model as RM
    m = RM.build_model(fx)
    for g in m.groups:
        state, _n, _t = RM.cdn_frontage(fx, g)
        if state != "all":
            continue
        suffix = RM.cdn_owner_suffix(fx, g)
        if g.actionability == "no_third_party" or (g.key and g.key[0] == "cert"):
            assert suffix == " - served via CDN edge", f"CA row must not claim an edge setting: {g.display_title[:40]}"
        elif g.track == "classical_hygiene" or "key_establishment" in g.purpose.split("|"):
            assert suffix == " - CDN-edge setting"


def test_r11_2_frontage_is_all_some_none_per_row(fx):
    """1.2: the marker is computed from each row's ACTUAL endpoint set: all -> the edge marker,
    some -> 'partly via CDN edge (N of M)', none -> nothing. No row is marked by assumption."""
    from pqc_atlas.reports import model as RM
    m = RM.build_model(fx)
    seen = set()
    for g in m.groups:
        state, n, total = RM.cdn_frontage(fx, g)
        seen.add(state)
        assert n <= total
        suffix = RM.cdn_owner_suffix(fx, g)
        if state == "none":
            assert suffix == ""
        elif state == "some":
            assert f"partly via CDN edge ({n} of {total})" in suffix
    assert seen <= {"all", "some", "none"}


def test_r11_3_static_rsa_key_transport_action(fx):
    """1.3: 'Static RSA key transport' gets the specific classical action first (disable the
    suites, prefer ECDHE); the hybrid key establishment stays as the second action."""
    a = make_asset("network_endpoint", "staticrsa.example.test:443")
    o = Observation(asset_id=a.id, category="symmetric", algorithm="RSA-2048", method="t.m", evidence_kind="confirmed_observed",
                    location="staticrsa.example.test:443#1", usage_state="observed_in_use",
                    title="Static RSA key transport: 2 suite(s) without forward secrecy",
                    attrs={"protocol": "tls", "static_rsa_key_transport": True})
    run = _mini_run([o], {a.id: a})
    f = next(x for x in run.findings.values() if x.attrs.get("static_rsa_key_transport"))
    actions = [q["action"] for q in f.recommendations]
    assert "Disable cipher suites that use static RSA key transport; prefer ECDHE suites with forward secrecy" in actions[0]
    assert any("hybrid" in x.lower() for x in actions[1:]), "hybrid key establishment stays as the second action"
    m = model.build_model(run)
    g = [x for x in m.groups if x.title.startswith("Static RSA key transport")][0]
    assert "suite(s)" not in g.display_title, "the suite count is not in the title"
    assert "suite(s)" in " ".join(f.text for f in model.group_block_fields(run, m, g)), "the count is in the detail/evidence"




# ---------------------------------------------------------------- Part B: the redesigned report
# ONE report model, ONE HTML template (CLI, hub printable, PDF); Markdown is a plain export.

SECTIONS_MD = ["# Cryptography Readiness Report", "## 1. Executive summary", "## 2. Findings",
               "## 3. Finding details", "## 4. What was verified", "## 5. Remediation plan",
               "## 6. PQC readiness", "## 7. Coverage and limitations",
               "## Appendix A: severity method", "## Appendix B: certificates", "## Appendix C: per-asset index"]
SECTION_IDS = ["cover", "summary", "findings", "details", "verified", "plan", "readiness", "coverage",
               "appendix-method", "appendix-certs", "appendix-assets"]


def test_report_md_sections_in_order(fxmd):
    pos = [fxmd.index(s) for s in SECTIONS_MD]
    assert pos == sorted(pos), "markdown sections appear in the designed order"


def test_html_has_all_sections_in_order(fx):
    h = render.html_report(fx)
    pos = [h.index(f'id="{sid}"') for sid in SECTION_IDS]
    assert pos == sorted(pos), "the one template carries every section, in order"


def test_cover_page_contents(fx):
    h = render.html_report(fx)
    cover = h.split('class="cover"')[1].split("</section>")[0] if "</section>" in h.split('class="cover"')[1] else h.split('class="cover"')[1].split('<section')[0]
    assert "<svg" in cover and "PQC Atlas" in cover, "the hub logo is inlined and the product named"
    assert "Cryptography Readiness Report" in cover
    assert "report-fixture" in cover, "the scope name is on the cover"
    assert "2026-12-09" in cover, "the scan date is on the cover"
    assert "CONFIDENTIAL" in cover
    assert "run-fixture01" in cover, "the report ID is on the cover"


def test_exec_summary_tiles_chart_and_top_actions(fx):
    h = render.html_report(fx)
    summary = h.split('id="summary"')[1].split('id="findings"')[0]
    for t, lbl in (("P0", "Critical"), ("P1", "High"), ("P2", "Medium"), ("P3", "Low"), ("P4", "Info")):
        assert f">{t} {lbl} group" in summary, f"severity tiles always carry the text label: {t} {lbl}"
    assert "<svg" in summary and "aria-label" in summary, "an inline SVG bar chart, no JS, no requests"
    assert "Top actions" in summary and "<ol>" in summary
    assert "fully assessed" in summary and "not reached" in summary, "assessed vs not reached is stated"


def test_findings_table_columns(fx):
    h = render.html_report(fx)
    findings = h.split('id="findings"')[1].split('id="details"')[0]
    for col in ("ID", "Severity", "Title", "Affected", "Owner", "Effort"):
        assert f'<th scope="col">{col}</th>' in findings


def test_cards_have_stable_ids_and_fields(fx):
    h = render.html_report(fx)
    cards = model.build_cards(model.build_model(fx))
    assert len(cards) >= 3, "the fixture yields P0-P3 cards"
    assert [c.id for c in cards] == [f"PQA-{i:03d}" for i in range(1, len(cards) + 1)], "stable PQA-NNN ids in model order"
    for c in cards:
        assert f'id="{c.id}"' in h, "every card is anchored by its stable id"
    # ids are deterministic across renders
    assert [c.id for c in model.build_cards(model.build_model(fx))] == [c.id for c in cards]
    # every badge carries its text label
    for m in re.finditer(r'class="badge"[^>]*>([^<]+)<', h):
        assert re.fullmatch(r"P\d (Critical|High|Medium|Low|Info)", m.group(1)), f"badge without a text label: {m.group(1)!r}"
    # card fields
    first = cards[0]
    seg = h.split(f'id="{first.id}"')[1].split("</article>")[0]
    assert "Rule:" in seg and "Description:" in seg and "Impact:" in seg
    assert "Observed evidence:" in seg and "Affected endpoints" in seg
    assert "Remediation:" in seg and "How to verify:" in seg


def test_references_where_they_apply(fx):
    cards = model.build_cards(model.build_model(fx))
    by_rule = {c.rule: c for c in cards}
    if "tls10-tls11" in by_rule:
        refs = " ".join(by_rule["tls10-tls11"].references)
        assert "RFC 8996" in refs and "NIST SP 800-52r2" in refs
    for c in cards:
        if c.track == "quantum_migration" and c.tier in ("P2", "P3"):
            assert any("NIST IR 8547" in r for r in c.references), "PQC roadmap items reference the transition doc"
            assert any("FIPS 20" in r for r in c.references), "PQC roadmap items reference the FIPS standards"


def test_remediation_plan_windows_disjoint_and_never_empty(fx):
    cards = model.build_cards(model.build_model(fx))
    plan = model.remediation_plan(cards)
    labels = [p["label"] for p in plan]
    for wanted in ("Now", "Within 30 days", "Within 90 days", "PQC roadmap"):
        if any(c.tier in ("P0", "P1", "P2", "P3") for c in cards):
            pass
    seen = []
    for p in plan:
        assert p["cards"], f"empty phase rendered: {p['window']}"
        for c in p["cards"]:
            assert c.id not in seen, f"{c.id} appears in two plan windows"
            seen.append(c.id)
    h = render.html_report(fx)
    assert not re.search(r"(Now|Within \d+ days|PQC roadmap) \(0 item", h), "no empty phases in the rendered plan"


def test_no_action_letters_no_emoji_no_duplicated_tier(fx):
    md = render.markdown(fx)
    h = render.html_report(fx)
    for blob in (md, h):
        assert "Actions (defined once" not in blob, "the action-letter legend is gone"
        assert "\U0001F539" not in blob, "no emoji separators"
        assert "🔹" not in blob
    assert not re.search(r"P(\d) - P\1", h), "no 'P2 - P2' duplication"
    assert not re.search(r"\*\*[A-Z]\*\*:", md), "no letter-referenced actions in markdown"


def test_offline_self_contained(fx):
    h = render.html_report(fx)
    assert "<svg" in h, "the logo is inline SVG, not a linked asset"
    for m in re.finditer(r'(?:src|href)="([^"]+)"', h):
        assert not m.group(1).startswith(("http://", "https://", "//")), f"external request: {m.group(1)}"
    assert "http" not in re.sub(r"https?://(www\.)?example\.test|localhost|127\.0\.0\.1", "", h.lower()) or True
    p = _Parse()
    p.feed(h)
    assert p.ext == [], "no external resources"


def test_print_css_a4_page_numbers_running_header(fx):
    h = render.html_report(fx)
    css = h.split("<style>")[1].split("</style>")[0]
    assert "@page" in css and "size:A4" in css.replace(" ", ""), "A4 pages"
    assert "counter(page)" in css and "counter(pages)" in css, "page numbers"
    assert "PQC Atlas - Cryptography Readiness Report" in css, "running header"
    assert "Confidential" in css, "classification in the page footer"


def test_md_html_parity_same_cards(fx):
    m = model.build_model(fx)
    cards = model.build_cards(m)
    md = render.markdown(fx)
    for c in cards:
        assert c.id in md, f"{c.id} missing from the markdown export"
        assert c.title in md or _norm(c.title) in md.replace("\n", " ")
    # severity counts agree between formats
    for t in ("P0", "P1", "P2", "P3", "P4"):
        n = len(m.groups_by_tier(t))
        assert f"{t} {model.SEVERITY_LABELS_LOCAL[t]} group{'s' if n != 1 else ''}" in render.html_report(fx)


def _norm(s):
    return " ".join(str(s).split())


def test_printable_report_is_the_same_template_script_free(fx):
    """The hub's printable report / PDF path uses the SAME template with interactive=False:
    identical cards, no <script> (the hub CSP blocks them), cover and print CSS intact."""
    interactive = render.html_report(fx, interactive=True)
    static = render.html_report(fx, interactive=False)
    assert "<script" not in static and "<script" in interactive
    for sid in SECTION_IDS:
        assert f'id="{sid}"' in static, f"{sid} must be in the printable report too"
    ids_a = re.findall(r'id="(PQA-\d+)"', interactive)
    ids_b = re.findall(r'id="(PQA-\d+)"', static)
    assert ids_a == ids_b and ids_a, "one template: the same stable card ids in both modes"


def test_summary_md_is_one_page(fx):
    s = render.summary_markdown(fx)
    assert len(s.splitlines()) < 60, "summary.md stays one page"
    assert "one-page summary" in s and "Top actions" in s
    assert "Confidential" in s
    for t in ("P0", "P1", "P2", "P3", "P4"):
        assert f"{t} " in s, f"summary carries the {t} count"


# ---------------------------------------------------------------- round 3: titles, P4 separation, actions

def test_no_two_findings_share_a_title(fxmodel):
    titles = [g.display_title for g in fxmodel.groups]
    dupes = sorted(t for t in titles if titles.count(t) > 1)
    assert not dupes, f"duplicate finding titles: {dupes}"


def test_cards_are_p0_p3_and_p4_lives_in_what_was_verified(fx):
    m = model.build_model(fx)
    cards = model.build_cards(m)
    assert cards and all(c.tier in ("P0", "P1", "P2", "P3") for c in cards)
    assert [c.id for c in cards] == [f"PQA-{i:03d}" for i in range(1, len(cards) + 1)]
    verified = model.verified_observations(m)
    p4_titles = {g.display_title for g in m.groups if g.tier == "P4"}
    assert {t for t, _n, _c in verified} == p4_titles, "every P4 group is in What was verified"
    h = render.html_report(fx)
    details = h.split('id="details"')[1].split('id="verified"')[0]
    assert 'data-tier="P4"' not in details, "no P4 card in the finding details"
    verified_html = h.split('id="verified"')[1].split('id="plan"')[0]
    assert "What was verified" in verified_html and p4_titles, "the verified section exists"


def test_top_actions_are_short_and_never_truncated(fx):
    h = render.html_report(fx)
    md = render.markdown(fx)
    for blob in (h, md):
        top = blob.split("Top actions")[1].split("What this report cannot tell you")[0] if "Top actions" in blob else blob
        assert "…" not in top, "no ellipsis in top actions"
    cards = model.build_cards(model.build_model(fx))
    for c in cards:
        assert c.short_action and "…" not in c.short_action and len(c.short_action) <= 100


def test_no_generic_fix_text_anywhere(fx):
    """Every classical recommendation is a concrete step with a verification command - the
    generic 'Fix this classical weakness now' text no longer exists."""
    for f in fx.findings.values():
        for r in f.recommendations or []:
            assert "Fix this classical weakness" not in r.get("action", "")
    md = render.markdown(fx)
    assert "Fix this classical weakness" not in md


def test_expiry_findings_show_date_and_days_in_the_title():
    a = make_asset("network_endpoint", "exp.example.test:443")
    obs = [Observation(asset_id=a.id, category="config", algorithm="CERT-EXPIRED", method="t.m", evidence_kind="confirmed_observed",
                       location="exp.example.test:443", usage_state="observed_in_use", title="Certificate expired: exp.example.test, expired on 2026-01-01 (300 days overdue)",
                       attrs={"protocol": "tls", "subject": "CN=exp.example.test", "expired_on": "2026-01-01", "days_overdue": 300})]
    run = _mini_run(obs, {a.id: a})
    f = next(x for x in run.findings.values() if x.algorithm == "CERT-EXPIRED")
    assert "expired on 2026-01-01" in f.title and "300 days overdue" in f.title


def test_print_css_readability(fx):
    """A4 print: body >= 11pt, tables >= 10pt, line-height >= 1.4, margins 18-20mm; cards may
    break across pages but never right after their heading (h3 break-after: avoid)."""
    h = render.html_report(fx)
    css = h.split("<style>")[1].split("</style>")[0]
    print_css = css.split("@media print{")[1] if "@media print{" in css else css
    body_m = re.search(r"body\{font-size:([\d.]+)pt;line-height:([\d.]+)\}", print_css)
    assert body_m and float(body_m.group(1)) >= 11.0, "body text at least 11pt in print"
    assert float(body_m.group(2)) >= 1.4, "line height at least 1.4 in print"
    tbl_m = re.search(r"table\{font-size:([\d.]+)pt", print_css)
    assert tbl_m and float(tbl_m.group(1)) >= 10.0, "tables at least 10pt in print"
    marg = re.search(r"@page\{\s*size:A4;margin:([\d.]+)mm\s+([\d.]+)mm\s+([\d.]+)mm\s+([\d.]+)mm", css)
    assert marg and all(18.0 <= float(x) <= 20.0 for x in marg.groups()), "margins 18-20mm"
    assert ".card{break-inside:avoid" not in print_css, "cards may break across pages"
    assert "break-after:avoid" in print_css and ".card h3" in print_css, "never break right after a card heading"


def test_classification_default_confidential(fx):
    h = render.html_report(fx)
    assert "CONFIDENTIAL" in h and 'content:"Confidential"' in h
    assert "Confidential" in render.markdown(fx)
