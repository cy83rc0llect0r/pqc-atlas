"""Report redesign regression tests: complete but clean reports.

Runs on the synthetic ~600-endpoint fixture (tests/reportfixture.py, generic example.test names).
Covers: the fact/occurrence grouping, consistency invariants, no raw JSON / mid-word truncation,
capped lists, HTML escaping/offline/structure, size budgets, wording rules, the four correctness
items (a-d) and determinism.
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
def test_report_md_sections_in_order(fxmd):
    order = ["# Post-Quantum Cryptography Readiness Report", "## 1. Summary", "### Fix first",
             "### What this report cannot tell you", "## 2. Findings that need action (P0-P2)",
             "## 3. Planning items (P3)", "## 4. Observations (P4", "## 5. Coverage",
             "## 6. Third-party dependencies", "## 7. Certificates you operate", "## 8. PQC readiness",
             "## 9. Migration roadmap", "## Appendix A"]
    pos = [fxmd.find(s) for s in order]
    assert all(p >= 0 for p in pos), [s for s, p in zip(order, pos) if p < 0]
    assert pos == sorted(pos), "sections must appear in the specified order"


def test_summary_md_is_one_page(fx):
    sm = render.summary_markdown(fx)
    assert len(sm.splitlines()) <= 40
    for s in ("# PQC readiness - one-page summary", "## At a glance", "## Fix first", "## What this report cannot tell you"):
        assert s in sm


def test_header_has_profile_and_vantage_note(fxmd):
    assert "reference timeline profile: **nist-ir-8547**" in fxmd
    assert "depend on the scanning machine's DNS resolution and trust stores" in fxmd


# ---------------------------------------------------------------- grouping invariants
def test_groups_are_facts_not_occurrences(fx, fxmodel):
    # 468 findings collapse into 6 distinct facts: CA certificates stay PER CERTIFICATE (one group,
    # 40 occurrences, signature+public-key merged); the 210 leaf certificates aggregate into ONE
    # group per (algorithm scheme, tier) with the certificate count in the title
    assert len(fx.findings) == 468 and len(fxmodel.groups) == 6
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


def test_summary_tier_counts_equal_groups_rendered(fx, fxmodel, fxmd):
    from collections import Counter
    model_counts = Counter(g.tier for g in fxmodel.groups)
    for t in ("P0", "P1", "P2", "P3", "P4"):
        pat = rf"^\| {t} \| (\d+) \|"
        m = re.search(pat, fxmd, re.M)
        if model_counts.get(t):
            assert m and int(m.group(1)) == model_counts[t], f"summary tier {t} must equal distinct groups"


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


def test_no_mid_word_truncation(fx):
    # plant a finding whose title is longer than any clip limit; the clipped cell must end at a WORD
    # boundary of the original - never inside a word
    original = "Server accepts TLSv1.0 irrespective of quantum considerations everywhere"
    a = make_asset("network_endpoint", "wordy.example.test:443")
    o = Observation(asset_id=a.id, category="protocol", algorithm="TLSv1.0", method="t.m", evidence_kind="confirmed_observed",
                    location="wordy.example.test:443#1", usage_state="configured", title=original,
                    attrs={"protocol_version": "TLSv1.0", "protocol": "tls"})
    md = render.markdown(_mini_run([o], {a.id: a}))
    clipped = [c.strip() for c in re.findall(r"\|([^|\n]+)\|", md)
               if c.strip().endswith("…") and c.strip().startswith("Server accepts")]
    assert clipped, "the long title must appear clipped somewhere"
    for cell in clipped:
        before = cell[:-1].strip()
        assert original.startswith(before), "clipped text must be a prefix of the original"
        rest = original[len(before):]
        assert rest == "" or rest[0] in " ,;-)", f"clip must land on a word boundary, got {before[-12:]!r} + {rest[:6]!r}"


def test_every_capped_list_says_showing_n_of_m(fxmd):
    assert len(re.findall(r"showing \d+ of \d+", fxmd)) >= 5
    # no silent caps: any '…' in a LIST context is accompanied by a showing marker on the same or next line
    for i, line in enumerate(fxmd.splitlines()):
        if "…" in line and "showing" not in line and "…" not in fxmd.splitlines()[i + 1] if i + 1 < len(fxmd) else False:
            if re.match(r"^\s*[-|]", line) and re.search(r"\d+ …", line):
                pytest.fail(f"silently capped list: {line[:100]}")


def test_hndl_section_never_bare_none_with_unknown_context(fx, fxmd):
    m = model.build_model(fx)
    assert m.counts["unknown_hndl_kex"] >= 1
    assert "_none_" not in fxmd.split("## 5. Coverage")[1].split("## 6.")[0], "HNDL text must not be a bare 'none'"
    assert "not ranked" in fxmd and "retention" in fxmd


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


def test_action_blocks_have_why_and_recommended(fxmd):
    blocks = fxmd.split("## 2. Findings that need action")[1].split("## 3.")[0]
    assert blocks.count("### [") == 2   # the two P2 protocol groups
    assert blocks.count("- **Why:**") == 2 and blocks.count("- **Recommended:**") == 2


# ---------------------------------------------------------------- budgets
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


def test_html_parses_offline_accessible(fx):
    h = render.html_report(fx)
    p = _Parse()
    p.feed(h)
    assert not p.stack, f"unclosed tags: {p.stack[:5]}"
    assert not p.ext, f"external resources forbidden: {p.ext}"
    assert p.bad == 0, "mismatched closing tags"
    assert p.headings >= 10 and p.tables >= 4
    assert 'lang="en"' in h
    assert "@media print" in h, "print stylesheet required"
    assert 'scope="col"' in h, "table headers must carry scope"
    assert "prefers-color-scheme" in h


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
    gmap = {g.key[1:]: g for g in cert_groups}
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


def test_a3_roadmap_from_the_model_consistent_with_findings(fx, fxmodel, fxmd):
    """A3 CONFIRMED+FIXED: the roadmap renders GROUPS from the same model (readable titles, affected
    endpoint counts) - never per-host rows with raw serial|DN names - and its counts equal the
    findings sections' counts. An empty phase states WHY."""
    import re as _re
    phases = model.roadmap_phases(fxmodel)
    classical = [g for g in fxmodel.groups if g.track == "classical_hygiene" and g.tier in ("P0", "P1", "P2")]
    assert len(phases[0]["groups"]) == len(classical), "phase 0 count must equal the classical P0-P2 groups"
    kex_ranked = [g for g in fxmodel.groups if "key_establishment" in g.purpose.split("|")
                  and g.track == "quantum_migration" and g.hndl in ("high", "critical", "medium") and g.tier in ("P1", "P2")]
    assert len(phases[2]["groups"]) == len(kex_ranked)
    road = fxmd.split("## 9. Migration roadmap")[1].split("## Appendix")[0]
    assert "|" not in road or not _re.search(r"\|\s*[0-9a-f]{8,}\|", road), "no raw serial|DN names in the roadmap"
    assert "unknown retention/sensitivity" in road, "empty phase 2 must say why"
    for g in phases[0]["groups"][:3]:
        assert g.display_title in road, "roadmap lists the same readable group titles as the findings sections"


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
def test_1_evidence_counted_per_endpoint_never_findings(fx, fxmodel, fxmd):
    """Item 1 CONFIRMED+FIXED: 'confirmed_observed x116' for 58 endpoints counted merged findings.
    Evidence is now per DISTINCT ENDPOINT; invariant: no evidence count exceeds the endpoint count."""
    for g in fxmodel.groups:
        for lvl, n in g.evidence_endpoints.items():
            assert 0 < n <= len(g.affected), f"{g.title}: evidence {lvl} x{n} vs {len(g.affected)} endpoints"
    ca = [g for g in fxmodel.groups if "Intermediate" in g.title][0]
    assert ca.evidence_endpoints["confirmed_observed"] == 40, "the CA group's evidence counts endpoints (40), not findings (80)"
    tls = [g for g in fxmodel.groups if g.title == "TLSv1.0"][0]
    assert tls.evidence_endpoints["confirmed_observed"] == 35
    assert "confirmed_observed on 35 endpoint(s)" in fxmd, "the rendered evidence line is per endpoint"


def test_a5_leaf_certs_out_of_third_party_section(fx, fxmodel, fxmd):
    """A5 CONFIRMED+FIXED: the organisation's own leaf certificates move out of 'Third-party
    dependencies' into their own 'Certificates you operate' section; third-party keeps CDN + CA certs."""
    third = fxmd.split("## 6. Third-party dependencies")[1].split("## 7.")[0]
    yours = fxmd.split("## 7. Certificates you operate")[1].split("## 8.")[0]
    assert "CA certificates" in third and "Leaf certificates" not in third, "section 6 holds CA certificates only"
    assert "leaf certificates presented by your own endpoints" in yours.lower()
    ca_names = [c.name for c in fxmodel.certs if c.role in ("root", "intermediate")]
    leaf_names = [c.name for c in fxmodel.certs if c.role == "leaf"]
    assert all(n in yours for n in leaf_names[:5])
    # a CA name may appear as an ISSUER of your leaf certs, but never as a certificate ROW of yours
    assert all(not any(ln.startswith("| " + n) for ln in yours.splitlines()) for n in ca_names)


def test_b6_actionable_ranked_before_third_party(fx, fxmodel, fxmd):
    """B6 CONFIRMED+FIXED: TLS 1.0/1.1 (config fixes) are actionable and rank before any CA item;
    the action list splits 'Act now' from 'Track (not actionable by you)'."""
    act = fxmd.split("## 2. Findings that need action")[1].split("## 3.")[0]
    actionable = [g for g in fxmodel.groups if g.tier in ("P0", "P1", "P2") and g.actionability.startswith("yes_")]
    trackable = [g for g in fxmodel.groups if g.tier in ("P0", "P1", "P2") and not g.actionability.startswith("yes_")]
    assert "### Act now (actionable by you)" in act, "the Act-now subsection renders when actionable items exist"
    assert ("### Track (not actionable by you)" in act) == bool(trackable), "the Track subsection renders exactly when third-party items exist"
    assert "TLSv1.0" in act and "TLSv1.1" in act, "classical config fixes are in the action list"
    # ranking: within a tier, actionable groups sort before no_third_party groups
    for t in ("P0", "P1", "P2"):
        ranks = [0 if g.actionability.startswith("yes_") else 2
                 for g in fxmodel.groups if g.tier == t]
        assert ranks == sorted(ranks), f"tier {t}: actionable groups must rank before no_third_party"
    # a mixed mini-run: an actionable TLS 1.0 finding AND a no_third_party CA finding in P2
    a = make_asset("network_endpoint", "act.example.test:443")
    c = make_asset("certificate", "00ca|CN=Track CA", parent_id=a.id)
    obs = [Observation(asset_id=a.id, category="protocol", algorithm="TLSv1.0", method="t.m", evidence_kind="confirmed_observed",
                       location="act.example.test:443#1", usage_state="configured", title="Server accepts TLSv1.0",
                       attrs={"protocol_version": "TLSv1.0", "protocol": "tls"}),
           Observation(asset_id=c.id, category="certificate", algorithm="RSA-2048", method="t.m", evidence_kind="confirmed_observed",
                       location="act.example.test:443#c", usage_state="observed_in_use", role="signature", params={"hash": "SHA-256"},
                       attrs={"subject": "CN=Track CA", "issuer": "CN=Track Root", "not_after": "2040-01-01T00:00:00Z", "validity_years": 15.0,
                              "serial": "ca01", "trust_tags": ["intermediate_ca"], "chain_source": "ssl-module", "trust_status": "confirmed_trusted"})]
    md2 = render.markdown(_mini_run(obs, {a.id: a, c.id: c}))
    act2 = md2.split("## 2. Findings that need action")[1].split("## 3.")[0]
    assert "### Act now" in act2 and "### Track (not actionable by you)" in act2
    assert act2.find("TLSv1.0") < act2.find("### Track") < act2.find("Track CA"), "TLS 1.0 in Act-now; the CA item only inside Track, after it"


def test_b7_no_uniform_columns_and_five_distinct_examples(fx, fxmd):
    """B7 CONFIRMED+FIXED: no 'same' tier cells, no per-occurrence evidence column when uniform,
    no 'Where' column with internal #certN ids; Markdown shows 5 example endpoints (distinct,
    worst-tier-first), never the alphabetical first 15."""
    act = fxmd.split("## 2. Findings that need action")[1].split("## 3.")[0]
    assert "| same |" not in act and "#cert" not in act and "| Where |" not in act
    tls_part = [p for p in act.split("### [") if "TLSv1.0" in p][0]
    assert "showing 5 of 35 - full list in inventory.csv" in tls_part
    # uniform tier+evidence: the occurrence table has a single column (no Tier/Evidence padding)
    assert "| Endpoint |\n|---|" in tls_part
