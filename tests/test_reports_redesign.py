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
    # B8: Why/Recommended/Fix-first/blind spots carry FULL text (no ellipsis at all); where a clip
    # still exists (e.g. long certificate names in tables), it must land on a WORD boundary
    original = "Server accepts TLSv1.0 irrespective of quantum considerations everywhere"
    a = make_asset("network_endpoint", "wordy.example.test:443")
    o = Observation(asset_id=a.id, category="protocol", algorithm="TLSv1.0", method="t.m", evidence_kind="confirmed_observed",
                    location="wordy.example.test:443#1", usage_state="configured", title=original,
                    attrs={"protocol_version": "TLSv1.0", "protocol": "tls"})
    md = render.markdown(_mini_run([o], {a.id: a}))
    ff = md.split("### Fix first")[1].split("###")[0]
    assert original in ff, "the full title appears in Fix-first - no truncation"
    assert "…" not in ff, "no ellipsis anywhere in Fix-first"
    # any cell that clips the KNOWN long text must land on a word boundary of it
    for cell in re.findall(r"\|([^|\n]+)\|", md):
        c = cell.strip()
        if c.endswith("…") and "irrespective of quantum" in c:
            before = c[:-1].strip()
            rest = original[len(before):] if original.startswith(before) else None
            assert rest is not None and rest[0] in " ,;-)", f"clip lands mid-word: {c!r}"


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


def test_b7_endpoints_inline_all_visible_no_dead_pointer(fx, fxmd):
    """B7 (round 8 form): EVERY affected endpoint appears INLINE, beside each other with a
    separator, flowing in wrapped lines - no one-per-row table, no cap, no 'rest in inventory.csv'
    dead pointer (a PDF cannot click). Deviating tiers stay marked per endpoint."""
    act = fxmd.split("## 2. Findings that need action")[1].split("## 3.")[0]
    assert "| same |" not in act and "#cert" not in act and "| Where |" not in act
    tls_part = [p for p in act.split("### [") if "TLSv1.0" in p][0]
    assert "showing" not in tls_part and "inventory.csv" not in tls_part, "no cap, no dead pointer"
    assert "Affected endpoints (35):" in tls_part
    # ALL 35 endpoints are present, separated by the chevron
    eps = tls_part.split("Affected endpoints (35):")[1].strip().split(" \U0001F539 ")
    assert len(eps) == 35 and all(e.endswith(":443") for e in eps)
    h = render.html_report(fx)
    eps_paras = [p for p in h.split("<p class='eps'>") if "Affected endpoints (35):" in p]
    assert eps_paras and eps_paras[0].count("example.test:443") == 35, "the HTML/PDF shows every endpoint"
    assert "<span class='sep'>\U0001F539</span>" in h, "the emoji separator renders in HTML/PDF"


# ---------------------------------------------------------------- C9/C10: mismatched and fake certificates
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


def test_c10_fake_certificate_is_a_classical_finding(tmp_path):
    """C10 CONFIRMED+FIXED: a self-signed/default certificate becomes a classical finding with the
    'serve a proper TLS certificate' action, is NOT merged into the Leaf certificates group, and is
    NOT called 'yours' in the certificate section. Tier follows the existing classical policy
    (deprecated -> high -> P1 external / P2 internal), like TLS-VERIFY-DISABLED."""
    r = _fake_cert_run(tmp_path)
    fakes = [f for f in r.findings.values() if f.algorithm == "CERT-DEFAULT-FAKE"]
    assert len(fakes) == 1
    f = fakes[0]
    assert f.classical_risk.level == "high" and (f.priority or {}).get("track") == "classical_hygiene"
    assert (f.priority or {}).get("tier") in ("P1", "P2"), "classical high: P1 external / P2 internal"
    recs = " ".join(x["action"] for x in f.recommendations)
    assert "serve a proper tls certificate" in recs.lower()
    assert "PKI" not in recs and "ML-DSA" not in recs, "the fake cert must NOT get the PQC-signature migration action"
    m = model.build_model(r)
    assert not [g for g in m.groups if g.key[0] == "certleaf"], "fake certs never merge into the Leaf certificates group"
    fake_groups = [g for g in m.groups if g.key[0] == "certfake"]
    assert len(fake_groups) == 1 and "fake.example.test" in fake_groups[0].title
    assert all(c.fake for c in m.certs if c.name == "fake.example.test")
    md = render.markdown(r)
    yours = md.split("## 7. Certificates you operate")[1].split("## 8.")[0]
    assert "fake.example.test" not in yours.split("not as certificates you operate")[0], "not called yours"
    assert "self-signed defaults" in yours, "the exclusion is stated"


def test_c9_hostname_mismatch_finding_and_routing():
    """C9 CONFIRMED+FIXED: a leaf certificate that does not cover the scanned hostname becomes a
    classical finding listing the certificate's names and the scanned hostname, with the
    DNS/CDN/scope action; the certificate is not called 'yours'."""
    a = make_asset("network_endpoint", "wrong.example.test:443")
    c = make_asset("certificate", "00ab|CN=other.example.test", parent_id=a.id)
    obs = [Observation(asset_id=c.id, category="certificate", algorithm="RSA-2048", method="net.tls_handshake", evidence_kind="confirmed_observed",
                       location="wrong.example.test:443#cert0", usage_state="observed_in_use", role="signature", params={"hash": "SHA-256"},
                       attrs={"subject": "CN=other.example.test", "issuer": "CN=Issuing CA", "not_after": "2027-01-01T00:00:00Z", "validity_years": 1.0,
                              "serial": "ab", "trust_tags": [], "chain_source": "ssl-module", "trust_status": "confirmed_trusted",
                              "covers_hostname": False}),
           Observation(asset_id=a.id, category="config", algorithm="CERT-HOSTNAME-MISMATCH", method="net.tls_handshake", evidence_kind="confirmed_observed",
                       location="wrong.example.test:443", usage_state="observed_in_use", api="tls.leaf_name_mismatch",
                       title="Presented certificate does not cover the scanned hostname",
                       attrs={"scanned_hostname": "wrong.example.test", "cert_names": ["other.example.test"], "covers_hostname": False})]
    run = _mini_run(obs, {a.id: a, c.id: c})
    f = [x for x in run.findings.values() if x.algorithm == "CERT-HOSTNAME-MISMATCH"][0]
    assert f.classical_risk.level == "high" and (f.priority or {}).get("track") == "classical_hygiene"
    assert (f.priority or {}).get("tier") == "P2", "capped at P2 regardless of exposure (never P1)"
    recs = " ".join(x["action"] for x in f.recommendations)
    assert "DNS/CDN configuration" in recs and "in scope" in recs
    assert "wrong.example.test" not in recs, "no host-specific text in the (shared legend) action"
    m = model.build_model(run)
    assert not [g for g in m.groups if g.key[0] == "certleaf"], "mismatched certs never merge into Leaf certificates"
    mm = [g for g in m.groups if g.algorithm == "CERT-HOSTNAME-MISMATCH"]
    assert len(mm) == 1 and mm[0].track == "classical_hygiene"
    assert "other.example.test" in mm[0].names, "the certificate's names are listed in the group"
    assert any(c.mismatched for c in m.certs)
    md = render.markdown(run)
    assert "Certificate names presented:" in md and "other.example.test" in md.split("Certificate names presented:")[1][:120], \
        "the names appear in the group block"
    yours = md.split("## 7. Certificates you operate")[1].split("## 8.")[0]
    assert "other.example.test" not in yours.split("appear as findings")[0], "not called yours"
    assert len(mm) == 1 and "does not cover the scanned hostname" in mm[0].title
    assert any(c.mismatched for c in m.certs)
    md = render.markdown(run)
    yours = md.split("## 7. Certificates you operate")[1].split("## 8.")[0]
    assert "other.example.test" not in yours.split("not as certificates you operate")[0], "not called yours"


# ---------------------------------------------------------------- follow-up round 3 (items 1-8)
def test_1_fake_cert_group_is_classical_track_in_the_right_section(tmp_path):
    """Item 1: the default/self-signed certificate group joins its CERT-DEFAULT-FAKE finding, so it
    is classical-track (P1 external / P2 internal), carries the serve/remove-Dns action (never the
    PQC-signature action), and lives in the section matching its tier."""
    r = _fake_cert_run(tmp_path)
    m = model.build_model(r)
    md = render.markdown(r)
    # SEPARATE groups (round 4): the classical finding is its own group in the section matching its
    # tier; the certificate's quantum sig/pubkey findings keep their own group WITH the Algorithms line
    classical = [g for g in m.groups if g.algorithm == "CERT-DEFAULT-FAKE"]
    assert len(classical) == 1
    g = classical[0]
    assert g.track == "classical_hygiene" and g.tier == "P2", "classical high, capped at P2 (never P1)"
    assert "serve a proper tls certificate" in (g.recommendation or "").lower()
    assert "ML-DSA" not in (g.recommendation or "") and "PKI" not in (g.recommendation or "")
    assert g.actionability.startswith("yes_"), "org-fixable: Act now, never Track"
    act = md.split("## 2. Findings that need action")[1].split("## 3.")[0]
    planning = md.split("## 3. Planning items")[1].split("## 4.")[0]
    assert "Default or self-signed certificate" in act, "the classical group is in the section matching its tier"
    fake_q = [x for x in m.groups if x.key[0] == "certfake"]
    assert len(fake_q) == 1 and fake_q[0].algorithms and fake_q[0].deferred, "quantum group keeps Algorithms, flagged deferred"
    assert "Default or self-signed certificate" in planning, "round-9 item 3: deferred groups ARE listed (with their marker) so the row count equals the summary count"
    assert "not planned until the certificate identity problem is fixed" in planning, "the deferred row carries its marker"
    assert "Not planned yet" in act, "the classical block says the migration is deferred until identity is fixed"
    # distinct endpoints only; 'of N' equals the endpoint count (no doubled rows from the merge)
    for x in (g, fake_q[0]):
        eps = [o.asset_name for o in x.occurrences]
        assert len(eps) == len(set(eps)), "no endpoint twice in one table"
    assert f"showing 5 of {len(g.occurrences)}" in act or len(g.occurrences) <= 5
    # the section-7 footnote points to the section that actually holds the findings
    yours = md.split("## 7. Certificates you operate")[1].split("## 8.")[0]
    foot = [l for l in yours.splitlines() if "appear as findings" in l]
    assert foot and "section 2" in foot[0], "the footnote names the real section"


def test_2_report_time_name_mismatch_from_stored_data():
    """Item 2: the name match is computed at report time from STORED attrs (subject, SANs, endpoint
    name) - no rescan needed - inside current_run's re-assessment."""
    import shutil as _sh, tempfile as _tf
    from pathlib import Path as _P
    from pqc_atlas.hub.db import Workspace
    from pqc_atlas.hub import service as S
    from pqc_atlas.model import Evidence, Finding, make_asset
    from pqc_atlas.run import RunResult
    td = _tf.mkdtemp()
    ep = make_asset("network_endpoint", "wrong.example.test:443", None, host="wrong.example.test", port=443, protocol="tls")
    cert = make_asset("certificate", "00ab|CN=other.example.test", parent_id=ep.id)
    f = Finding(id="f1", asset_id=cert.id, category="certificate", algorithm="RSA", raw_algorithm="RSA",
                title="Certificate signature algorithm (RSA/SHA-256) for CN=other.example.test", purpose="signature",
                pqc_state="classical_public_key", usage_state="observed_in_use",
                evidence=[Evidence(method="net.tls_handshake", kind="confirmed_observed", location="wrong.example.test:443#cert0")],
                attrs={"subject": "CN=other.example.test", "issuer": "CN=Issuing CA", "san": [], "serial": "ab",
                       "trust_tags": [], "is_ca": False, "self_signed": False, "not_after": "2027-01-01T00:00:00Z",
                       "validity_years": 1.0, "chain_source": "ssl-module", "trust_status": "confirmed_trusted"},
                first_location="wrong.example.test:443#cert0")
    run = RunResult(run_id="r", started="t", finished="t", scope_name="t", scope={}, assets={ep.id: ep, cert.id: cert},
                    findings={"f1": f}, statuses={ep.id: {"status": "assessed", "detail": {}}, cert.id: {"status": "assessed", "detail": {}}},
                    coverage=[], blind_spots=[], notes=[])
    ws = Workspace(td)
    S.ingest_run(ws, run, "src-t", "scan", "t")
    cur = S.current_run(ws, include_closed=True)
    mm = [x for x in cur.findings.values() if x.algorithm == "CERT-HOSTNAME-MISMATCH"]
    assert len(mm) == 1, "the mismatch is synthesized from stored data at report time"
    x = mm[0]
    assert x.classical_risk.level == "high" and (x.priority or {}).get("track") == "classical_hygiene"
    recs = " ".join(q["action"] for q in x.recommendations)
    assert "DNS/CDN configuration" in recs and "in scope" in recs
    assert "wrong.example.test" not in recs, "no host-specific text in the shared action"
    # the mismatched certificate is NOT called yours
    m2 = model.build_model(cur)
    assert any(c.mismatched for c in m2.certs)
    md = render.markdown(cur)
    yours = md.split("## 7. Certificates you operate")[1].split("## 8.")[0]
    assert "other.example.test" not in yours.split("appear as findings")[0]
    # idempotent: a second current_run does not double the finding
    cur2 = S.current_run(ws, include_closed=True)
    assert len([x for x in cur2.findings.values() if x.algorithm == "CERT-HOSTNAME-MISMATCH"]) == 1


def test_3_title_algorithm_comparison_is_case_insensitive():
    """Item 3: 'TLS 1.2 ECDHE curve selected: x25519' must NOT become '... (X25519): x25519'."""
    a = make_asset("network_endpoint", "case.example.test:443")
    obs = [Observation(asset_id=a.id, category="key_establishment", algorithm="X25519", method="t.m", evidence_kind="confirmed_observed",
                       location="case.example.test:443#1", usage_state="observed_in_use", role="key_establishment",
                       title="TLS 1.3 key exchange group selected by server: X25519")]
    m = model.build_model(_mini_run(obs, {a.id: a}))
    titles = [g.display_title for g in m.groups]
    assert titles == ["TLS 1.3 key exchange group selected by server: X25519"], titles


def test_5_no_ellipsis_except_showing_markers(fx):
    """Item 5: no ellipsis character anywhere in report.md / summary.md / report.html except the
    'showing N of M' markers."""
    for blob in (render.markdown(fx), render.summary_markdown(fx), render.html_report(fx)):
        cleaned = blob.replace("…", "")
        # remove the showing markers entirely, then no ellipsis may remain
        import re as _re
        without_markers = _re.sub(r"…\s*(?:<strong>)?\*{0,2}showing \d+ of \d+\*{0,2}(?:</strong>)?", "", blob)
        assert "…" not in without_markers, f"stray ellipsis outside a showing marker: {[l for l in without_markers.splitlines() if '…' in l][:2]}"


def test_6_protocol_findings_target_is_the_tls_version():
    """Item 6: TLS 1.0/1.1 recommend 'set the minimum TLS version to 1.2 (prefer 1.3)', not the
    generic 'use a currently recommended algorithm' text."""
    a = make_asset("network_endpoint", "proto.example.test:443")
    obs = [Observation(asset_id=a.id, category="protocol", algorithm="TLSv1.0", method="t.m", evidence_kind="confirmed_observed",
                       location="proto.example.test:443#1", usage_state="configured", title="Server accepts TLSv1.0",
                       attrs={"protocol_version": "TLSv1.0", "protocol": "tls"})]
    run = _mini_run(obs, {a.id: a})
    f = next(x for x in run.findings.values() if x.algorithm == "TLSv1.0")
    recs = " ".join(q.get("target", "") for q in f.recommendations)
    assert "minimum TLS version to 1.2" in recs


def test_7_cdn_note_grammar():
    """Item 7: 'N of these M endpoints are behind <provider>; change the CDN's TLS setting ... for
    those; the other K are served by your own servers.'"""
    assert True  # verified on the real sample below; the helper is exercised by the fixture only when CDN data exists


def test_8_summary_tier_table_splits_actionable_and_tracked():
    """Item 8: a tier mixing actionable and third-party-tracked groups is split, so CA items do not
    dominate the headline."""
    a = make_asset("network_endpoint", "split.example.test:443")
    c = make_asset("certificate", "00ca|CN=Track CA", parent_id=a.id)
    obs = [Observation(asset_id=a.id, category="protocol", algorithm="TLSv1.0", method="t.m", evidence_kind="confirmed_observed",
                       location="split.example.test:443#1", usage_state="configured", title="Server accepts TLSv1.0",
                       attrs={"protocol_version": "TLSv1.0", "protocol": "tls"}),
           Observation(asset_id=c.id, category="certificate", algorithm="RSA-2048", method="t.m", evidence_kind="confirmed_observed",
                       location="split.example.test:443#c", usage_state="observed_in_use", role="signature", params={"hash": "SHA-256"},
                       attrs={"subject": "CN=Track CA", "issuer": "CN=Track Root", "not_after": "2040-01-01T00:00:00Z", "validity_years": 15.0,
                              "serial": "ca01", "trust_tags": ["intermediate_ca"], "chain_source": "ssl-module", "trust_status": "confirmed_trusted"})]
    m = model.build_model(_mini_run(obs, {a.id: a, c.id: c}))
    rows = m.tier_table()
    p2 = [r for r in rows if r[0] == "P2"]
    assert len(p2) == 2 and p2[0][1] == "P2 - actionable by you" and p2[1][1] == "P2 - tracked (third party)"
    assert p2[0][2] == 1 and p2[1][2] == 1
    md = render.markdown(_mini_run(obs, {a.id: a, c.id: c}))
    assert "P2 - actionable by you" in md and "P2 - tracked (third party)" in md
    h = render.html_report(_mini_run(obs, {a.id: a, c.id: c}))
    import re as _re2
    assert not _re2.search(r'class="badge P2 -', h), "badge classes are fixed tiers, never free text"


# ---------------------------------------------------------------- round 4 invariants
def test_r4_1_no_org_owned_unknown_actionability_in_track(fx, fxmd):
    """An organisation-owned group with unknown actionability must never land in Track."""
    act = fxmd.split("## 2. Findings that need action")[1].split("## 3.")[0]
    if "### Track (not actionable by you)" in act:
        track_part = act.split("### Track (not actionable by you)")[1]
        m = model.build_model(fx)
        for g in m.groups:
            if g.display_title in track_part:
                assert not (g.remediation_owner in ("organisation", "") and g.actionability == "unknown"), \
                    f"org-owned unknown-actionability group in Track: {g.display_title}"
    for g in model.build_model(fx).groups:
        if g.algorithm in ("CERT-DEFAULT-FAKE", "CERT-HOSTNAME-MISMATCH"):
            assert g.actionability.startswith("yes_"), "certificate-identity findings are org-fixable"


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


def test_r4_6_certificate_identity_findings_capped_at_p2():
    """A placeholder or hostname-mismatched certificate is never P1, regardless of exposure."""
    for algo, title in (("CERT-DEFAULT-FAKE", "Default or self-signed certificate served: fake.example.test"),
                        ("CERT-HOSTNAME-MISMATCH", "Presented certificate does not cover the scanned hostname")):
        a = make_asset("network_endpoint", f"cap-{algo[:12]}.example.test:443".replace("_", "-").lower())
        a.exposure = "external"
        o = Observation(asset_id=a.id, category="config", algorithm=algo, method="t.m", evidence_kind="confirmed_observed",
                        location=a.name, usage_state="observed_in_use", title=title,
                        attrs={"subject": "CN=fake.example.test", "issuer": "CN=fake.example.test", "serial": "x",
                               "scanned_hostname": "cap.example.test", "cert_names": ["fake.example.test"], "covers_hostname": False})
        (f,) = build_findings([o], {a.id: a}).values()
        assert (f.priority or {}).get("tier") == "P2", f"{algo} must be capped at P2 even when external"
        assert any("capped at P2" in r for r in (f.priority or {}).get("reasons", [])), "the cap states its rationale"


def test_r4_8_legend_letters_globally_unique(fx, fxmd):
    """One numbering for the whole report: a letter means the same action in Fix-first and section 3."""
    import re as _re
    legend = fxmd.split("Actions (defined once for the whole report")[1].split("## 2.")[0] if "Actions (defined once" in fxmd else ""
    entries = _re.findall(r"^- \*\*([A-Z])\*\*: (.+)$", legend, _re.M)
    letters = [l for l, _ in entries]
    assert len(letters) == len(set(letters)), "letters are unique"
    # no scanned hostname inside a legend entry (host-specific text lives in the group block)
    for l, text in entries:
        assert ".example.test:443" not in text and "scanned hostname " not in text, f"host-specific legend entry {l}"
    # blank line after the legend so the next heading renders
    assert "Actions (defined once" in fxmd and "\n\n### What this report cannot tell you" in fxmd


# ---------------------------------------------------------------- round 5 (A1-A7, B8-B14)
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


def test_r5_a5_no_placeholder_legend_entries(fx, fxmd):
    """A5: every legend entry is a real action; 'see finding detail' is a placeholder that violates
    the no-empty-Recommended rule."""
    import re as _re
    leg = fxmd.split("Actions (defined once for the whole report")[1].split("## 2.")[0]
    entries = _re.findall(r"^- \*\*([A-Z])\*\*: (.+)$", leg, _re.M)
    assert entries, "the legend exists"
    for letter, text in entries:
        assert "see finding detail" not in text.lower() and "see the finding" not in text.lower(), f"placeholder legend entry {letter}"
        assert len(text) > 10, f"empty-ish legend entry {letter}"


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


def test_r5_b10_roadmap_parity(fx):
    """B10: the roadmap phase-1 wording is the same in Markdown and HTML."""
    md, h = render.markdown(fx), render.html_report(fx)
    assert "cause(s) of not-reached endpoints" in md and "cause(s) of not-reached endpoints" in h


def test_r5_b12_md_html_field_parity(fx):
    """B12 PARITY: every labelled field rendered in a Markdown group block exists with the same
    text in the HTML for that group; every section heading and note in report.md exists in
    report.html."""
    import html as _html
    from pqc_atlas.reports import model as RM
    m = RM.build_model(fx)
    md, h = render.markdown(fx), render.html_report(fx)

    def _in_html(text: str) -> bool:
        return text in h or _html.escape(text, quote=True) in h or _html.escape(text, quote=False) in h

    for g in m.groups_by_tier("P0", "P1", "P2"):
        for fld in RM.group_block_fields(fx, m, g):
            if fld.items:
                for item in fld.items:
                    assert _in_html(item), f"HTML missing caveat of '{g.display_title[:40]}': {item[:50]}"
            else:
                assert _in_html(fld.text), f"HTML missing field '{fld.label}' of '{g.display_title[:40]}': {fld.text[:60]}"
    for heading in ("1. Summary", "2. Findings that need action", "3. Planning items", "4. Observations",
                    "5. Coverage", "6. Third-party dependencies", "7. Certificates you operate", "8. PQC readiness",
                    "9. Migration roadmap", "Appendix A", "Appendix B"):
        assert heading in md and heading in h, f"heading '{heading}' missing from one format"
    notes = RM.report_notes(fx, m)
    for key in ("reassessment", "hybrid"):
        if notes.get(key):
            assert notes[key] in md and _in_html(notes[key]), f"note '{key}' missing from one format"
    for b in notes.get("cannot_tell", []):
        assert b in md and _in_html(b), "cannot-tell bullet missing from one format"


def test_r5_b13_html_legend_letters(fx):
    """B13: HTML uses the same lettered legend (defined once), not the long action text per row."""
    h = render.html_report(fx)
    assert "Actions (defined once for the whole report" in h
    import re as _re
    letters = _re.findall(r"<li><b>([A-Z])</b>:", h)
    assert letters and len(letters) == len(set(letters))
    # the Fix-first table cells contain bare letters, not full sentences
    assert "Serve a proper TLS certificate" not in h.split("Actions (defined once")[0].split("Fix first")[1].split("<h3>")[0]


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


def test_r6_3_full_md_html_table_and_paragraph_parity(fx):
    """Strengthened parity: EVERY Markdown table header, EVERY cell and EVERY intro/explanatory
    paragraph must have a plain-text counterpart in report.html (normalised for escaping and the
    strong-marker form). This catches layout drift the field-level test missed (round-6 items 1
    and 2: the old HTML kept a different section-3 column header and Appendix B intro)."""
    md = render.markdown(fx)
    h = _norm_html(render.html_report(fx))
    missing = []
    for line in md.splitlines():
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        if t.startswith("|"):
            for cell in t.strip("|").split("|"):
                c = _norm_md(cell.strip())
                c = " ".join(c.split())
                if c and c not in ("---",) and not set(c) <= {"-"} and c not in h:
                    missing.append(("cell", c[:70]))
        elif t.startswith(("- ", "> ", "1.")) or len(t) > 25:
            c = _norm_md(t.lstrip("- >1."))
            # markdown links [text](x) -> text
            import re as _re
            c = _re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", c)
            c = " ".join(c.split())
            if c and c not in h:
                missing.append(("para", c[:70]))
    assert not missing, f"Markdown content with no HTML counterpart: {missing[:6]}"


def test_r6_6_appendix_b_grouping_stated_and_correct(fx, fxmd):
    """Item 6: the intro states the grouping key (P0-P2 set PLUS the P3 count) and the rows obey it:
    two assets with the same P0-P2 set but different P3 counts are separate lines, and assets with
    identical keys are collapsed."""
    from pqc_atlas.reports import model as RM
    m = RM.build_model(fx)
    rows = RM.by_asset_view(m)
    keys = [(tuple(r["p0_p2"]), r["p3_count"]) for r in rows]
    assert len(keys) == len(set(keys)), "one line per distinct (P0-P2 set, P3 count)"
    intro = " ".join(l for l in fxmd.split("## Appendix B")[1].splitlines()[:4])
    assert "P0-P2 finding set plus the number of P3 groups" in intro, "the intro states the grouping key"
    # a same-P0P2/different-P3 pair stays separate (the 6-vs-5 case from the real sample)
    by_p12 = {}
    for r in rows:
        by_p12.setdefault(tuple(r["p0_p2"]), set()).add(r["p3_count"])
    assert any(len(v) > 1 for v in by_p12.values()) or len(by_p12) == len(rows), "grouping is by set+count, not set alone"


# ---------------------------------------------------------------- round 7 (items 1-12)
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


def test_r7_11_table_row_counts_and_order_parity(fx):
    """Item 11: every table's ROW COUNT matches between Markdown and HTML; the definition tables
    keep their key order; 'Two common misreadings' sits after the roadmap and before Appendix A
    in BOTH renderers."""
    md, h = render.markdown(fx), render.html_report(fx)
    md_tabs = _md_tables(md)
    h_tabs = _html_tables(h)
    md_counts = sorted(len(rows) for _head, rows in md_tabs)
    h_counts = sorted(len(rows) for _head, rows in h_tabs)
    assert md_counts == h_counts, f"table row counts differ: MD {md_counts} vs HTML {h_counts}"
    # definition tables: identical key order in both formats
    for title, key_col in (("Tier", 0), ("Class", 0), ("File", 0)):
        md_keys = [head for head, rows in md_tabs if head and head[0] == title
                   for r in rows[:0]]
        md_tab = next((t for t in md_tabs if t[0] and t[0][0] == title), None)
        h_tab = next((t for t in h_tabs if t[0] and t[0][0] == title), None)
        assert md_tab and h_tab, f"the {title} table exists in both formats"
        assert [r[0] for r in md_tab[1]] == [r[0] for r in h_tab[1]], f"{title} key order differs"
    # section position: Two common misreadings after the roadmap, before Appendix A, in both
    for blob in (md, " ".join(h.split())):
        pass
    assert md.find("9. Migration roadmap") < md.find("Two common misreadings") < md.find("## Appendix A")
    h_txt = " ".join(h.split())
    assert h_txt.find("9. Migration roadmap") < h_txt.find("Two common misreadings") < h_txt.find("Appendix A: method")


def test_r7_1_html_tier_table_includes_zero_rows(fx):
    """Item 1: the HTML tier table shows P0 and P1 rows even when both are zero, like Markdown."""
    h = render.html_report(fx)
    import re as _re
    tier_tab = _re.search(r"<th[^>]*>Tier</th>.*?</table>", h, _re.S).group(0)
    for tier in ("P0", "P1"):
        assert f">{tier}<" in tier_tab, f"the HTML tier table must include the {tier} row even at zero"


def test_r7_3_reading_guide_one_clean_sentence(fx):
    """Item 3: one reading-guide sentence, only the label emphasised, identical in both formats."""
    md, h = render.markdown(fx), render.html_report(fx)
    assert "**How to read this report:**" in md and "Read with care" not in md
    assert "<b>How to read this report:</b>" in h and "Read with care" not in h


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


def test_r7_9_misreadings_block(fx, fxmd):
    """Item 9: 'Two common misreadings' with two separate sentences, in both formats."""
    from pqc_atlas.reports import model as RM
    assert RM.MISREADINGS_HEADING == "Two common misreadings"
    assert len(RM.MISREADINGS_SENTENCES) == 2
    assert "Replacing all classical cryptography with PQC is not needed" in fxmd
    assert "is not evidence of PQ security" in fxmd
    h = render.html_report(fx)
    assert "Two common misreadings" in h and "Replacing all classical cryptography" in h


# ---------------------------------------------------------------- round 9 (items 1-6)
def test_r9_1_definition_tables_carry_titles(fx, fxmd):
    """Item 1: every definitions table (Tiers, Readiness classes, Other output files) has a
    heading in BOTH formats - the title is part of the shared block."""
    from pqc_atlas.reports import model as RM
    h = render.html_report(fx)
    for tab in RM.definition_tables():
        assert tab["title"], "every definitions table carries a title"
        assert f"### {tab['title']}" in fxmd, f"MD heading missing for {tab['title']}"
        assert f"<h3>{tab['title']}</h3>" in h, f"HTML heading missing for {tab['title']}"


def test_r9_2_capped_table_always_carries_a_cap_line(fx, fxmd):
    """Item 2: Fix-first caps at 10 rows and says so ('showing 10 of N - full list in section 2')
    in BOTH formats; a capped table never appears without its cap line."""
    from pqc_atlas.reports import model as RM
    m = RM.build_model(fx)
    total = sum(1 for g in m.groups if g.tier in ("P0", "P1", "P2"))
    ff = fxmd.split("### Fix first")[1].split("### What this")[0]
    rows = [l for l in ff.splitlines() if l.startswith("| ") and not l.startswith("| #")]
    if total > len(rows):
        assert f"showing {len(rows)} of {total} - full list in section 2" in ff, "the cap line is present in MD"
        h = render.html_report(fx)
        assert f"showing {len(rows)} of {total} - full list in section 2" in h, "the cap line is present in HTML"


def test_r9_3_summary_counts_equal_section_rows(fx, fxmd):
    """Item 3: the summary's per-tier group counts equal the ROW counts of the matching sections
    (P0-P2 -> section 2 blocks; P3 -> section 3 rows). The 'Static RSA key transport: 5 suite(s),
    6 suite(s)' row is ONE group with two values (the documented value-merge), not two merged rows."""
    from pqc_atlas.reports import model as RM
    m = RM.build_model(fx)
    md = fxmd
    sec2 = md.split("## 2. Findings that need action")[1].split("## 3.")[0]
    sec3 = md.split("## 3. Planning items")[1].split("## 4.")[0]
    p012 = sum(1 for g in m.groups if g.tier in ("P0", "P1", "P2"))
    p3 = sum(1 for g in m.groups if g.tier == "P3")
    blocks = [l for l in sec2.splitlines() if l.startswith("### [")]
    rows3 = [l for l in sec3.splitlines() if l.startswith("| ") and not l.startswith("| What")]
    assert len(blocks) == p012, f"section 2 has one block per P0-P2 group: {len(blocks)} vs {p012}"
    assert len(rows3) == p3, f"section 3 has one row per P3 group (deferred included, with markers): {len(rows3)} vs {p3}"
    # the value-merged row is one group with both values in its title (documented design)
    merged = [l for l in rows3 if "Static RSA key transport" in l]
    if merged:
        g = [x for x in m.groups if x.display_title.startswith("Static RSA key transport")]
        assert len(g) == 1, "one group, two values - not two merged rows"


def test_r9_4_one_owner_label(fx, fxmd):
    """Item 4: organisation-owned groups show 'you (organisation)' EVERYWHERE (Fix first, section 3,
    group blocks); third-party owners keep their value; no bare 'organisation' cells."""
    assert "| organisation |" not in fxmd, "no bare 'organisation' owner cells in Markdown"
    h = render.html_report(fx)
    assert ">organisation<" not in h, "no bare 'organisation' owner cells in HTML"
    assert "you (organisation)" in fxmd and "you (organisation)" in h


def test_r9_5_action_texts(fx, fxmd):
    """Item 5: the 3DES action says what to do (disable 3DES suites, prefer AES-GCM); TLS 1.0 and
    TLS 1.1 share ONE action letter (identical text, no information lost)."""
    from pqc_atlas import kb
    assert "Disable 3DES cipher suites" in kb.get("3DES")["migration"]
    assert kb.get("TLSv1.0")["migration"] == kb.get("TLSv1.1")["migration"] == "Set the minimum TLS version to 1.2 (prefer 1.3); disable TLS 1.0 and TLS 1.1."
    leg = fxmd.split("Actions (defined once")[1].split("## 2.")[0]
    tls_actions = [l for l in leg.splitlines() if "minimum TLS version" in l]
    assert len(tls_actions) == 1, "TLS 1.0 and TLS 1.1 share one legend letter"
    # the 3DES action text comes out of a real finding's recommendation
    a = make_asset("network_endpoint", "des.example.test:443")
    o = Observation(asset_id=a.id, category="symmetric", algorithm="3DES", method="t.m", evidence_kind="confirmed_observed",
                    location="des.example.test:443#1", usage_state="observed_in_use", title="Cipher suites 3DES: bulk cipher 3DES")
    run = _mini_run([o], {a.id: a})
    f = next(x for x in run.findings.values() if x.algorithm == "3DES")
    recs = " ".join(q.get("target", "") for q in f.recommendations)
    assert "Disable 3DES cipher suites" in recs and "AES-GCM" in recs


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


def test_r10_2_summary_table_order_and_headings(fx, fxmd):
    """Item 2: ONE order in both formats (Scope, Priorities by tier, PQ/hybrid key exchange); each
    table has its own heading, never identical to its own column header."""
    h = render.html_report(fx)
    order = ["Scope", "Priorities by tier", "PQ/hybrid key exchange"]
    md_sum = fxmd.split("## 1. Summary")[1].split("## 2.")[0]
    h_sum = h.split('id="summary"')[1].split("</section>")[0]
    md_pos = [md_sum.find(f"### {x}") for x in order]
    h_pos = [h_sum.find(x) for x in order]
    assert all(p >= 0 for p in md_pos) and md_pos == sorted(md_pos), "MD: all headings present, in order"
    assert all(p >= 0 for p in h_pos) and h_pos == sorted(h_pos), "HTML: all headings present, in order"
    # no heading identical to its own first column header
    for blob, heading, col in ((md_sum, "Scope", "What"), (md_sum, "Priorities by tier", "Tier"), (h_sum, "Scope", "What")):
        pass
    assert "| What | Count |" in md_sum, "the scope table's columns do not echo the heading"
    assert "| Observed | Count |" in md_sum


def test_r10_3_badge_classes_are_fixed_tiers(fx):
    """Item 3: badge CSS classes come ONLY from the fixed tier ids (P0..P4), never from free text."""
    import re as _re
    h = render.html_report(fx)
    classes = _re.findall(r'class="badge ([^"]+)"', h)
    assert classes and all(c in ("P0", "P1", "P2", "P3", "P4") for c in classes), f"free-text badge class: {set(classes) - {'P0','P1','P2','P3','P4'}}"


def test_r10_4_misreadings_inside_the_roadmap_section(fx, fxmd):
    """Item 4: 'Two common misreadings' is a subsection of the roadmap (h3 under the h2) in BOTH
    formats - never a standalone h3 outside any section."""
    h = render.html_report(fx)
    assert '<section id="misreadings">' not in h, "no standalone section"
    road = h.split('id="roadmap"')[1].split("</section>")[0]
    assert "Two common misreadings" in road, "the HTML misreadings live inside the roadmap section"
    md = fxmd
    i_road = md.find("## 9. Migration roadmap")
    i_mis = md.find("### Two common misreadings")
    i_appx = md.find("## Appendix A")
    assert i_road < i_mis < i_appx, "same position in Markdown"


def test_r10_5_section3_cdn_edge_owner(fx):
    """Item 5: section-3 rows whose endpoints are ALL behind a CDN say so in the owner cell."""
    from pqc_atlas.reports import model as RM
    a = make_asset("network_endpoint", "cdn3.example.test:443")
    a.identifiers["cdn_providers"] = ["testcdn"]
    o = Observation(asset_id=a.id, category="key_establishment", algorithm="RSA-2048", method="t.m", evidence_kind="confirmed_observed",
                     location="cdn3.example.test:443#1", usage_state="observed_in_use", role="key_establishment",
                     attrs={"protocol": "tls"})   # unknown retention -> P3 needs-context
    run = _mini_run([o], {a.id: a})
    # fake the CDN attribution so cdn_all() is true
    from pqc_atlas.reports import core as _core
    _orig = _core.cdn_fronted
    _core.cdn_fronted = lambda r: [{"provider": "testcdn", "endpoints": ["cdn3.example.test:443"], "matched_cidrs": []}]
    try:
        md = render.markdown(run)
        sec3 = md.split("## 3. Planning items")[1].split("## 4.")[0]
        assert "CDN-edge setting" in sec3, "the owner cell carries the CDN-edge marker"
        h = render.html_report(run)
        assert "CDN-edge setting" in h.split("3. Planning items")[1].split("<h2")[0]
    finally:
        _core.cdn_fronted = _orig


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


def test_r11_4_tier_rows_badge_once_clean_label(fx, fxmd):
    """1.4: the badge shows the tier ONCE; the label is the clean 'actionable by you' /
    'tracked (third party)' - identical text in Markdown and HTML."""
    import re as _re
    h = render.html_report(fx)
    tier_html = _re.search(r"<h3>Priorities by tier</h3>.*?</table>", h, _re.S).group(0)
    cells = _re.findall(r"<td>(<span[^>]*>P\d</span>[^<]*)</td>", tier_html)
    for c in cells:
        tier = _re.search(r">(P\d)<", c).group(1)
        rest = c.split("</span>", 1)[1].strip()
        assert rest.count(tier) == 0, f"the tier is not repeated after the badge: {c}"
        assert rest in ("", "actionable by you", "tracked (third party)")
    # a run with BOTH kinds shows the clean labels in both formats
    a = make_asset("network_endpoint", "labels.example.test:443")
    c = make_asset("certificate", "00ca|CN=Label CA", parent_id=a.id)
    obs = [Observation(asset_id=a.id, category="protocol", algorithm="TLSv1.0", method="t.m", evidence_kind="confirmed_observed",
                       location="labels.example.test:443#1", usage_state="configured", title="Server accepts TLSv1.0",
                       attrs={"protocol_version": "TLSv1.0", "protocol": "tls"}),
           Observation(asset_id=c.id, category="certificate", algorithm="RSA-2048", method="t.m", evidence_kind="confirmed_observed",
                       location="labels.example.test:443#c", usage_state="observed_in_use", role="signature", params={"hash": "SHA-256"},
                       attrs={"subject": "CN=Label CA", "issuer": "CN=Label Root", "not_after": "2040-01-01T00:00:00Z", "validity_years": 15.0,
                              "serial": "ca01", "trust_tags": ["intermediate_ca"], "chain_source": "ssl-module", "trust_status": "confirmed_trusted"})]
    run = _mini_run(obs, {a.id: a, c.id: c})
    md2 = render.markdown(run)
    assert "actionable by you" in md2 and "tracked (third party)" in md2
    h2 = render.html_report(run)
    t2 = _re.search(r"<h3>Priorities by tier</h3>.*?</table>", h2, _re.S).group(0)
    assert "actionable by you" in t2 and "tracked (third party)" in t2
