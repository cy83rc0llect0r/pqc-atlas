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
             "## 6. Third-party dependencies", "## 7. PQC readiness", "## 8. Migration roadmap",
             "## Appendix A"]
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
    # 428 findings collapse into 6 distinct facts; the shared CA is ONE group with 40 occurrences
    assert len(fx.findings) == 428 and len(fxmodel.groups) == 6
    ca = [g for g in fxmodel.groups if "intermediate" in g.title]
    assert len(ca) == 1 and len(ca[0].occurrences) == 40 and len(ca[0].affected) == 40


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
