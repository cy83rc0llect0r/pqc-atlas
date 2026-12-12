"""Root-cause consolidation in the report model (round 7): one cause = one finding, CDN-aware
'where to fix', deduplicated evidence, unified endpoint counts, and the print CSS size floor.
Synthetic example.test / example.com data only."""
import re
from collections import Counter

import pytest

import reportfixture
from pqc_atlas.reports import model, render
from pqc_atlas.reports.model import Group, Occurrence


@pytest.fixture(scope="module")
def fx():
    return reportfixture.build_report_fixture()


@pytest.fixture(scope="module")
def fxmodel(fx):
    return model.build_model(fx)


def _g(key, algo, eps, tier="P1", **kw):
    g = Group(key=key, tier=tier, title=kw.pop("title", "t"), track="classical_hygiene", algorithm=algo, purpose="authentication",
              category="certificate", why=[], recommendation="", remediation_owner="", actionability="yes_config_change",
              needs_context=False, **kw)
    g.occurrences = [Occurrence(asset_id=f"id-{e}", asset_name=e, location="", tier=tier, evidence="confirmed_observed") for e in eps]
    return g


# -- A2: TLS 1.0 and 1.1 are ONE finding
def test_tls10_and_tls11_are_one_card(fx, fxmodel):
    titles = [g.title for g in fxmodel.groups if g.rule == "tls10-tls11"]
    assert len(titles) == 1 and titles[0].startswith("Deprecated TLS versions accepted")
    cards = model.build_cards(fxmodel)
    tls = [c for c in cards if c.rule == "tls10-tls11"]
    assert len(tls) == 1
    assert len(tls[0].remediation) == 1 and "1.2" in tls[0].remediation[0]
    tops = [c.short_action for c in render._top_actions(cards, 20)]
    assert sum("TLS 1.0" in t for t in tops) <= 1


# -- A5: evidence is deduplicated and counted
def test_evidence_lines_are_unique_and_counted(fxmodel):
    for c in model.build_cards(fxmodel):
        assert len(c.evidence) == len(set(c.evidence)), c.id
    tls = next(c for c in model.build_cards(fxmodel) if c.rule == "tls10-tls11")
    assert any(re.search(r"accepted \(\d+ endpoints\)", x) for x in tls.evidence)


# -- A1: CDN-aware where-to-fix
def test_cdn_split_names_provider_and_origin():
    run = reportfixture.build_report_fixture()
    g0 = next(g for g in model.build_model(run).groups if g.rule == "tls10-tls11")
    for a in run.assets.values():
        if a.name in g0.affected[:10]:                       # 10 of the 70 TLS 1.0/1.1 endpoints sit behind the CDN
            a.identifiers["cdn_providers"] = ["testcdn"]
            a.identifiers["cdn_matches"] = ["testcdn:203.0.113.0/24"]
    tls = next(c for c in model.build_cards(model.build_model(run)) if c.rule == "tls10-tls11")
    txt = " ".join(tls.where_to_fix)
    assert "testcdn" in txt and "not" in txt and "separate server changes" in txt
    assert "not attributed to a CDN" in txt          # the endpoints outside the CDN range stay a server change


def test_known_cdn_setting_is_named_only_for_documented_provider():
    assert "Minimum TLS Version" in model.CDN_TLS_MIN_SETTING["cloudflare"]
    assert "arvancloud" not in model.CDN_TLS_MIN_SETTING        # never document an unverified setting


# -- A3: placeholder certificate absorbs the hostname mismatch (no endpoint in two cards)
def test_placeholder_absorbs_hostname_mismatch():
    fake = _g(("certfake", "P1", "i", "s"), "CERT-DEFAULT-FAKE", ["a.example.com:443", "b.example.com:443"])
    mism = _g(("certmismatch", "P1", "1", "s"), "CERT-HOSTNAME-MISMATCH", ["a.example.com:443", "b.example.com:443", "c.example.com:443"])
    out = model._absorb_mismatch_into_placeholder([fake, mism])
    left = [g for g in out if g.key[0] == "certmismatch"]
    assert [o.asset_name for o in left[0].occurrences] == ["c.example.com:443"]
    assert any("same cause" in l for l in fake.limitations)
    full = _g(("certmismatch", "P1", "2", "s"), "CERT-HOSTNAME-MISMATCH", ["a.example.com:443"])
    assert not [g for g in model._absorb_mismatch_into_placeholder([fake, full]) if g.key[0] == "certmismatch"]


# -- A6: the superseded draft hybrid group is not a finding where the final group is present
def test_draft_hybrid_group_dropped_only_where_final_group_exists():
    final = _g(("finding", "P4", "k", "X25519MLKEM768"), "X25519MLKEM768", ["a.example.com:443"], tier="P4")
    draft = _g(("finding", "P3", "k", "X25519Kyber768Draft00"), "X25519Kyber768Draft00",
               ["a.example.com:443", "b.example.com:443"], tier="P3")
    out = model._drop_superseded_draft_kex([final, draft])
    kept = [g for g in out if g.algorithm == "X25519Kyber768Draft00"]
    assert [o.asset_name for o in kept[0].occurrences] == ["b.example.com:443"]     # no final group on b: finding stays
    assert any("pre-standard" in l for l in final.limitations)
    only_a = _g(("finding", "P3", "k", "X25519Kyber768Draft00"), "X25519Kyber768Draft00", ["a.example.com:443"], tier="P3")
    assert not [g for g in model._drop_superseded_draft_kex([final, only_a]) if g.algorithm == "X25519Kyber768Draft00"]


# -- A7: human titles, no raw engine titles, no rule ids
def test_titles_are_plain_language(fxmodel):
    for c in model.build_cards(fxmodel):
        assert not re.search(r"\b[a-z0-9]+(-[a-z0-9]+){2,}\b", c.title) or "example" in c.title, c.title
        assert "bulk cipher" not in c.title and "Server accepts" not in c.title


def test_sha1_certificate_remediation_is_a_reissue():
    assert "Reissue the certificate" in model.RULE_REMEDIATION["sha1-md5-certificate-signature"][0]


# -- A8: other-operator certificates: precondition shown on every card that touches those endpoints
def test_before_change_precondition_text():
    m = type("M", (), {})()
    m.mismatched_endpoints = {"a.example.com:443"}
    g = _g(("finding", "P1", "x", "y"), "3DES", ["a.example.com:443", "b.example.com:443"])
    hint = model._mismatch_hint_text(m, g)
    assert "1 of these 2 endpoints" in hint and "authorised" in hint and "group block" not in hint


# -- A9/A10: one definition of the endpoint counts
def test_endpoint_counts_do_not_double_count_parent_hosts(fx):
    cc = model.coverage_counts(fx)
    endpoints = [a for a in fx.assets.values() if a.type == "network_endpoint"]
    assert cc["probed"] == len(endpoints)
    assert cc["assessed"] + cc["partial"] + cc["not_reached"] == cc["probed"]
    html = render.html_report(fx)
    assert f"<b>{cc['probed']}</b><span>endpoints probed</span>" in html


# -- B: print layout
def test_print_css_keeps_headings_with_body_and_floors_font_sizes(fx):
    html = render.html_report(fx)
    css = html.split("<style>", 1)[1].split("</style>", 1)[0]
    pr = css.split("@media print{", 1)[1]
    assert "page-break-after:always" not in pr.split(".card h3{", 1)[1].split("}", 1)[0]
    assert re.search(r"\.card\{[^}]*break-inside:auto", pr)                      # cards may split: no big blank gaps
    for sel in (".card .kv{font-size:", ".card .eps,.card .refs,.muted,.stats span{font-size:"):
        v = float(re.search(re.escape(sel) + r"([\d.]+)pt", pr).group(1))
        assert v >= 11
    assert float(re.search(r"table\{font-size:([\d.]+)pt", pr).group(1)) >= 10
    h3 = re.search(r'<article class="card"[^>]*><h3>', html)
    assert h3, "badge, id and title live INSIDE the heading so the heading keeps with the body"


def test_executive_summary_is_capped_at_three_limitations(fxmodel):
    assert len(render._cannot_tell(fxmodel, 3)) <= 4          # three items + one pointer line


def test_appendix_c_is_compact(fxmodel):
    for endpoints, findings, p3 in render._asset_index_rows(fxmodel):
        assert endpoints.count(",") <= 4 and ": ;" not in findings and findings


def test_blind_spot_heading_omitted_when_none(fx):
    import copy
    r = copy.copy(fx)
    r.blind_spots = []
    assert "Permanent blind spots" not in render.html_report(r)
    assert "Permanent blind spots" not in render.markdown(r)
