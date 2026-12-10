"""Renderers for report.md, summary.md and report.html.

All three are dumb views of ONE ReportModel (reports/model.py), so a number can never disagree
between sections or formats. Plain Markdown that renders on GitHub; one self-contained offline
HTML file with inline CSS/vanilla JS; no external requests; every scan-derived value escaped.
"""
from __future__ import annotations

import html
import json

from .. import TOOL_NAME, __version__
from ..run import RunResult
from . import core, model
from .model import SEP
from .model import TIER_ORDER, ReportModel, build_model

# ------------------------------------------------------------------ text helpers


TYPE_LABELS = {"network_endpoint": "endpoints", "subdomain": "subdomains", "host": "hosts", "certificate": "certificates",
               "ssh_key": "SSH keys", "k8s_cluster": "clusters", "repository": "repositories", "domain": "domains"}


def _clip(text, limit: int = 90) -> str:
    """Shorten at a WORD boundary with an ellipsis - never mid-word. Full text stays in the exports."""
    t = " ".join(str(text or "").split())
    if len(t) <= limit:
        return t
    cut = t[:limit].rsplit(" ", 1)[0].rstrip(" ,;:-")
    return (cut or t[:limit]) + "…"


def _capped(items: list, limit: int, where: str, md: bool = True) -> str:
    """A capped list with an honest 'showing k of N' marker. md=True renders the marker in
    Markdown bold; md=False renders it as HTML (no raw '**' may leak into the HTML report)."""
    if len(items) <= limit:
        return ", ".join(items) if items else "none"
    marker = f"showing {limit} of {len(items)}"
    marked = f"**{marker}**" if md else f"<strong>{marker}</strong>"
    return ", ".join(items[:limit]) + f" … {marked}; full list in {where}"


def _c(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def _table(head: list[str], rows: list[list]) -> str:
    if not rows:
        return "_none_\n"
    return ("| " + " | ".join(head) + " |\n|" + "|".join("---" for _ in head) + "|\n"
            + "\n".join("| " + " | ".join(_c(x) for x in r) + " |" for r in rows) + "\n")


def _md_cell(v) -> str:
    """No raw JSON/dicts in any cell: render mappings as readable 'k: v' pairs."""
    if isinstance(v, dict):
        return _c(", ".join(f"{k}: {n}" for k, n in sorted(v.items(), key=lambda x: str(x[0])) if n))
    return _c(v)


# ------------------------------------------------------------------ shared model views


def _action_legend(actions: list) -> tuple[dict, list]:
    """Each DISTINCT action text gets one letter; tables reference the letter, the legend below
    defines it once - the same long sentence is never repeated in every row."""
    legend: dict = {}
    for a in actions:
        if a and a not in legend:
            legend[a] = chr(ord("A") + len(legend))
    return legend, [f"- **{letter}**: {text}" for text, letter in legend.items()]


def _mismatch_hint(run, g, mismatch_eps: set) -> str:
    """Item 7: findings on an endpoint that presents a certificate for ANOTHER name may belong to a
    server the organisation does not operate - say so before anyone changes its configuration."""
    shared = mismatch_eps & set(g.affected)
    if not shared:
        return ""
    return (f"{len(shared)} of these endpoints present a certificate for another name; verify the DNS record and who operates "
            "this server before changing its configuration, and confirm you are authorised to scan it")


def _cdn_note(run, g) -> str:
    """For a classical finding whose affected endpoints sit behind a CDN: the TLS setting (e.g. the
    minimum TLS version) is changed in the CDN's configuration, not on the origin server."""
    cdn = core.cdn_fronted(run)
    hits = {}
    for row in cdn:
        shared = set(row["endpoints"]) & set(g.affected)
        if shared:
            hits[row["provider"]] = len(shared)
    if not hits:
        return ""
    total = len(g.affected)
    parts = [f"{n} of these {total} endpoints are behind {p}" for p, n in sorted(hits.items(), key=lambda x: -x[1])]
    own = total - sum(hits.values())
    return ("; ".join(parts) + "; change the CDN's TLS setting (minimum TLS version) for those"
            + (f"; the other {own} are served by your own servers" if own else "") + ". This is a CDN-edge setting, not an origin-server change")


READING_GUIDE_LABEL = "How to read this report"
READING_GUIDE = ("findings state what was observed, configured or declared - never inferred from "
                 "package installation. PQC-capable libraries, TLS 1.3 or AES-256 are not evidence of post-quantum security, "
                 "and no asset is labelled ready or quantum-safe. Coverage gaps are part of the result.")
SUMMARY_INTRO = ("What was checked, what matters, and what was not checked. Counts are per asset type; a finding group is one "
                 "distinct risk with the affected endpoints listed separately - occurrences are never counted as separate risks.")


SECTION2_INTRO = ("One block per DISTINCT finding group; the table under each lists example endpoints - worst occurrence "
                  "tier first, then distinct endpoints (alphabetical only within the same tier). Full per-occurrence detail "
                  "is in inventory.csv and run.json.")
SECTION3_INTRO = "Lower-severity and context-dependent items: one row per group, never per endpoint."
SECTION4_INTRO = ("Proof of what was checked: strong primitives, acceptable protocol versions, PQ/hybrid in use. "
                  "A hybrid key exchange does NOT make the certificate chain post-quantum - signatures are assessed separately.")
SECTION5_INTRO = ("Every endpoint that was not fully assessed appears here exactly ONCE, grouped by cause. "
                  "Raw error text is in coverage.csv; transient causes are worth a re-scan.")
SECTION6_INTRO = ("Facts owned by someone else: CDN edges and public CA certificates (roots and intermediates). "
                  "One row per DISTINCT fact; ownership changes the remediation plan, never the technical tier.")
APPENDIX_A_METHOD = ("This tool observes cryptography read-only (handshakes, files, manifests, exports); it changes nothing on any "
                     "target. Evidence levels: confirmed_observed, confirmed_configured, inferred, heuristic (may be a false "
                     "positive), declared (presence only). Weak evidence caps a finding at P3 pending verification.")
APPENDIX_A_FILES = ("Other output files: summary.md (one-page summary), report.html (same content, searchable), inventory.csv "
                    "(one row per finding occurrence; Appendix B's full per-asset detail), coverage.csv, findings.sarif, "
                    "cbom.cdx.json, findings.siem.jsonl, cmdb.csv, run.json (full machine-readable result).")
SECTION8_INTRO = ("One readiness class per top-level asset; not-ready reasons are grouped, not repeated per host. "
                  "No asset is ever labelled ready: 'uses_pqc'/'hybrid' require OBSERVED use.")


APPENDIX_B_INTRO = ("Each asset owner starts here: assets are grouped by their P0-P2 finding set plus the number of "
                    "P3 groups, and each line lists the shared P0-P2 findings and the P3 count; P4 observations are "
                    "in section 4. Full per-asset detail is in inventory.csv.")


def _example_occurrences(g, n: int = 5) -> list:
    """The most distinct/severe occurrences: worst tier first, then one per DISTINCT endpoint
    (and distinct certificate in aggregated groups) - never just the alphabetical first N."""
    picked: list = []
    seen: set = set()
    for o in sorted(g.occurrences, key=lambda o: (TIER_ORDER.get(o.tier, 9), o.asset_name)):
        k = (o.asset_name, o.detail) if o.detail else o.asset_name
        if k in seen:
            continue
        seen.add(k)
        picked.append(o)
        if len(picked) >= n:
            return picked
    for o in g.occurrences:
        if len(picked) >= n:
            break
        if o not in picked:
            picked.append(o)
    return picked


def _tier_rows(m: ReportModel) -> list[list]:
    return [[t, label, groups, eps] for t, label, groups, eps in m.tier_table() if groups or t in ("P0", "P1")]


def _fix_first(m: ReportModel, n: int = 10) -> list[Group]:
    return [g for g in m.groups if g.tier in ("P0", "P1", "P2")][:n]


def _cannot_tell(m: ReportModel) -> list[str]:
    run = m.run
    out = []
    not_reached = sum(v for k, v in m.counts["endpoint_coverage"].items() if k in ("inaccessible", "assessment_failed", "not_assessed"))
    if not_reached:
        out.append(f"{not_reached} endpoint(s) were not reached, so nothing can be said about their cryptography (see Coverage).")
    if m.counts["unknown_hndl_kex"]:
        out.append(f"{m.counts['unknown_hndl_kex']} key-establishment finding group(s) have unknown data retention/sensitivity, so their harvest-now-decrypt-later priority is deliberately not ranked; provide context to rank them.")
    cdn = core.cdn_fronted(run)
    if cdn:
        n = sum(len(r["endpoints"]) for r in cdn)
        out.append(f"results for {n} endpoint(s) describe the CDN edge, not the origin server behind it.")
    if m.mismatched_endpoints:
        out.append(f"{len(m.mismatched_endpoints)} endpoint(s) present a certificate for another name: verify the DNS record and who "
                   "operates those servers before changing their configuration, and confirm you are authorised to scan them.")
    if run.blind_spots:
        out.append(f"{len(run.blind_spots)} permanent blind spots apply to every scan (see Appendix A); they are not caused by this run.")
    return out


def _hndl_statement(m: ReportModel) -> str:
    ranked = [g for g in m.groups if "key_establishment" in g.purpose and any("HNDL" in w or "confidentiality" in w for w in g.why)]
    unknown = m.counts["unknown_hndl_kex"]
    if ranked:
        return (f"{len(ranked)} key-establishment group(s) carry an evidence-backed confidentiality-lifetime ranking. "
                + (f"{unknown} group(s) have unknown retention/sensitivity and are NOT ranked - record the data's retention period and sensitivity to rank them." if unknown else ""))
    if unknown:
        return (f"No confidentiality mechanism has an evidence-backed HNDL ranking in this run. {unknown} key-establishment group(s) have unknown "
                "retention/sensitivity, so they are not ranked; provide context (retention_years / sensitivity) to rank them. This is not a statement that no harvest-now-decrypt-later exposure exists.")
    return "No public-key confidentiality mechanism was observed, so harvest-now-decrypt-later does not apply to this run's findings."


def _readiness_blocks(run: RunResult) -> tuple[list[list], list[list]]:
    rd = core.readiness_by_asset(run)
    cls = [[k, v] for k, v in sorted(__import__("collections").Counter(r["readiness_class"] for r in rd).items())]
    blockers: dict[str, list[str]] = {}
    for r in rd:
        if r["readiness_class"] not in ("not_ready", "incomplete_evidence"):
            continue
        for why in r["reasons"]:
            blockers.setdefault(why, []).append(r["asset_name"])
    bl = [[k, len(v), sorted(set(v))] for k, v in sorted(blockers.items(), key=lambda x: -len(x[1]))]
    return cls, bl


# ------------------------------------------------------------------ markdown: report.md


def markdown(run: RunResult, bundle: dict | None = None, inventory_limit: int = 150) -> str:
    m = build_model(run)
    o: list[str] = []
    w = o.append
    profile = run.scope.get("policy_profile", "nist-ir-8547")
    w(f"# Post-Quantum Cryptography Readiness Report\n")
    w(f"Run `{run.run_id}` · scope `{run.scope_name}` · {run.started} → {run.finished} · {run.tool_version} · knowledge base {run.kb_version} · reference timeline profile: **{profile}**\n")
    w("Results depend on the scanning machine's DNS resolution and trust stores; a different vantage point can see different answers.\n")
    notes = model.report_notes(run, m)
    if notes.get("group"):
        w(notes["group"] + "\n")
    if notes.get("membership_changed"):
        w(notes["membership_changed"] + "\n")
    if notes.get("reassessment"):
        w(notes["reassessment"] + "\n")
    w(f"> **{READING_GUIDE_LABEL}:** {READING_GUIDE}\n")

    # ONE legend for the whole report: every distinct action gets a globally unique letter
    all_actions = [(g.recommendation or "see finding detail") + (" → " + g.recommendation_target if g.recommendation_target else "")
                   for g in m.groups if g.tier in ("P0", "P1", "P2", "P3")]
    action_legend, _legend_lines = _action_legend(all_actions)

    # 1. Summary
    w("## 1. Summary\n")
    w(SUMMARY_INTRO + "\n")
    ec = m.counts["endpoint_coverage"]
    assessed = ec.get("assessed", 0)
    partial = ec.get("partially_assessed", 0)
    not_reached = sum(v for k, v in ec.items() if k in ("inaccessible", "assessment_failed", "not_assessed", "unknown"))
    w("### Scope\n")
    w(_table(["What", "Count"], [["endpoints probed", sum(ec.values())],
                                 ["fully assessed", assessed],
                                 ["partially assessed", partial],
                                 ["not reached", not_reached]]
             + [[f"{TYPE_LABELS.get(t, t.replace(chr(95), chr(32)))} in scope", n] for t, n in sorted(m.counts["assets_by_type"].items())]))
    w("### Priorities by tier\n")
    w(_table(["Tier", "Distinct groups", "Endpoints affected"], [[f"{t} - {label}" if label != t else t, groups, eps] for t, label, groups, eps in _tier_rows(m)]))
    w("### PQ/hybrid key exchange\n")
    w(_table(["Observed", "Count"],
             [[f"hybrid/PQ kex endpoints (of {assessed} assessed)", len(m.hybrid_endpoints)]]
             + [[f"CDN-fronted endpoints ({r['provider']})", len(r["endpoints"])] for r in core.cdn_fronted(run)]))
    w("### Fix first\n")
    ff = _fix_first(m)
    if ff:
        ff_actions = [(g.recommendation or "see finding detail") + (" → " + g.recommendation_target if g.recommendation_target else "") for g in ff]
        w(_table(["#", "Tier", "What", "Endpoints", "Owner", "Action"],
                 [[i + 1, g.tier, g.display_title, len(g.affected), model.owner_label(g), action_legend[a]] for i, (g, a) in enumerate(zip(ff, ff_actions))]))
        total_ff = sum(1 for g in m.groups if g.tier in ("P0", "P1", "P2"))
        if total_ff > len(ff):
            w(f"\nshowing {len(ff)} of {total_ff} - full list in section 2\n")
        w("\nActions (defined once for the whole report; the same letters are used in section 3):\n")
        for text, letter in action_legend.items():
            w(f"- **{letter}**: {text}")
        w("")
    else:
        w("_No P0-P2 finding groups in this run. Planning items are in section 3._\n")
    w("### What this report cannot tell you\n")
    for b in notes.get("cannot_tell", []):
        w(f"- {b}")
    w("")

    # 2. Findings that need action
    w("## 2. Findings that need action (P0-P2)\n")
    w(SECTION2_INTRO + "\n")
    act = m.groups_by_tier("P0", "P1", "P2")
    if not act:
        w("_No P0-P2 finding groups. This is not a statement that the estate is secure - check the coverage gaps and planning items._\n")
    actionable = [g for g in act if g.actionability.startswith("yes_")]
    trackable = [g for g in act if not g.actionability.startswith("yes_")]

    def _block(g: model.Group) -> None:
        """Renders the SHARED block fields - the same fields the HTML renderer reads (parity)."""
        w(f"### [{g.tier}] {g.display_title}\n")
        for fld in model.group_block_fields(run, m, g):
            if fld.items:
                for i, item in enumerate(fld.items, 1):
                    w(f"  {i}. {item}")
            else:
                w(f"- **{fld.label}:** {fld.text}" + ("; caveats below" if fld.label == "Evidence" and g.limitations else ""))
        eps = model.occurrence_inline(g)
        w(f"- **Affected endpoints ({len(eps)}):** " + f" {SEP} ".join(eps) + "\n")

    if actionable:
        w("### Act now (actionable by you)\n")
        for g in actionable:
            _block(g)
    if trackable:
        w("### Track (not actionable by you)\n")
        w("Public CA chains and vendor-managed items: the remediation belongs to the third party - track their migration plan.\n")
        for g in trackable:
            _block(g)
    w("")

    # 3. Planning items
    w("## 3. Planning items (P3)\n")
    w(SECTION3_INTRO + "\n")
    p3 = m.groups_by_tier("P3")
    if p3:
        p3_actions = [None if g.needs_context else (g.recommendation or "verify usage") + (" → " + g.recommendation_target if g.recommendation_target else "") for g in p3[:60]]
        w(_table(["What", "Endpoints", "Owner", "Action (or what would change the priority)"],
                 [[g.display_title, len(g.affected), model.owner_label(g) + model.cdn_owner_suffix(run, g),
                   ("not planned until the certificate identity problem is fixed (see section 2)" if g.deferred else
                    ("record the data's retention period and sensitivity (needs context)" if g.needs_context else action_legend.get(a, a or "—")))]
                  for g, a in zip(p3[:60], p3_actions)]
                 ))
        if len(p3) > 60:
            w(f"showing 60 of {len(p3)} - full list in inventory.csv\n")
        w("\nThe action letters are defined once under 'Fix first' above.\n")
    else:
        w("_No P3 groups._\n")
    w("")

    # 4. Observations
    w("## 4. Observations (P4 - positive/informational)\n")
    p4 = m.groups_by_tier("P4")
    if p4:
        w("Proof of what was checked: strong primitives, acceptable protocol versions, PQ/hybrid in use. "
          "A hybrid key exchange does NOT make the certificate chain post-quantum - signatures are assessed separately.\n")
        w(_table(["Observed", "Endpoints", "Caveats"],
                 [[g.display_title, len(g.affected), "; ".join(g.limitations) if g.limitations else "—"] for g in p4[:40]]
                 ))
        if len(p4) > 40:
            w(f"showing 40 of {len(p4)} - full list in inventory.csv\n")
    else:
        w("_No positive observations in this run._\n")
    w("")

    # 5. Coverage
    w("## 5. Coverage: what was not checked\n")
    w(SECTION5_INTRO + "\n")
    if m.causes:
        w(_table(["Cause", "Endpoints", "Meaning", "What to do"],
                 [[c["cause"], c["count"], c["meaning"], c["what_to_do"]] for c in m.causes]))
        for c in m.causes:
            w(f"- **{c['cause']}** ({c['count']}): {_capped(c['assets'], 10, 'coverage.csv')}")
    else:
        w("_Every asset in scope was fully assessed by the methods that apply to it (permanent blind spots still apply - see Appendix A)._\n")
    clusters = [core.kubernetes_cluster_report(run, a) for a in run.assets.values() if a.type == "k8s_cluster"]
    for k in clusters:
        w(k8s_markdown(k))
    w(f"\n{_hndl_statement(m)}\n")

    # 6. Third-party dependencies (CDN edges + CA certificates ONLY - the organisation's own leaf
    # certificates have their own section)
    w("## 6. Third-party dependencies\n")
    w(SECTION6_INTRO + "\n")
    cdn = core.cdn_fronted(run)
    ca_certs = [c for c in m.certs if c.role in ("root", "intermediate")]
    if cdn:
        w("### CDN-fronted endpoints\n")
        w(_table(["Provider", "Endpoints", "Matched ranges"],
                 [[r["provider"], len(r["endpoints"]), _capped(r["matched_cidrs"], 4, "run.json")] for r in cdn]))
        w("The TLS results for these endpoints describe the CDN edge, not the origin server behind it.\n")
    if ca_certs:
        w("### CA certificates (one row per distinct certificate)\n")
        w(_table(["Certificate", "Role", "Issuer", "Valid until", "Endpoints", "Tier", "Trust path", "Owner"],
                 [[c.name, c.role, c.issuer_cn, c.valid_until, len(c.endpoints), c.tier, c.trust_status, model.owner_text(c.remediation_owner)]
                  for c in ca_certs[:40]]
                 ))
        if len(ca_certs) > 40:
            w(f"showing 40 of {len(ca_certs)} - full list in inventory.csv\n")
    if not cdn and not ca_certs:
        w("_No CDN-fronted endpoints and no CA certificates observed._\n")
    w("")

    # 7. Certificates you operate (the organisation's own leaf certificates - NOT mismatched or
    # default/placeholder certificates: those are findings, not properly-operated certificates)
    leaf_certs = [c for c in m.certs if c.role == "leaf" and not c.mismatched and not c.fake]
    excluded = [c for c in m.certs if c.role == "leaf" and (c.mismatched or c.fake)]
    w("## 7. Certificates you operate\n")
    if leaf_certs:
        w(f"The leaf certificates presented by your own endpoints ({len(leaf_certs)} distinct). You renew and "
          "replace these; the issuing CA's own migration is covered in section 6.\n")
        w(_table(["Certificate", "Issuer", "Valid until", "Endpoints", "Tier", "Trust path"],
                 [[c.name, c.issuer_cn, c.valid_until, len(c.endpoints), c.tier, c.trust_status]
                  for c in leaf_certs[:40]]
                 ))
        if len(leaf_certs) > 40:
            w(f"showing 40 of {len(leaf_certs)} - full list in inventory.csv\n")
    else:
        w("_No leaf certificates observed in this run._\n")
    if excluded:
        w(f"\n{len(excluded)} certificate(s) are NOT listed here because they do not cover the scanned hostname or are "
          "self-signed defaults - they appear as findings in section 2, not as certificates you operate.\n")
    w("")

    # 8. Readiness
    w("## 8. PQC readiness\n")
    w(SECTION8_INTRO + "\n")
    cls, bl = _readiness_blocks(run)
    if notes.get("hybrid"):
        w(notes["hybrid"] + "\n")
    w(_table(["Class", "Assets"], cls))
    if bl:
        w("\nReadiness blockers (count x reason, 3 example assets each - covers not_ready and identity-incomplete endpoints)\n")
        w(_table(["Blocker", "Assets", "Examples"], [[k, n, _capped(ex, 3, "run.json")] for k, n, ex in bl]))
    w("")

    # 8. Roadmap - rendered from the SAME groups as every other section (counts can never disagree)
    w("## 9. Migration roadmap\n")
    w("A sequenced plan for humans; the scanner performs NO automatic changes (read-only). Phases are ordered by "
      "dependency and exposure, not by calendar dates; quantum timelines are not asserted.\n")
    for p in model.roadmap_phases(m):
        gs = p["groups"]
        eps = {o.asset_name for g in gs for o in g.occurrences}
        w(f"### Phase {p['phase']}: {p['name']}\n")
        if gs:
            w(f"- **{len(gs)} group(s) across {len(eps)} endpoint(s)**; showing top {min(3, len(gs))} - full list in sections 2-4 and `inventory.csv`")
            for g in gs[:3]:
                w(f"  - [{g.tier}] {g.display_title} - {len(g.affected)} endpoint(s)")
        elif p.get("causes") is not None:
            if p["causes"]:
                w(f"- **{len(p['causes'])} cause(s) of not-reached endpoints** (see section 5): "
                  + "; ".join(f"{c['cause']} ({c['count']})" for c in p["causes"][:4]))
            else:
                w(f"- empty in this run: {p.get('empty_why') or 'nothing matched this phase'}")
        else:
            w(f"- empty in this run: {p.get('empty_why') or 'nothing matched this phase yet'}")
        w(f"- Dependencies: {'; '.join(p['deps'])}")
        w(f"- Verification: {'; '.join(p['verify'])}\n")
    w(f"### {model.MISREADINGS_HEADING}\n")
    for sent in model.MISREADINGS_SENTENCES:
        w(f"- {sent}")
    w("")

    # Appendix A
    w("## Appendix A: method, limitations and definitions\n")
    w(APPENDIX_A_METHOD + "\n")
    w("Permanent blind spots (apply to every run)\n")
    for b in model.blind_spot_blocks(run):
        w(f"- **{b['id']}:** {b['description']}")
        w(f"  Impact: {b['impact']}")
    for tab in model.definition_tables():
        w(f"\n### {tab['title']}\n")
        w(_table(tab["headers"], [list(r) for r in tab["rows"]]) + "\n")

    # Appendix B (markdown only for small runs)
    w("## Appendix B: by asset\n")
    w(APPENDIX_B_INTRO + "\n")
    for row in model.by_asset_view(m):
        names_txt = " › ".join(row["names"])
        items = "; ".join(row["p0_p2"][:8]) + (f" (showing 8 of {len(row['p0_p2'])})" if len(row["p0_p2"]) > 8 else "")
        p3 = f"; {row['p3_count']} P3 group(s) (count only)" if row["p3_count"] else ""
        w(f"- **{names_txt}**: {items}{p3}")
    w("")
    return "\n".join(o) + "\n"


# ------------------------------------------------------------------ markdown: summary.md (one page)


def summary_markdown(run: RunResult, bundle: dict | None = None) -> str:
    m = build_model(run)
    o: list[str] = []
    w = o.append
    profile = run.scope.get("policy_profile", "nist-ir-8547")
    w(f"# PQC readiness - one-page summary\n")
    w(f"Run `{run.run_id}` · {run.started} to {run.finished} · {run.tool_version} · KB {run.kb_version} · profile **{profile}**\n")
    w("Results depend on the scanning machine's DNS and trust stores. Findings are observed/configured/declared facts; "
      "no asset is labelled ready or quantum-safe.\n")
    ec = m.counts["endpoint_coverage"]
    assessed = ec.get("assessed", 0)
    not_reached = sum(v for k, v in ec.items() if k in ("inaccessible", "assessment_failed", "not_assessed", "unknown"))
    w("## At a glance\n")
    w(_table(["", "Count"], [["endpoints probed", sum(ec.values())], ["fully assessed", assessed],
                             ["not reached", not_reached]]
             + [[f"{label} finding groups", groups] for _t, label, groups, _eps in _tier_rows(m)]))
    w("## Fix first\n")
    ff = _fix_first(m, 5)
    if ff:
        for i, g in enumerate(ff):
            w(f"{i + 1}. **[{g.tier}] {g.display_title}** - {len(g.affected)} endpoint(s) - {(g.recommendation or 'see full report')}")
    else:
        w("_No P0-P2 finding groups in this run._")
    w("\n## What this report cannot tell you\n")
    for b in _cannot_tell(m):
        w(f"- {b}")
    w("\nFull detail: `report.md`, `report.html` (searchable), `inventory.csv`, `run.json`.\n")
    return "\n".join(o) + "\n"


# ------------------------------------------------------------------ HTML: report.html

_CSS = """
:root{color-scheme:light dark}*{box-sizing:border-box}
body{font:14px/1.5 system-ui,sans-serif;margin:0;color:#1b1f23;background:#fff}
@media(prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}}
h1,h2,h3{scroll-margin-top:3.5rem}h1{font-size:1.5rem;margin:.8rem 1.2rem}h2{border-bottom:1px solid #d0d7de;padding-bottom:.25rem;margin:1.4rem 1.2rem .6rem}
@media(prefers-color-scheme:dark){h2{border-color:#30363d}}
nav.toc{position:sticky;top:0;background:#f6f8fa;border-bottom:1px solid #d0d7de;padding:.4rem .8rem;font-size:12.5px;z-index:5;display:flex;flex-wrap:wrap;gap:.4rem}
@media(prefers-color-scheme:dark){nav.toc{background:#161b22;border-color:#30363d}}
nav.toc a{color:#0969da;text-decoration:none}nav.toc a:hover{text-decoration:underline}
section,header{padding:0 1.2rem}p{margin:.5rem 0}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:.4rem 0 1rem}
th,td{border:1px solid #d0d7de;padding:3px 7px;text-align:left;vertical-align:top}
@media(prefers-color-scheme:dark){th,td{border-color:#30363d}}
th{background:#f6f8fa}@media(prefers-color-scheme:dark){th{background:#161b22}}
.badge{display:inline-block;padding:0 .45em;border:1px solid;border-radius:.7em;font-size:11.5px;font-weight:600}
.P0,.P1{background:#ffebe9;border-color:#cf222e;color:#a40e26}.P2{background:#fff1e5;border-color:#bc4c00;color:#bc4c00}
.P3{background:#ddf3ff;border-color:#0969da;color:#0969da}.P4{background:#dafbe1;border-color:#116f29;color:#116f29}
@media(prefers-color-scheme:dark){.P0,.P1{background:#3d1d20}.P2{background:#3a2410}.P3{background:#0e2a3d}.P4{background:#0f2e1c}}
.cards{display:flex;flex-wrap:wrap;gap:.6rem;margin:.6rem 0}.card{border:1px solid #d0d7de;border-radius:6px;padding:.5rem .9rem;min-width:9rem}
@media(prefers-color-scheme:dark){.card{border-color:#30363d}}
.card b{font-size:1.25rem;display:block}.card span{font-size:12px;opacity:.8}
.group{border:1px solid #d0d7de;border-radius:6px;padding:.6rem .9rem;margin:.6rem 0}
@media(prefers-color-scheme:dark){.group{border-color:#30363d}}
.group h3{margin:.2rem 0;font-size:1.02rem}.group .why{font-size:12.5px;opacity:.9}
.eps{font-size:12px;line-height:1.7;margin:.3rem 0}.eps .sep{margin:0 .2em}
@media print{.eps{font-size:9.5px}}
details{margin:.3rem 0}summary{cursor:pointer;font-weight:600}
.controls input,.controls button,.controls .chip{margin:.15rem .25rem .15rem 0;padding:3px 8px;font-size:12.5px}
.chip{border:1px solid #d0d7de;background:#f6f8fa;border-radius:10px;cursor:pointer}
@media(prefers-color-scheme:dark){.chip{background:#161b22;border-color:#30363d}}
.chip[aria-pressed="true"]{background:#0969da;color:#fff;border-color:#0969da}
.warn{background:#fff8c5;border:1px solid #d4a72c;padding:.6rem;margin:.6rem 0;border-radius:6px}
@media(prefers-color-scheme:dark){.warn{background:#2d2a12;border-color:#9e6a03}}
footer{padding:1rem 1.2rem;font-size:12px;opacity:.75}
@media print{nav.toc,.controls,button,.noprint{display:none!important}body{font-size:11px}section,.group{break-inside:avoid-page}h2{break-after:avoid}}
"""


def html_report(run: RunResult, bundle: dict | None = None, interactive: bool = True) -> str:
    """One self-contained offline HTML file. interactive=True (default, for the CLI's report.html opened
    as a local file) includes the vanilla-JS search/filter controls; interactive=False omits every
    script - for contexts that serve the report under a CSP which blocks inline scripts (the hub's
    printable report). Collapsible lists are native <details> and work either way."""
    m = build_model(run)
    e = lambda v: html.escape(str(v if v is not None else ""), quote=True)  # every scan-derived value goes through this

    def tbl(head: list, rows: list[list], cls: str = "") -> str:
        if not rows:
            return "<p class='muted'>none</p>"
        th = "".join(f'<th scope="col">{e(h)}</th>' for h in head)
        trs = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
        return f"<table class='{cls}'><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>"

    def badge(tier: str) -> str:
        return f'<span class="badge {e(tier)}">{e(tier)}</span>'

    ec = m.counts["endpoint_coverage"]
    assessed = ec.get("assessed", 0)
    partial = ec.get("partially_assessed", 0)
    not_reached = sum(v for k, v in ec.items() if k in ("inaccessible", "assessment_failed", "not_assessed", "unknown"))
    profile = run.scope.get("policy_profile", "nist-ir-8547")

    # ---- sections
    cdn_fronted = core.cdn_fronted(run)
    misreadings_html = "<ul>" + "".join(f"<li>{e(x)}</li>" for x in model.MISREADINGS_SENTENCES) + "</ul>"
    notes = model.report_notes(run, m)
    cannot = "".join(f"<li>{e(b)}</li>" for b in notes.get("cannot_tell", []))
    scope_rows = ([[label, n] for label, n in [("endpoints probed", sum(ec.values())), ("fully assessed", assessed),
                                               ("partially assessed", partial), ("not reached", not_reached)]]
                  + [[f"{TYPE_LABELS.get(t, t.replace('_', ' '))} in scope", n] for t, n in sorted(m.counts["assets_by_type"].items())])
    scope_tbl_html = "<h3>Scope</h3>" + tbl(["What", "Count"], [[e(a), b] for a, b in scope_rows])
    pq_rows = [[f"hybrid/PQ kex endpoints (of {assessed} assessed)", len(m.hybrid_endpoints)]]
    pq_rows += [[f"CDN-fronted endpoints ({r['provider']})", len(r["endpoints"])] for r in core.cdn_fronted(run)]
    pq_tbl_html = "<h3>PQ/hybrid key exchange</h3>" + tbl(["Observed", "Count"], [[e(a), b] for a, b in pq_rows])
    tier_tbl = "<h3>Priorities by tier</h3>" + tbl(["Tier", "Distinct groups", "Endpoints affected"], [[badge(t) + (f" {e(label)}" if label != t else ""), g, eps] for t, label, g, eps in m.tier_table()])
    ff = _fix_first(m)
    _all_actions = [(g.recommendation or "see finding detail") + (" → " + g.recommendation_target if g.recommendation_target else "")
                    for g in m.groups if g.tier in ("P0", "P1", "P2", "P3")]
    _legend, _ = _action_legend(_all_actions)
    if ff:
        ff_actions = [(g.recommendation or "see finding detail") + (" → " + g.recommendation_target if g.recommendation_target else "") for g in ff]
        fix_tbl = tbl(["#", "Tier", "What", "Endpoints", "Owner", "Action"],
                      [[i + 1, badge(g.tier), e(g.display_title), len(g.affected), e(model.owner_label(g)), _legend[a]] for i, (g, a) in enumerate(zip(ff, ff_actions))])
        _total_ff = sum(1 for g in m.groups if g.tier in ("P0", "P1", "P2"))
        if _total_ff > len(ff):
            fix_tbl += f"<p class='muted'>showing {len(ff)} of {_total_ff} - full list in section 2</p>"
        fix_tbl += "<p class='muted'>Actions (defined once for the whole report; the same letters are used in section 3):</p><ul>" + \
                   "".join(f"<li><b>{e(letter)}</b>: {e(text)}</li>" for text, letter in _legend.items()) + "</ul>"
    else:
        fix_tbl = "<p class='muted'>No P0-P2 finding groups in this run.</p>"

    def _h_block(g) -> str:
        """Renders the SHARED block fields - the same fields the Markdown renderer reads (parity)."""
        eps = model.occurrence_inline(g)
        eps_html = f"<p class='eps'><b>Affected endpoints ({len(eps)}):</b> " + \
                  f"<span class='sep'>🔹</span>".join(e(x) for x in eps) + "</p>"
        body = ""
        for fld in model.group_block_fields(run, m, g):
            if fld.items:
                body += "<ol class='why small'>" + "".join(f"<li>{e(x)}</li>" for x in fld.items) + "</ol>"
            else:
                body += f"<p class='why'><b>{e(fld.label)}:</b> {e(fld.text)}</p>"
        return (
            f"<article class='group' id='g-{e(str(abs(hash(g.key)) % 10**8))}' data-tier='{e(g.tier)}' data-text=\"{e((g.display_title + ' ' + ' '.join(g.why)).lower())}\">"
            f"<h3>{badge(g.tier)} {e(g.display_title)}</h3>{body}{eps_html}</article>")

    act = m.groups_by_tier("P0", "P1", "P2")
    act_blocks = []
    actionable = [g for g in act if g.actionability.startswith("yes_")]
    trackable = [g for g in act if not g.actionability.startswith("yes_")]
    if actionable:
        act_blocks.append("<h3>Act now (actionable by you)</h3>")
        act_blocks += [_h_block(g) for g in actionable]
    if trackable:
        act_blocks.append("<h3>Track (not actionable by you)</h3><p class='muted'>Public CA chains and vendor-managed items: the remediation belongs to the third party - track their migration plan.</p>")
        act_blocks += [_h_block(g) for g in trackable]
    if not act_blocks:
        act_blocks = ["<p class='muted'>No P0-P2 finding groups. This is not a statement that the estate is secure - check coverage gaps and planning items.</p>"]

    p3 = m.groups_by_tier("P3")
    p3_actions = [None if g.needs_context else (g.recommendation or "verify usage") + (" → " + g.recommendation_target if g.recommendation_target else "") for g in p3[:80]]
    p3_rows = []
    for g, a in zip(p3[:80], p3_actions):
        if g.deferred:
            action_cell = "not planned until the certificate identity problem is fixed (see section 2)"
        elif g.needs_context:
            action_cell = "record the data's retention period and sensitivity (needs context)"
        else:
            action_cell = _legend.get(a, "—")
        p3_rows.append([e(g.display_title), len(g.affected), e(model.owner_label(g) + model.cdn_owner_suffix(run, g)), e(action_cell)])
    p3_tbl = tbl(["What", "Endpoints", "Owner", "Action (or what would change the priority)"], p3_rows) if p3 else "<p class='muted'>No P3 groups.</p>"
    p3_more = ((f"<p class='muted'>showing 80 of {len(p3)} - full list in inventory.csv</p>" if len(p3) > 80 else "")
               + "<p class='muted'>The action letters are defined once under 'Fix first' above.</p>")

    p4 = m.groups_by_tier("P4")
    p4_tbl = tbl(["Observed", "Endpoints", "Caveats"],
                 [[e(g.display_title), len(g.affected), e("; ".join(g.limitations)) if g.limitations else "—"] for g in p4]) if p4 else "<p class='muted'>No positive observations.</p>"

    cause_rows = "".join(f"<tr><td>{e(c['cause'])}</td><td>{c['count']}</td><td>{e(c['meaning'])}</td><td>{e(c['what_to_do'])}</td></tr>" for c in m.causes)
    cause_lists = "".join(f"<li><b>{e(c['cause'])}</b> ({c['count']}): " + e(", ".join(c["assets"][:10])) + (f" … <strong>showing 10 of {len(c['assets'])}</strong>; full list in coverage.csv" if len(c["assets"]) > 10 else "") + "</li>" for c in m.causes)
    coverage_html = (f"<table><thead><tr><th scope='col'>Cause</th><th scope='col'>Endpoints</th><th scope='col'>Meaning</th><th scope='col'>What to do</th></tr></thead>"
                     f"<tbody>{cause_rows}</tbody></table><ul>{cause_lists}</ul>") if m.causes \
        else "<p class='muted'>Every asset in scope was fully assessed by the methods that apply to it (permanent blind spots still apply).</p>"

    cdn = core.cdn_fronted(run)
    cdn_html = ("<h3>CDN-fronted endpoints</h3>" + tbl(["Provider", "Endpoints", "Matched ranges"],
                   [[e(r["provider"]), len(r["endpoints"]), e(", ".join(r["matched_cidrs"][:4])) + (f" … <strong>showing 4 of {len(r['matched_cidrs'])}</strong>; full list in run.json" if len(r["matched_cidrs"]) > 4 else "")] for r in cdn])
                + "<p class='muted'>The TLS results for these endpoints describe the CDN edge, not the origin server behind it.</p>") if cdn else ""
    ca_certs = [c for c in m.certs if c.role in ("root", "intermediate")]
    leaf_certs_h = [c for c in m.certs if c.role == "leaf" and not c.mismatched and not c.fake]
    excluded_h = [c for c in m.certs if c.role == "leaf" and (c.mismatched or c.fake)]
    cert_tbl = tbl(["Certificate", "Role", "Issuer", "Valid until", "Endpoints", "Tier", "Trust path", "Owner"],
                   [[e(c.name), e(c.role), e(c.issuer_cn), e(c.valid_until), len(c.endpoints), badge(c.tier),
                     e(c.trust_status), e(model.owner_text(c.remediation_owner))] for c in ca_certs[:40]])
    cert_more = f"<p class='muted'>showing 40 of {len(ca_certs)} - full list in inventory.csv</p>" if len(ca_certs) > 40 else ""
    yourcerts_html = (f"<p>The leaf certificates presented by your own endpoints ({len(leaf_certs_h)} distinct). You renew and replace these; the issuing CA's own migration is covered in section 6.</p>"
                      + tbl(["Certificate", "Issuer", "Valid until", "Endpoints", "Tier", "Trust path"],
                            [[e(c.name), e(c.issuer_cn), e(c.valid_until), len(c.endpoints), badge(c.tier), e(c.trust_status)]
                             for c in leaf_certs_h[:40]])
                      + (f"<p class='muted'>showing 40 of {len(leaf_certs_h)} - full list in inventory.csv</p>" if len(leaf_certs_h) > 40 else "")
                      + (f"<p class='muted'>{len(excluded_h)} certificate(s) are NOT listed here because they do not cover the scanned hostname or are self-signed defaults - they appear as findings in section 2, not as certificates you operate.</p>" if excluded_h else "")) \
        if leaf_certs_h else "<p class='muted'>No leaf certificates observed in this run.</p>"

    cls, bl = _readiness_blocks(run)
    ready_html = tbl(["Class", "Assets"], [[e(k), v] for k, v in cls])
    if bl:
        ready_html += "<h3>Readiness blockers (count x reason, 3 example assets each - covers not_ready and identity-incomplete endpoints)</h3>" + tbl(["Blocker", "Assets", "Examples"],
                                                          [[e(k), v, e(", ".join(x[:3])) + (f" … <strong>showing 3 of {len(x)}</strong>; full list in run.json" if len(x) > 3 else "")] for k, v, x in bl])

    road_parts = []
    for p in model.roadmap_phases(m):
        gs = p["groups"]
        eps_n = len({o.asset_name for g in gs for o in g.occurrences})
        if gs:
            top = "; ".join(f"[{g.tier}] {g.display_title} - {len(g.affected)} endpoint(s)" for g in gs[:3])
            body = f"<p class='why'><b>{len(gs)} group(s) across {eps_n} endpoint(s)</b>; showing top {min(3, len(gs))} - full list in sections 2-4 and inventory.csv: {e(top)}</p>"
        else:
            causes = p.get("causes") or []
            if causes:
                body = f"<p class='why'><b>{len(causes)} cause(s) of not-reached endpoints</b> (see section 5): " + \
                       e("; ".join(f"{c['cause']} ({c['count']})" for c in causes[:4])) + "</p>"
            else:
                body = f"<p class='why'>empty in this run: {e(p.get('empty_why') or 'nothing matched this phase yet')}</p>"
        road_parts.append(f"<div class='group'><h3>Phase {p['phase']}: {e(p['name'])}</h3>{body}"
                          f"<p class='why small'>Dependencies: {e('; '.join(p['deps']))} · Verification: {e('; '.join(p['verify']))}</p></div>")
    road = "".join(road_parts)

    blind = "".join(f"<li><b>{e(b['id'])}:</b> {e(b['description'])}<br>Impact: {e(b['impact'])}</li>" for b in model.blind_spot_blocks(run))
    def_tables_html = "".join(f"<h3>{e(t['title'])}</h3>" + tbl(t["headers"], [[e(str(c)) for c in r] for r in t["rows"]]) for t in model.definition_tables())

    byasset_rows = []
    for row in model.by_asset_view(m):
        names_txt = " › ".join(row["names"])
        items = "; ".join(row["p0_p2"][:8]) + (f" (showing 8 of {len(row['p0_p2'])})" if len(row["p0_p2"]) > 8 else "")
        p3 = f"; {row['p3_count']} P3 group(s) (count only)" if row["p3_count"] else ""
        byasset_rows.append(f"<li data-text=\"{e((names_txt + ' ' + items).lower())}\"><b>{e(names_txt)}</b>: {e(items)}{e(p3)}</li>")
    byasset_items = "".join(byasset_rows)

    controls = ("<div class=\"controls noprint\"><input id=\"fq\" type=\"search\" placeholder=\"search groups\" size=\"34\" aria-label=\"Search finding groups\">"
                + "<span role=\"group\" aria-label=\"Filter by tier\">" + "".join(f"<button class='chip' data-chip='{t}' aria-pressed='false'>{t}</button>" for t in ("P0", "P1", "P2")) + "</span></div>")
    byasset_controls = "<div class=\"controls noprint\"><input id=\"bq\" type=\"search\" placeholder=\"search assets\" size=\"34\" aria-label=\"Search assets\"></div>"
    script = ("<script>\n(function(){"
              "var q=document.getElementById('fq');if(q)q.addEventListener('input',function(){"
              "var t=q.value.toLowerCase();document.querySelectorAll('#action .group').forEach(function(g){"
              "g.style.display=(!t||g.getAttribute('data-text').indexOf(t)>=0)?'':'none';});});"
              "var chips=document.querySelectorAll('.chip');chips.forEach(function(c){c.addEventListener('click',function(){"
              "var on=c.getAttribute('aria-pressed')==='true';c.setAttribute('aria-pressed',on?'false':'true');"
              "var want={};chips.forEach(function(x){if(x.getAttribute('aria-pressed')==='true')want[x.getAttribute('data-chip')]=1;});"
              "document.querySelectorAll('#action .group').forEach(function(g){"
              "var ok=!Object.keys(want).length||want[g.getAttribute('data-tier')];g.style.display=ok?'':'none';});});});"
              "var bq=document.getElementById('bq');if(bq)bq.addEventListener('input',function(){"
              "var t=bq.value.toLowerCase();document.querySelectorAll('#byassetlist li').forEach(function(li){"
              "li.style.display=(!t||li.getAttribute('data-text').indexOf(t)>=0)?'':'none';});});"
              "})();\n</script>")
    toc = "".join(f"<a href='#{i}'>{e(t)}</a>" for i, t in [
        ("summary", "1 Summary"), ("action", "2 Action (P0-P2)"), ("planning", "3 Planning (P3)"), ("observations", "4 Observations"),
        ("coverage", "5 Coverage"), ("thirdparty", "6 Third-party"), ("yourcerts", "7 Your certificates"), ("readiness", "8 Readiness"),
        ("roadmap", "9 Roadmap"), ("appendixA", "A Method"), ("byasset", "B By asset")])

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(f'PQC readiness - {run.scope_name}')}</title><style>{_CSS}</style></head><body>
<nav class="toc" aria-label="Table of contents">{toc}</nav>
<h1>Post-Quantum Cryptography Readiness Report</h1>
<header><p>Run <code>{e(run.run_id)}</code> · scope <code>{e(run.scope_name)}</code> · {e(run.started)} → {e(run.finished)} · {e(run.tool_version)} · knowledge base {e(run.kb_version)} · reference timeline profile: <b>{e(profile)}</b></p>
<p class="muted small">Results depend on the scanning machine's DNS resolution and trust stores; a different vantage point can see different answers.</p>
<div class="warn"><b>{e(READING_GUIDE_LABEL)}:</b> {e(READING_GUIDE)}</div>
<p class="muted small">{e(notes.get("group", ""))}</p>\n<p class="muted small">{e(notes.get("membership_changed", ""))}</p>\n<p class="muted small">{e(notes.get("reassessment", ""))}</p></header>
<section id="summary"><h2>1. Summary</h2>
<p>{e(SUMMARY_INTRO)}</p>
{scope_tbl_html}
{tier_tbl}
{pq_tbl_html}<h3>Fix first</h3>{fix_tbl}
<h3>What this report cannot tell you</h3><ul>{cannot}</ul></section>
<section id="action"><h2>2. Findings that need action (P0-P2)</h2><p>{e(SECTION2_INTRO)}</p>
{controls if interactive else ""}
{"".join(act_blocks)}</section>
<section id="planning"><h2>3. Planning items (P3)</h2><p>{e(SECTION3_INTRO)}</p>{p3_tbl}{p3_more}</section>
<section id="observations"><h2>4. Observations (P4 - positive/informational)</h2><p>{e(SECTION4_INTRO)}</p>{p4_tbl}</section>
<section id="coverage"><h2>5. Coverage: what was not checked</h2>
<p>{e(SECTION5_INTRO)}</p>
{coverage_html}<p>{e(_hndl_statement(m))}</p></section>
<section id="thirdparty"><h2>6. Third-party dependencies</h2>
<p>{e(SECTION6_INTRO)}</p>
{cdn_html}<h3>CA certificates (one row per distinct certificate)</h3>{cert_tbl}{cert_more}</section>
<section id="yourcerts"><h2>7. Certificates you operate</h2>{yourcerts_html}</section>
<section id="readiness"><h2>8. PQC readiness</h2>
<p>{e(SECTION8_INTRO)}</p>
<p class="muted">{e(notes.get("hybrid", ""))}</p>
{ready_html}</section>
<section id="roadmap"><h2>9. Migration roadmap</h2><p>A sequenced plan for humans; the scanner performs NO automatic changes (read-only). Phases are ordered by dependency and exposure, not by calendar dates; quantum timelines are not asserted.</p>{road}<h3>Two common misreadings</h3>{misreadings_html}</section>
<section id="appendixA"><h2>Appendix A: method, limitations and definitions</h2>
<p>{e(APPENDIX_A_METHOD)}</p>
<h3>Permanent blind spots (apply to every run)</h3><ul>{blind}</ul>
{def_tables_html}
</section>
<section id="byasset"><h2>Appendix B: by asset</h2>
<p>{e(APPENDIX_B_INTRO)}</p>
{byasset_controls if interactive else ""}
<ul id="byassetlist">{byasset_items}</ul></section>
<footer>Generated by {e(TOOL_NAME + ' ' + __version__)}. Read-only assessment; no target was modified.</footer>
{script if interactive else ""}
</body></html>"""
def k8s_markdown(k: dict) -> str:
    o = [f"#### Cluster `{k['cluster']}` - overall: **{k['overall_status']}**\n", k["overall_statement"] + "\n"]
    idn = k["identity"]
    o.append(f"- Distribution: **{k['distribution']}**{' (managed control plane)' if k['managed_control_plane'] else ''}; server version: {idn.get('server_version', '?')}"
             f"{'; OpenShift ' + str(idn.get('openshift_version')) if idn.get('openshift_version') else ''}; CNI: {idn.get('cni') or 'unidentified'}")
    inv = k["inventory"]
    o.append(f"- Discovered: {inv.get('nodes_discovered', 0)} nodes ({inv.get('nodes_inspected_with_node_access', 0)} inspected with node access), {inv.get('namespaces', 0)} namespaces, {inv.get('pods', 0)} pods, {inv.get('workload_controllers', 0)} controllers, {inv.get('containers', 0)} containers")
    o.append(f"- Images: {k['images']['unique']} unique, **{k['images']['inspected']} inspected**, {k['images']['not_inspected']} enumerated only; running workloads inspected: **{k['running_workloads_inspected']}** ({k['running_workloads_statement']})")
    cf = k["crypto_findings"]
    o.append(f"- Crypto findings: {cf['total']} (priority {json.dumps(cf['by_priority'])}; quantum class {json.dumps(cf['by_quantum_class'])})\n")
    o.append("Visibility by plane (kept separate on purpose):\n")
    o.append(_table(["Plane", "Status", "Components (status)"], [[pl, v["status"], "; ".join(f"{c['component']} ({c['status']})" for c in v["components"])[:400]] for pl, v in k["planes"].items()]))
    if k["rbac_inaccessible_resources"]:
        o.append("\nRBAC-inaccessible resources:\n" + _table(["Resource", "Reason"], [[x["resource"], x["reason"]] for x in k["rbac_inaccessible_resources"]]))
    if k["unavailable_via_managed_service"]:
        o.append("\nUnavailable via managed-service APIs:\n" + _table(["Component", "Reason"], [[x["component"], x["reason"]] for x in k["unavailable_via_managed_service"]]))
    if k["excluded_by_policy"]:
        o.append("\nExcluded by policy:\n" + _table(["Item", "Detail"], [[x.get("namespace") or x.get("resource"), x.get("reason") or f"{x.get('objects_not_analysed')} objects not analysed"] for x in k["excluded_by_policy"]]))
    o.append("\nUnknown or unverified cryptographic behaviour:\n" + _table(["Item", "Why unknown"], [[x["item"], x["reason"]] for x in k["unknown_or_unverified_crypto_behaviour"]][:40]))
    if k["termination_points"]:
        o.append("\nTLS termination points:\n" + _table(["Kind", "Namespace/Name", "Host", "Termination", "Backend encrypted", "Note"], [[t["kind"], f"{t['namespace']}/{t['name']}", t["host"], t["termination"], t["backend_encrypted"], t["note"]] for t in k["termination_points"]][:40]))
    return "\n".join(o) + "\n"


