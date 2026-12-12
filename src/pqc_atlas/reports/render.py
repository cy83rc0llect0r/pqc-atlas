"""One report model, one HTML template - used by the CLI, the hub and print/PDF.

``html_report`` is the single template (``interactive=True`` adds the screen-only search
controls for the CLI's local report.html; the hub's printable report and the PDF export use
``interactive=False`` - no scripts, so the hub's CSP is satisfied). ``markdown`` is a plain
export of the SAME model: every section reads the identical structures, so no number or
sentence can disagree between formats.

Self-contained offline HTML: inline CSS, the logo inlined from hub/static/logo.svg, no
external requests, and every scan-derived value escaped. A4 print CSS with page breaks,
running header and page numbers; severity colours always carry their text labels.
"""
from __future__ import annotations

import html
import json
from pathlib import Path

from .. import TOOL_NAME, __version__
from ..run import RunResult
from . import core, model
from .model import ReportModel, build_model, build_cards, remediation_plan

LOGO_PATH = Path(__file__).resolve().parent.parent / "hub" / "static" / "logo.svg"

# ------------------------------------------------------------------ text helpers

TYPE_LABELS = {"network_endpoint": "endpoints", "subdomain": "subdomains", "host": "hosts", "certificate": "certificates",
               "ssh_key": "SSH keys", "k8s_cluster": "clusters", "repository": "repositories", "domain": "domains"}

TIER_COLORS = {   # light, print-friendly; the text label is ALWAYS shown next to the tier
    "P0": ("#9e2a2b", "#fdecea"), "P1": ("#c2410c", "#fff1e5"), "P2": ("#a16207", "#fdf3d8"),
    "P3": ("#2b6cb0", "#e8f1fa"), "P4": ("#14736b", "#e6f4f2"),
}
ACCENT = "#2b4c7e"      # from the logo
ACCENT2 = "#14736b"     # from the logo


def _clip(text, limit: int = 90) -> str:
    """Shorten at a WORD boundary with an ellipsis - never mid-word. Full text stays in the exports."""
    t = " ".join(str(text or "").split())
    if len(t) <= limit:
        return t
    cut = t[:limit].rsplit(" ", 1)[0].rstrip(" ,;:-")
    return (cut or t[:limit]) + "…"


def _impact_text(parts: list) -> str:
    """Impact fragments as sentences: each capitalised and ended with a full stop, so 'x is served' + 'externally exposed'
    no longer runs together as 'x is served externally exposed'."""
    out = []
    for p in parts[:2]:
        t = " ".join(str(p or "").split()).rstrip(".;, ")
        if t:
            out.append(t[0].upper() + t[1:] + ".")
    return " ".join(out)


def _capped(items: list, limit: int, where: str, md: bool = True) -> str:
    """md=True -> Markdown. md=False -> HTML: the items are escaped here and the result is already safe markup,
    so the caller must NOT escape it again (that printed a literal <strong> tag in the PDF)."""
    from html import escape
    items = [str(x) for x in items]
    if len(items) <= limit:
        return (", ".join(items) if md else ", ".join(escape(x) for x in items)) if items else "none"
    marker = f"showing {limit} of {len(items)}"
    if md:
        return ", ".join(items[:limit]) + f" … **{marker}**; full list in {where}"
    return ", ".join(escape(x) for x in items[:limit]) + f" … <strong>{marker}</strong>; full list in {escape(where)}"


def _c(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def _table(head: list[str], rows: list[list]) -> str:
    if not rows:
        return "_none_\n"
    return ("| " + " | ".join(head) + " |\n|" + "|".join("---" for _ in head) + "|\n"
            + "\n".join("| " + " | ".join(_c(x) for x in r) + " |" for r in rows) + "\n")


def _logo_svg() -> str:
    """The hub logo, inlined verbatim (our own static asset; never fetched)."""
    try:
        return LOGO_PATH.read_text()
    except OSError:
        return ""


def _scope_title(run: RunResult) -> str:
    g = (run.scope.get("group") or {})
    return str(g.get("name") or run.scope_name or "assessment")


def _hndl_statement(m: ReportModel) -> str:
    """Structured fields only: a group counts as HNDL-ranked when its hndl LEVEL (not its prose)
    is evidence-backed medium/high - never when the word 'confidentiality' merely appears in a
    reason (the unknown-HNDL reason text contains that word too)."""
    ranked = [g for g in m.groups if "key_establishment" in g.purpose.split("|") and g.hndl in ("high", "critical", "medium")]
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


def _cannot_tell(m: ReportModel, limit: int | None = None) -> list[str]:
    """The limits of the report in priority order. With limit, the list is cut and a pointer to the
    Coverage section says how many more there are - the executive summary stays one page."""
    run = m.run
    out = []
    cc = m.counts["coverage"]
    if cc["not_reached"]:
        out.append(f"{cc['not_reached']} of {cc['probed']} endpoint(s) were not reached, so nothing can be said about their cryptography (see section 7).")
    if m.mismatched_endpoints:
        out.append(f"{len(m.mismatched_endpoints)} endpoint(s) present a default or wrong-name certificate: verify the DNS record and who "
                   "operates those servers before changing them, and confirm you are authorised to scan them.")
    cdn = core.cdn_fronted(run)
    if cdn:
        n = sum(len(r["endpoints"]) for r in cdn)
        out.append(f"results for {n} endpoint(s) describe the CDN edge, not the origin server behind it.")
    if m.counts["unknown_hndl_kex"]:
        out.append(f"{m.counts['unknown_hndl_kex']} key-establishment finding group(s) have unknown data retention/sensitivity, so their "
                   "harvest-now-decrypt-later priority is deliberately not ranked; provide context to rank them.")
    if run.blind_spots:
        out.append(f"{len(run.blind_spots)} permanent blind spots apply to every scan (see section 7); they are not caused by this run.")
    if limit is not None and len(out) > limit:
        rest = len(out) - limit
        out = out[:limit] + [f"{rest} more limitation(s): see section 7, Coverage and limitations."]
    return out


def _asset_index_rows(m: ReportModel) -> list[list[str]]:
    """Appendix C rows: [assets, P0-P2 findings, P3 count]. At most 5 asset names per row then '+N more'
    (the full list is in inventory.csv); no empty ': ;' lines."""
    rows = []
    for row in model.by_asset_view(m):
        names = row["names"]
        shown = ", ".join(names[:5]) + (f" +{len(names) - 5} more" if len(names) > 5 else "")
        label = f"{len(names)} endpoint(s): {shown}" if len(names) > 1 else shown
        items = "; ".join(row["p0_p2"]) if row["p0_p2"] else "no P0-P2 findings"
        p3 = f"{row['p3_count']}" if row["p3_count"] else "0"
        rows.append([label, items, p3])
    return rows


def _top_actions(cards: list, n: int = 5) -> list:
    """Cards for the Top-actions list: one short imperative sentence each, never truncated."""
    urgent = [c for c in cards if c.tier in ("P0", "P1", "P2")]
    pool = urgent or list(cards)
    return pool[:n]


def _severity_tiles(m: ReportModel) -> list[tuple]:
    """(tier, label, groups, endpoints) - occurrences are never counted as risks."""
    out = []
    for t in ("P0", "P1", "P2", "P3", "P4"):
        gs = m.groups_by_tier(t)
        out.append((t, model.SEVERITY_LABELS_LOCAL[t], len(gs),
                    len({o.asset_name for g in gs for o in g.occurrences})))
    return out


def _svg_bar_chart(m: ReportModel) -> str:
    """A small inline SVG bar chart: distinct finding groups per severity. No JS, no requests.
    The viewBox is wide enough that the longest bar's count label never clips."""
    counts = {t: len(m.groups_by_tier(t)) for t in ("P0", "P1", "P2", "P3", "P4")}
    mx = max(counts.values(), default=0) or 1
    bar_h, gap, left, label_room = 22, 8, 250, 150
    width = 780
    height = len(counts) * (bar_h + gap) + 8
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="finding groups by severity">']
    for i, t in enumerate(("P0", "P1", "P2", "P3", "P4")):
        n = counts[t]
        w = max(4, int((width - left - label_room) * n / mx)) if n else 0
        y = 4 + i * (bar_h + gap)
        fg, _bg = TIER_COLORS[t]
        parts.append(f'<text x="0" y="{y + bar_h - 7}" font-size="17" fill="#1b1f23">{t} {model.SEVERITY_LABELS_LOCAL[t]}</text>')
        if n:
            parts.append(f'<rect x="{left}" y="{y}" width="{w}" height="{bar_h}" rx="3" fill="{fg}"/>')
            parts.append(f'<text x="{left + w + 8}" y="{y + bar_h - 7}" font-size="17" fill="#1b1f23">{n} group{"s" if n != 1 else ""}</text>')
        else:
            parts.append(f'<text x="{left}" y="{y + bar_h - 7}" font-size="17" fill="#6b7280">0 groups</text>')
    parts.append("</svg>")
    return "".join(parts)


def _coverage_rows(m: ReportModel) -> list[tuple]:
    """(tier, label, groups, endpoints) per tier - the single source for the summary tiles."""
    return _severity_tiles(m)


# ------------------------------------------------------------------ markdown: plain export of the same model

def markdown(run: RunResult, bundle: dict | None = None, classification: str = "Confidential") -> str:
    m = build_model(run)
    cards = build_cards(m)
    o: list[str] = []
    w = o.append
    profile = run.scope.get("policy_profile", "nist-ir-8547")

    # cover
    w("# Cryptography Readiness Report\n")
    w(f"**PQC Atlas** · scope: **{_scope_title(run)}** · scan date: {run.started[:10]} · report ID: `{run.run_id}` · classification: **{classification}**\n")
    w(f"Run `{run.run_id}` · {run.started} → {run.finished} · {run.tool_version} · knowledge base {run.kb_version} · reference timeline profile: **{profile}**\n")
    w("Results depend on the scanning machine's DNS resolution and trust stores; a different vantage point can see different answers.\n")
    notes = model.report_notes(run, m)
    if notes.get("group"):
        w(f"> {notes['group']}\n")
    if notes.get("membership_changed"):
        w(f"> {notes['membership_changed']}\n")

    # 1. executive summary
    w("## 1. Executive summary\n")
    cc = m.counts["coverage"]
    assessed, partial, not_reached = cc["assessed"], cc["partial"], cc["not_reached"]
    w(_table(["", "Count"], [["endpoints probed", cc["probed"]], ["fully assessed", assessed],
                             ["partially assessed", partial], ["not reached", not_reached]]))
    w("### Severity of the finding groups\n")
    w(_table(["Severity", "Distinct groups", "Endpoints affected"],
             [[f"{t} {lbl}", groups, eps] for t, lbl, groups, eps in _severity_tiles(m)]))
    w("### Top actions\n")
    acts = _top_actions(cards)
    if acts:
        for i, c in enumerate(acts, 1):
            w(f"{i}. **[{c.tier} {c.tier_label}] {c.id} {c.title}** - {c.short_action}")
    else:
        w("_No P0-P2 finding groups in this run._")
    w("\n### What this report cannot tell you\n")
    for b in _cannot_tell(m, 3):
        w(f"- {b}")
    w("")

    # 2. findings table
    w("## 2. Findings\n")
    w(_table(["ID", "Severity", "Title", "Affected", "Owner", "Effort"],
             [[c.id, f"{c.tier} {c.tier_label}", c.title, len(c.affected), c.owner, c.effort] for c in cards]))

    # 3. finding details
    w("## 3. Finding details\n")
    for c in cards:
        w(f"### {c.id} - [{c.tier} {c.tier_label}] {c.title}\n")
        w(f"- **Rule:** {c.rule_label}")
        w(f"- **Description:** {c.description or 'see evidence'}")
        if c.impact:
            w(f"- **Impact:** {_impact_text(c.impact)}")
        if c.evidence:
            w(f"- **Observed evidence:** {'; '.join(c.evidence[:8])}")
        w(f"- **Affected endpoints ({len(c.affected)}):** {_capped(c.affected, 12, 'inventory.csv')}")
        if c.before_change:
            w(f"- **Before you change anything:** {c.before_change}")
        for x in c.where_to_fix:
            w(f"- **Where to fix:** {x}")
        if c.remediation:
            w("- **Remediation:**")
            for i, step in enumerate(c.remediation, 1):
                w(f"  {i}. {step}")
        if c.verify:
            w(f"- **How to verify:** {'; '.join(c.verify[:4])}")
        if c.references:
            w(f"- **References:** {'; '.join(c.references)}")
        w(f"- **Owner:** {c.owner} · **Effort:** {c.effort}")
        if c.needs_context:
            w("- **Needs context:** record the data's retention period and sensitivity to refine this priority")
        if c.limitations:
            w(f"- **Caveats:** {'; '.join(c.limitations[:4])}")
        w("")

    # 4. what was verified (P4 observations - compact, never mixed into the findings)
    w("## 4. What was verified\n")
    verified = model.verified_observations(m)
    if verified:
        w(_table(["Observed", "Endpoints", "Caveats"], [[t, n, cav] for t, n, cav in verified]))
        w("Positive observations are proof of what was checked - no asset is labelled ready or quantum-safe.\n")
    else:
        w("_No positive observations in this run._\n")

    # 5. remediation plan
    w("## 5. Remediation plan\n")
    plan = remediation_plan(cards)
    if plan:
        for phase in plan:
            w(f"### {phase['label']}\n")
            w(_table(["ID", "Severity", "Title", "Affected", "Owner", "Effort"],
                     [[c.id, f"{c.tier} {c.tier_label}", c.title, len(c.affected), c.owner, c.effort] for c in phase["cards"]]))
    else:
        w("_No remediation actions in this run._\n")

    # 6. PQC readiness
    w("## 6. PQC readiness\n")
    cls, bl = _readiness_blocks(run)
    w(_table(["Class", "Assets"], cls))
    w("No asset is labelled ready or quantum-safe: 'uses_pqc'/'hybrid' require OBSERVED use.\n")
    if bl:
        w("Readiness blockers (count x reason, 3 example assets each)\n")
        w(_table(["Blocker", "Assets", "Examples"], [[k, n, _capped(ex, 3, "run.json")] for k, n, ex in bl]))
    w("")

    # 7. coverage and limitations
    w("## 7. Coverage and limitations\n")
    if m.causes:
        w(_table(["Cause", "Endpoints", "Meaning", "What to do"],
                 [[c["cause"], c["count"], c["meaning"], c["what_to_do"]] for c in m.causes]))
        for c in m.causes:
            w(f"- **{c['cause']}** ({c['count']}): {_capped(c['assets'], 10, 'coverage.csv')}")
    else:
        w("_Every asset in scope was fully assessed by the methods that apply to it (permanent blind spots still apply)._\n")
    cdn = core.cdn_fronted(run)
    if cdn:
        w("### CDN-fronted endpoints\n")
        w(_table(["Provider", "Endpoints", "Matched ranges"],
                 [[r["provider"], len(r["endpoints"]), _capped(r["matched_cidrs"], 4, "run.json")] for r in cdn]))
        w("The TLS results for these endpoints describe the CDN edge, not the origin server behind it.\n")
    clusters = [core.kubernetes_cluster_report(run, a) for a in run.assets.values() if a.type == "k8s_cluster"]
    for k in clusters:
        w(k8s_markdown(k))
    w(f"\n{_hndl_statement(m)}\n")
    if run.blind_spots:
        w("### Permanent blind spots\n")
        for b in model.blind_spot_blocks(run):
            w(f"- **{b['id']}:** {b['description']}")
            w(f"  Impact: {b['impact']}")
    w("")

    # appendices
    w("## Appendix A: severity method\n")
    w("Severity is a rule table; every finding carries exactly one rule. External and internal tiers are stated once, here.\n")
    for tab in model.definition_tables():
        w(f"\n### {tab['title']}\n")
        w(_table(tab["headers"], [list(r) for r in tab["rows"]]) + "\n")
    w("## Appendix B: certificates\n")
    if not m.certs:
        w("_No certificate was recorded in this run: no endpoint completed a TLS handshake that returned a certificate chain._\n")
    else:
      w(_table(["Certificate", "Role", "Issuer", "Valid until", "Endpoints", "Severity", "Trust path", "Owner"],
             [[c.name, c.role, c.issuer_cn, c.valid_until, len(c.endpoints), c.tier, model.trust_text(c.trust_status),
               model.cert_owner_text(m, c)] for c in m.certs[:60]]))
    if len(m.certs) > 60:
        w(f"showing 60 of {len(m.certs)} - full list in inventory.csv\n")
    w("## Appendix C: per-asset index\n")
    ai = _asset_index_rows(m)
    if ai:
        w(_table(["Endpoints", "P0-P2 findings", "P3 groups"], ai))
    else:
        w("_No P0-P3 findings._")
    w("")
    return "\n".join(o) + "\n"


# ------------------------------------------------------------------ markdown: summary.md (one page)

def summary_markdown(run: RunResult, bundle: dict | None = None, classification: str = "Confidential") -> str:
    m = build_model(run)
    cards = build_cards(m)
    o: list[str] = []
    w = o.append
    profile = run.scope.get("policy_profile", "nist-ir-8547")
    w("# PQC Atlas - one-page summary\n")
    w(f"Scope **{_scope_title(run)}** · {run.started[:10]} · report `{run.run_id}` · {run.tool_version} · KB {run.kb_version} · profile **{profile}** · **{classification}**\n")
    w("Results depend on the scanning machine's DNS and trust stores. Findings are observed/configured/declared facts; "
      "no asset is labelled ready or quantum-safe.\n")
    cc = m.counts["coverage"]
    assessed, not_reached = cc["assessed"], cc["not_reached"]
    w("## At a glance\n")
    w(_table(["", "Count"], [["endpoints probed", cc["probed"]], ["fully assessed", assessed], ["not reached", not_reached]]
             + [[f"{t} {lbl} finding groups", groups] for t, lbl, groups, _eps in _severity_tiles(m)]))
    w("## Top actions\n")
    acts = _top_actions(cards, 5)
    if acts:
        for i, c in enumerate(acts, 1):
            w(f"{i}. **[{c.tier} {c.tier_label}] {c.id} {c.title}** - {c.short_action}")
    else:
        w("_No P0-P2 finding groups in this run._")
    w("\n## What this report cannot tell you\n")
    for b in _cannot_tell(m, 3):
        w(f"- {b}")
    w("\nFull detail: `report.md`, `report.html`, `inventory.csv`, `run.json`.\n")
    return "\n".join(o) + "\n"


# ------------------------------------------------------------------ HTML: the one template

_CSS = """
:root{--accent:#2b4c7e;--accent2:#14736b;--ink:#1b1f23;--muted:#57606a;--line:#d8dee4}
*{box-sizing:border-box}
body{font:13.5px/1.55 system-ui,'Segoe UI',sans-serif;margin:0;color:var(--ink);background:#fff}
main{max-width:210mm;margin:0 auto;padding:0 10mm}
@media screen{body{background:#f2f4f6}main{background:#fff;margin:24px auto;padding:24px 32px;box-shadow:0 1px 4px rgba(0,0,0,.12);border-radius:6px}}
h1{font-size:1.45rem;margin:.2rem 0;color:var(--accent)}
h2{font-size:1.15rem;color:var(--accent);border-bottom:2px solid var(--accent);padding-bottom:.2rem;margin:1.6rem 0 .7rem}
h3{font-size:1rem;margin:1rem 0 .4rem;color:var(--ink)}
p{margin:.4rem 0}
table{border-collapse:collapse;width:100%;font-size:11.5px;margin:.5rem 0 1rem}
th,td{border:1px solid var(--line);padding:4px 7px;text-align:left;vertical-align:top}
th{background:#eef2f6;color:var(--accent)}
td a[href^="#PQA"]{white-space:nowrap}
td,th{overflow-wrap:break-word}
.cid{color:var(--accent);font-weight:700}
code{background:#eef2f6;border-radius:3px;padding:0 3px}
/* cover */
.cover{padding-top:34mm;gap:.4rem}
.cover .logo svg{width:88px;height:88px}
.cover .brand{font-size:1.1rem;letter-spacing:.14em;text-transform:uppercase;color:var(--accent2);font-weight:700}
.cover h1{font-size:2rem;margin:.2rem 0}
.cover .meta{margin-top:1.2rem;font-size:.95rem;line-height:1.9}
.cover .meta b{display:inline-block;min-width:34mm;color:var(--muted);font-weight:600}
.cover .classification{margin-top:2rem;border:1.5px solid var(--accent);color:var(--accent);display:inline-block;padding:.35rem 1.2rem;font-weight:700;letter-spacing:.18em;border-radius:3px}
/* tiles */
.tiles{display:flex;gap:.6rem;flex-wrap:wrap;margin:.7rem 0 .8rem}
.tile{border:1.5px solid;border-radius:6px;padding:.55rem 1rem;min-width:7.2rem}
.tile b{font-size:1.5rem;display:block}
.tile span{font-size:11px;font-weight:600}
/* badges: severity colours always with text labels */
.badge{display:inline-block;padding:0 .5em;border:1.5px solid;border-radius:.6em;font-size:11px;font-weight:700;white-space:nowrap}
/* cards */
.card{border:1px solid var(--line);border-left-width:5px;border-radius:5px;padding:.7rem .95rem;margin:.8rem 0;break-inside:avoid;page-break-inside:avoid}
.card h3{margin:.1rem 0 .4rem;font-size:1.02rem}
.card .kv{font-size:12px;margin:.25rem 0}
.card .kv b{color:var(--accent)}
.card ol,.card ul{margin:.25rem 0 .25rem 1.1rem;padding:0}
.card .eps{font-size:11.5px;color:var(--muted)}
.card .refs{font-size:11px;color:var(--muted)}
.warn{background:#fff8c5;border:1px solid #d4a72c;padding:.55rem .8rem;margin:.6rem 0;border-radius:5px;font-size:12.5px}
.muted{color:var(--muted);font-size:12px}
.stats{display:flex;gap:.6rem;margin:.5rem 0}
.stats div{flex:1;border:1px solid var(--line);border-radius:6px;padding:.35rem .7rem}
.stats b{font-size:1.35rem;display:block;color:var(--accent)}
.stats span{font-size:12px;color:var(--muted)}
.callout{background:#fff8c5;border:1px solid #d4a72c;border-radius:4px;padding:.3rem .55rem}
/* print: body text >= 11pt, tables >= 10pt - everywhere, including the elements that set their own screen size */
@media print{
  body{font-size:11pt;line-height:1.45}
  .noprint{display:none!important}
  main{max-width:none;margin:0;padding:0}
  .cover{break-after:page;page-break-after:always}
  section{margin-top:1.2rem}
  #details,#appendix-method{break-before:page;page-break-before:always}   /* only the big parts start a page: short sections flow, no near-empty pages */
  #summary{break-inside:avoid-page}
  /* cards may break across pages (no big blank gaps); the heading always stays with its first lines */
  .card{padding:.5rem .7rem;margin:.5rem 0;break-inside:auto;page-break-inside:auto}
  .card h3{break-after:avoid;page-break-after:avoid;margin:0 0 .25rem;font-size:12pt}
  .card .kv,.card .kv + ul,.card .kv + ol{orphans:3;widows:3}
  .card .kv{break-after:avoid;page-break-after:avoid}
  .card li{break-inside:avoid;page-break-inside:avoid}
  .card ol,.card ul{margin:.15rem 0 .15rem 1rem}
  .card ol li,.card ul li{margin:0;padding:0}
  .card .kv{font-size:11pt;margin:.18rem 0}
  .card .eps,.card .refs,.muted,.stats span{font-size:11pt}
  .badge,.tile span,code{font-size:10pt}
  .warn{font-size:11pt}
  table{font-size:10pt;margin:.35rem 0 .7rem}
  th,td{padding:3px 6px}
  tr{break-inside:avoid;page-break-inside:avoid}
  thead{display:table-header-group}
  h2,h3{break-after:avoid;page-break-after:avoid}
  a{color:inherit;text-decoration:none}
  .tiles{flex-wrap:nowrap;gap:.35rem}
  .tile{min-width:0;flex:1;padding:.35rem .5rem}
  .tile b{font-size:1.25rem}
}
@page{
  size:A4;margin:19mm 18mm 20mm 18mm;
  @top-center{content:"PQC Atlas - Cryptography Readiness Report";font-size:8pt;color:#6b7280}
  @bottom-left{content:"__CLASSIFICATION__";font-size:8pt;color:#6b7280}
  @bottom-right{content:"Page " counter(page) " of " counter(pages);font-size:8pt;color:#6b7280}
}
.controls{margin:.3rem 0 1rem}
.controls input,.controls .chip{margin:0 .3rem .2rem 0;padding:4px 9px;font-size:12.5px}
.chip{border:1px solid var(--line);background:#eef2f6;border-radius:11px;cursor:pointer}
.chip[aria-pressed="true"]{background:var(--accent);color:#fff;border-color:var(--accent)}
"""


def html_report(run: RunResult, bundle: dict | None = None, interactive: bool = True, classification: str = "Confidential") -> str:
    """One self-contained offline HTML file: cover, executive summary, findings table, finding
    cards, remediation plan, PQC readiness, coverage and limitations, appendices. interactive=True
    (the CLI's local report.html) adds the screen-only search controls; interactive=False omits
    every script (the hub's printable report / PDF, served under a CSP that blocks them)."""
    m = build_model(run)
    cards = build_cards(m)
    plan = remediation_plan(cards)
    e = lambda v: html.escape(str(v if v is not None else ""), quote=True)  # every scan-derived value goes through this
    css = _CSS.replace("__CLASSIFICATION__", classification.replace('"', ""))

    def badge(tier: str) -> str:
        fg, bg = TIER_COLORS.get(tier, (ACCENT, "#eef2f6"))
        label = model.SEVERITY_LABELS_LOCAL.get(tier, tier)
        return (f'<span class="badge" style="color:{fg};border-color:{fg};background:{bg}">'
                f'{e(tier)} {e(label)}</span>')

    def tbl(head: list, rows: list[list]) -> str:
        if not rows:
            return "<p class='muted'>none</p>"
        th = "".join(f'<th scope="col">{e(h)}</th>' for h in head)
        trs = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
        return f"<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>"

    cc = m.counts["coverage"]
    assessed, partial, not_reached = cc["assessed"], cc["partial"], cc["not_reached"]
    profile = run.scope.get("policy_profile", "nist-ir-8547")
    notes = model.report_notes(run, m)
    cannot = "".join(f"<li>{e(b)}</li>" for b in _cannot_tell(m, 3))
    stats_html = ('<div class="stats">' + "".join(f'<div><b>{v}</b><span>{e(k)}</span></div>' for k, v in
                  [("endpoints probed", cc["probed"]), ("fully assessed", assessed), ("partially assessed", partial), ("not reached", not_reached)]) + "</div>")

    # ---- cover
    tiles = "".join(
        f'<div class="tile" style="border-color:{TIER_COLORS[t][0]};background:{TIER_COLORS[t][1]}">'
        f'<b style="color:{TIER_COLORS[t][0]}">{groups}</b><span style="color:{TIER_COLORS[t][0]}">{e(t)} {e(lbl)} group{"s" if groups != 1 else ""}</span></div>'
        for t, lbl, groups, _eps in _severity_tiles(m))

    # ---- findings table rows
    frows = [[f'<a href="#{e(c.id)}">{e(c.id)}</a>', badge(c.tier), e(c.title), len(c.affected), e(c.owner), e(c.effort)]
             for c in cards]

    # ---- cards
    def card_html(c) -> str:
        fg, bg = TIER_COLORS.get(c.tier, (ACCENT, "#eef2f6"))
        eps = _capped(c.affected, 14, "inventory.csv", md=False)
        body = f'<p class="kv"><b>Rule:</b> {e(c.rule_label)}</p>'
        if c.description:
            body += f'<p class="kv"><b>Description:</b> {e(c.description)}</p>'
        if c.impact:
            body += f'<p class="kv"><b>Impact:</b> {e(_impact_text(c.impact))}</p>'
        if c.evidence:
            body += '<p class="kv"><b>Observed evidence:</b></p><ul>' + "".join(f"<li>{e(x)}</li>" for x in c.evidence[:8]) + "</ul>"
        body += f'<p class="kv"><b>Affected endpoints ({len(c.affected)}):</b> <span class="eps">{eps}</span></p>'
        if c.before_change:
            body += f'<p class="kv callout"><b>Before you change anything:</b> {e(c.before_change)}</p>'
        if c.where_to_fix:
            body += '<p class="kv"><b>Where to fix:</b></p><ul>' + "".join(f"<li>{e(x)}</li>" for x in c.where_to_fix) + "</ul>"
        if c.remediation:
            body += '<p class="kv"><b>Remediation:</b></p><ol>' + "".join(f"<li>{e(s)}</li>" for s in c.remediation) + "</ol>"
        if c.verify:
            body += '<p class="kv"><b>How to verify:</b></p><ul>' + "".join(f"<li>{e(v)}</li>" for v in c.verify[:4]) + "</ul>"
        if c.references:
            body += f'<p class="kv"><b>References:</b> <span class="refs">{e("; ".join(c.references))}</span></p>'
        body += f'<p class="kv"><b>Owner:</b> {e(c.owner)} &nbsp;·&nbsp; <b>Effort:</b> {e(c.effort)}</p>'
        if c.needs_context:
            body += '<p class="kv"><b>Needs context:</b> record the data\'s retention period and sensitivity to refine this priority</p>'
        if c.limitations:
            body += '<p class="kv"><b>Caveats:</b></p><ul>' + "".join(f"<li>{e(x)}</li>" for x in c.limitations[:4]) + "</ul>"
        return (f'<article class="card" id="{e(c.id)}" data-tier="{e(c.tier)}" '
                f'data-text="{e((c.title + " " + " ".join(c.evidence)).lower())}" '
                f'style="border-left-color:{fg}">'
                f'<h3>{badge(c.tier)} <span class="cid">{e(c.id)}</span> {e(c.title)}</h3>{body}</article>')

    # ---- what was verified (P4 observations, compact - never mixed into the findings)
    verified = model.verified_observations(m)
    verified_html = tbl(["Observed", "Endpoints", "Caveats"],
                         [[e(t), n, e(cav) or "—"] for t, n, cav in verified]) if verified \
        else "<p class='muted'>No positive observations in this run.</p>"

    # ---- remediation plan
    plan_html = "".join(
        f'<h3>{e(p["label"])} ({len(p["cards"])} item{"s" if len(p["cards"]) != 1 else ""})</h3>'
        + tbl(["ID", "Severity", "Title", "Affected", "Owner", "Effort"],
              [[f'<a href="#{e(c.id)}">{e(c.id)}</a>', badge(c.tier), e(c.title), len(c.affected), e(c.owner), e(c.effort)]
               for c in p["cards"]])
        for p in plan) or "<p class='muted'>No remediation actions in this run.</p>"

    # ---- readiness
    cls, bl = _readiness_blocks(run)
    ready_html = tbl(["Class", "Assets"], [[e(k), v] for k, v in cls])
    ready_html += "<p class='muted'>No asset is labelled ready or quantum-safe: 'uses_pqc'/'hybrid' require OBSERVED use.</p>"
    if bl:
        ready_html += "<h3>Readiness blockers</h3>" + tbl(
            ["Blocker", "Assets", "Examples"],
            [[e(k), v, e(", ".join(x[:3])) + (f" … showing 3 of {len(x)}; full list in run.json" if len(x) > 3 else "")]
             for k, v, x in bl])

    # ---- coverage
    if m.causes:
        coverage_html = tbl(["Cause", "Endpoints", "Meaning", "What to do"],
                             [[e(c["cause"]), c["count"], e(c["meaning"]), e(c["what_to_do"])] for c in m.causes])
        coverage_html += "<ul>" + "".join(
            f"<li><b>{e(c['cause'])}</b> ({c['count']}): {e(', '.join(c['assets'][:10]))}"
            + (f" … showing 10 of {len(c['assets'])}; full list in coverage.csv" if len(c["assets"]) > 10 else "") + "</li>"
            for c in m.causes) + "</ul>"
    else:
        coverage_html = "<p class='muted'>Every asset in scope was fully assessed by the methods that apply to it (permanent blind spots still apply).</p>"
    cdn = core.cdn_fronted(run)
    if cdn:
        coverage_html += ("<h3>CDN-fronted endpoints</h3>"
                          + tbl(["Provider", "Endpoints", "Matched ranges"],
                                [[e(r["provider"]), len(r["endpoints"]),
                                  e(", ".join(r["matched_cidrs"][:4])) + (f" … showing 4 of {len(r['matched_cidrs'])}; full list in run.json" if len(r["matched_cidrs"]) > 4 else "")]
                                 for r in cdn])
                          + "<p class='muted'>The TLS results for these endpoints describe the CDN edge, not the origin server behind it.</p>")
    blind = "".join(f"<li><b>{e(b['id'])}:</b> {e(b['description'])}<br>Impact: {e(b['impact'])}</li>"
                    for b in model.blind_spot_blocks(run))

    # ---- appendices
    def_tables_html = "".join(f"<h3>{e(t['title'])}</h3>" + tbl(t["headers"], [[e(str(c)) for c in r] for r in t["rows"]])
                              for t in model.definition_tables())
    cert_rows = [[e(c.name), e(c.role), e(c.issuer_cn), e(c.valid_until), len(c.endpoints), badge(c.tier),
                  e(model.trust_text(c.trust_status)), e(model.cert_owner_text(m, c))] for c in m.certs[:60]]
    certs_html = tbl(["Certificate", "Role", "Issuer", "Valid until", "Endpoints", "Severity", "Trust path", "Owner"], cert_rows) if cert_rows \
        else "<p class='muted'>No certificate was recorded in this run: no endpoint completed a TLS handshake that returned a certificate chain.</p>"
    if len(m.certs) > 60:
        certs_html += f"<p class='muted'>showing 60 of {len(m.certs)} - full list in inventory.csv</p>"
    ai = _asset_index_rows(m)
    byasset_html = tbl(["Endpoints", "P0-P2 findings", "P3 groups"], [[e(x) for x in r] for r in ai]) if ai \
        else "<p class='muted'>No P0-P3 findings.</p>"

    # ---- top actions
    acts = _top_actions(cards)
    if acts:
        top_html = "<ol>" + "".join(
            f"<li>{badge(c.tier)} <b>{e(c.id)}</b> {e(c.title)}<br>{e(c.short_action)}</li>" for c in acts) + "</ol>"
    else:
        top_html = "<p class='muted'>No P0-P2 finding groups in this run.</p>"

    controls = ("<div class=\"controls noprint\"><input id=\"fq\" type=\"search\" placeholder=\"search findings\" size=\"34\" aria-label=\"Search findings\">"
                + "<span role=\"group\" aria-label=\"Filter by tier\">" + "".join(f"<button class='chip' data-chip='{t}' aria-pressed='false'>{t}</button>" for t in ("P0", "P1", "P2", "P3", "P4")) + "</span></div>")
    script = ("<script>\n(function(){"
              "var q=document.getElementById('fq');if(q)q.addEventListener('input',function(){"
              "var t=q.value.toLowerCase();document.querySelectorAll('.card').forEach(function(c){"
              "c.style.display=(!t||c.getAttribute('data-text').indexOf(t)>=0)?'':'none';});});"
              "var chips=document.querySelectorAll('.chip');chips.forEach(function(c){c.addEventListener('click',function(){"
              "var on=c.getAttribute('aria-pressed')==='true';c.setAttribute('aria-pressed',on?'false':'true');"
              "var want={};chips.forEach(function(x){if(x.getAttribute('aria-pressed')==='true')want[x.getAttribute('data-chip')]=1;});"
              "document.querySelectorAll('.card').forEach(function(c){"
              "var ok=!Object.keys(want).length||want[c.getAttribute('data-tier')];c.style.display=ok?'':'none';});});});"
              "})();\n</script>")

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(f'PQC Atlas - Cryptography Readiness Report - {_scope_title(run)}')}</title><style>{css}</style></head><body>
<main>
<div class="cover" id="cover">
  <div class="logo">{_logo_svg()}</div>
  <div class="brand">PQC Atlas</div>
  <h1>Cryptography Readiness Report</h1>
  <div class="meta">
    <div><b>Scope</b> {e(_scope_title(run))}</div>
    <div><b>Scan date</b> {e(run.started[:10])}</div>
    <div><b>Report ID</b> <code>{e(run.run_id)}</code></div>
    <div><b>Tool</b> {e(run.tool_version)} · knowledge base {e(run.kb_version)}</div>
    <div><b>Timeline profile</b> {e(profile)}</div>
  </div>
  <div class="classification">{e(classification.upper())}</div>
  <p class="muted">Results depend on the scanning machine's DNS resolution and trust stores; a different vantage point can see different answers.</p>
</div>

<section id="summary">
<h2>1. Executive summary</h2>
{f'<div class="warn">{e(notes["group"])}</div>' if notes.get("group") else ''}
{f'<div class="warn">{e(notes["membership_changed"])}</div>' if notes.get("membership_changed") else ''}
<p>What was checked, what matters, and what was not checked. Counts are distinct finding groups; affected endpoints are listed separately - occurrences are never counted as separate risks.</p>
{stats_html}
<h3>Severity of the finding groups</h3>
<div class="tiles">{tiles}</div>
{_svg_bar_chart(m)}
<h3>Top actions</h3>
{top_html}
<h3>What this report cannot tell you</h3>
<ul>{cannot}</ul>
</section>

<section id="findings">
<h2>2. Findings</h2>
{tbl(["ID", "Severity", "Title", "Affected", "Owner", "Effort"], frows)}
</section>

<section id="details">
<h2>3. Finding details</h2>
{controls if interactive else ""}
{"".join(card_html(c) for c in cards)}
</section>

<section id="verified">
<h2>4. What was verified</h2>
<p>Positive observations: proof of what was checked - no asset is labelled ready or quantum-safe.</p>
{verified_html}
</section>

<section id="plan">
<h2>5. Remediation plan</h2>
<p>Sequenced by severity; the PQC roadmap holds the quantum-migration items. The scanner performs no changes (read-only).</p>
{plan_html}
</section>

<section id="readiness">
<h2>6. PQC readiness</h2>
{ready_html}
</section>

<section id="coverage">
<h2>7. Coverage and limitations</h2>
{coverage_html}
<p>{e(_hndl_statement(m))}</p>
{('<h3>Permanent blind spots</h3><ul>' + blind + '</ul>') if blind else ''}
</section>

<section id="appendix-method">
<h2>Appendix A: severity method</h2>
<p>Severity is a rule table; every finding carries exactly one rule. External and internal tiers are stated once, in the Severity rules table.</p>
{def_tables_html}
</section>

<section id="appendix-certs">
<h2>Appendix B: certificates</h2>
{certs_html}
</section>

<section id="appendix-assets">
<h2>Appendix C: per-asset index</h2>
<p class="muted">Assets grouped by their P0-P2 finding set plus the number of P3 groups; full per-asset detail is in inventory.csv.</p>
{byasset_html}
</section>

<footer class="muted">Generated by {e(TOOL_NAME + ' ' + __version__)}. Read-only assessment; no target was modified. {e(classification)}.</footer>
</main>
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
