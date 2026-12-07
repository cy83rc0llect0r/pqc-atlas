"""Printable report: one self-contained, script-free page (the hub's content-security policy blocks inline scripts, and a print page needs none).
Layout: summary, what could not be checked, findings grouped per asset and per service, the latest plain-language report. Print to PDF from the browser."""
from __future__ import annotations

import html
import re
from collections import Counter

from .. import __version__
from ..model import now_iso
from . import llm as LLM
from . import service as S

E = html.escape
COV = {"assessed": "Fully assessed", "partially_assessed": "Partly assessed", "not_assessed": "Not assessed", "inaccessible": "Not reachable", "assessment_failed": "Failed", "unknown": "Unknown"}


MISSING = {"runtime.observation": "The running system was not observed", "appliance.negotiation": "Live behaviour of the device was not tested", "cdn.origin_tls": "The origin side was not checked",
           "cdn.origin_discovery": "Origins were not fully identified", "cdn.edge_config": "Edge settings are incomplete", "artifact.parse": "The file could not be read", "cloud.inventory": "The cloud inventory is incomplete"}


def _missing(m) -> str:
    return MISSING.get(str(m), str(m).replace(".", " ").replace("_", " ").capitalize())


def _inline(t: str) -> str:
    t = E(t)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    return re.sub(r"(?<![*\w])\*([^*\s][^*]*)\*", r"<em>\1</em>", t)


def md_html(text: str) -> str:
    """Small Markdown -> HTML (headings, lists, tables, code, emphasis). Everything is escaped first."""
    out, lines, i = [], (text or "").replace("\r", "").split("\n"), 0
    while i < len(lines):
        l = lines[i]
        if not l.strip():
            i += 1
        elif l.startswith("```"):
            buf, i = [], i + 1
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i]); i += 1
            i += 1
            out.append(f"<pre>{E(chr(10).join(buf))}</pre>")
        elif re.match(r"^#{1,6}\s", l):
            n = min(len(l) - len(l.lstrip('#')) + 1, 5)
            out.append(f"<h{n}>{_inline(l.lstrip('#').strip())}</h{n}>"); i += 1
        elif re.match(r"^\s*\|.*\|\s*$", l) and i + 1 < len(lines) and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1]):
            cells = lambda r: [c.strip() for c in r.strip().strip("|").split("|")]  # noqa: E731
            head, i, rows = cells(l), i + 2, []
            while i < len(lines) and re.match(r"^\s*\|.*\|\s*$", lines[i]):
                rows.append(cells(lines[i])); i += 1
            out.append("<table><thead><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in head) + "</tr></thead><tbody>" + "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>")
        elif re.match(r"^\s*([-*+]|\d+[.)])\s+", l):
            ordered, items = bool(re.match(r"^\s*\d", l)), []
            while i < len(lines) and re.match(r"^\s*([-*+]|\d+[.)])\s+", lines[i]):
                items.append("<li>" + _inline(re.sub(r"^\s*([-*+]|\d+[.)])\s+", "", lines[i])) + "</li>"); i += 1
            out.append(("<ol>" if ordered else "<ul>") + "".join(items) + ("</ol>" if ordered else "</ul>"))
        else:
            para = []
            while i < len(lines) and lines[i].strip() and not re.match(r"^(#{1,6}\s|```|\s*([-*+]|\d+[.)])\s)", lines[i]):
                para.append(lines[i]); i += 1
            out.append("<p>" + _inline(" ".join(para)) + "</p>")
    return "\n".join(out)


def merge(items: list[dict]) -> list[dict]:
    """'X advertised: a' and 'X advertised: b' with the same priority and status are one row: 'X advertised: a, b'."""
    groups: dict = {}
    for f in items:
        t = f.get("title") or ""
        pre, sep, val = t.rpartition(": ")
        key = (pre, f.get("priority"), f.get("status")) if sep and len(val) < 60 else (t, f["id"], "")
        groups.setdefault(key, []).append((f, val if sep and len(val) < 60 else ""))
    out = []
    for (pre, _p, _s), g in groups.items():
        f0 = g[0][0]
        vals = [v for _, v in g if v]
        out.append({**f0, "title": f"{pre}: {', '.join(dict.fromkeys(vals))}" if len(g) > 1 and vals else f0["title"], "count": len(g)})
    return out


def html_report(ws, title: str = "Cryptography readiness report") -> str:
    d = S.dashboard(ws)
    f = S.list_findings(ws, limit=2000)["items"]
    cov = S.coverage_view(ws)
    reps = LLM.reports(ws)
    prio = d["open_by_priority"]
    tiles = [(d["assets_top_level"], "Assets"), (sum(prio.values()), "Open findings"), (d["coverage"].get("assessed", 0), "Fully assessed"),
             (sum(v for k, v in d["coverage"].items() if k != "assessed"), "Not fully assessed")]
    groups: dict = {}
    for x in f:
        groups.setdefault(x["group_id"], {"name": x["group_name"], "items": []})["items"].append(x)
    body = []
    for gid, g in sorted(groups.items(), key=lambda kv: min(str(x.get("priority")) for x in kv[1]["items"])):
        cards: dict = {}
        for x in g["items"]:
            cards.setdefault(x["card"], []).append(x)
        body.append(f'<section class="asset"><h3>{E(g["name"])} <span class="n">{len(g["items"])} findings</span></h3>')
        for cname, its in cards.items():
            # Built outside the row template on purpose: the row is a single-quoted
            # f-string, so a nested f-string cannot contain either quote type inside
            # its braces on Python 3.11 (PEP 701 lifted that in 3.12 only).
            def count_span(x):
                return f' <span class=n>({x["count"]} values)</span>' if x["count"] > 1 else ""
            cdn_badges = lambda x: "".join(f' <span class="badge b-cdn">behind {E(p)}</span>' for p in (x.get("cdn") or []))
            rows = "".join(f'<tr><td class="p p-{E(str(x.get("priority")))}">{E(str(x.get("priority")))}</td><td>{E(x["title"])}{count_span(x)}{cdn_badges(x)}</td><td>{E(str(x.get("status", "")).replace("_", " "))}</td></tr>' for x in merge(its))
            caveats = sorted({l for x in its for l in (x.get("limitations") or [])})
            note = f'<div class="note">Caveats: {E("; ".join(caveats))}</div>' if caveats else ""
            body.append(f'<div class="card"><h4>{E(cname)}</h4><table><thead><tr><th>Priority</th><th>Finding</th><th>Status</th></tr></thead><tbody>{rows}</tbody></table>{note}</div>')
        body.append("</section>")
    gaps = [a for a in cov["assets"] if a["status"] != "assessed"]
    gap_rows = "".join(f'<tr><td>{E(a["name"])}</td><td>{E(COV.get(a["status"], a["status"]))}</td><td>{E("; ".join(_missing(m) for m in (a.get("missing_methods") or [])[:3]) or "Nothing has been observed yet")}</td></tr>' for a in gaps)
    cdn = S.cdn_fronted_findings(ws)
    cdn_html = ""
    if cdn:
        # Built outside the row template on purpose: the row is a single-quoted f-string, so a nested
        # f-string cannot contain a single quote inside its braces on Python 3.11 (PEP 701 lifted that in 3.12 only).
        cdn_rows = "".join(
            f'<tr><td>{E(r["provider"])}</td><td>{len(r["endpoints"])}<br><span class="note">{E(", ".join(r["endpoints"][:8]) + (" ..." if len(r["endpoints"]) > 8 else ""))}</span></td>'
            f'<td>{E(", ".join(r["matched_cidrs"][:6]) + (" ..." if len(r["matched_cidrs"]) > 6 else ""))}</td></tr>' for r in cdn)
        cdn_html = (f'<h2>CDN-fronted endpoints</h2><p class="note">Attribution is inferred from the providers&rsquo; published IP ranges, not proof of proxying: '
                    'the results for these endpoints describe the CDN edge, not the origin; each origin is a separate, unassessed target.</p>'
                    f'<table><thead><tr><th>Provider</th><th>Endpoints</th><th>Matched ranges</th></tr></thead><tbody>{cdn_rows}</tbody></table>')
        cdn_html = (f'<h2>CDN-fronted endpoints</h2><p class="note">Attribution is inferred from the providers&rsquo; published IP ranges, not proof of proxying: '
                    'the results for these endpoints describe the CDN edge, not the origin; each origin is a separate, unassessed target.</p>'
                    f'<table><thead><tr><th>Provider</th><th>Endpoints</th><th>Matched ranges</th><th>Snapshot</th></tr></thead><tbody>{cdn_rows}</tbody></table>')
    llm = (f'<h2>Plain-language summary</h2><p class="note">Written by {E(reps[0]["model"])} on {E(reps[0]["generated"][:10])}. It rewrites the findings below; it is not an assessment.</p>{md_html(reps[0]["text"])}') if reps else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{E(title)}</title><style>
body{{font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif;color:#1c2330;max-width:900px;margin:32px auto;padding:0 20px}}
h1{{font-size:26px;margin:0}}h2{{font-size:19px;margin:30px 0 8px;border-bottom:2px solid #e3e7ee;padding-bottom:4px}}h3{{font-size:16px;margin:22px 0 6px}}h4{{margin:0 0 6px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#556}}
.sub{{color:#667;margin:4px 0 18px}}.tiles{{display:flex;gap:12px;margin:14px 0}}.tile{{flex:1;border:1px solid #dde2ea;border-radius:10px;padding:10px 14px}}.tile b{{display:block;font-size:24px}}
table{{width:100%;border-collapse:collapse;margin:6px 0}}th,td{{text-align:left;padding:5px 8px;border-bottom:1px solid #edf0f4;vertical-align:top}}th{{font-size:12px;color:#667}}
.card{{border:1px solid #e3e7ee;border-radius:10px;padding:10px 14px;margin:10px 0;break-inside:avoid}}.n{{color:#778;font-weight:400;font-size:12px}}.note{{color:#667;font-size:12px}}
.p{{font-weight:700;white-space:nowrap}}.p-P0{{color:#b00020}}.p-P1{{color:#c2410c}}.p-P2{{color:#a16207}}code,pre{{background:#f3f5f9;border-radius:5px;padding:1px 5px}}pre{{padding:10px;overflow:auto}}
.foot{{margin-top:30px;color:#778;font-size:12px;border-top:1px solid #e3e7ee;padding-top:10px}}@media print{{body{{margin:0;max-width:none}}.asset{{break-inside:auto}}h2{{break-after:avoid}}}}
</style></head><body>
<h1>{E(title)}</h1><div class="sub">Generated {E(now_iso()[:16].replace("T", " "))} UTC · PQC Atlas {E(__version__)}</div>
<div class="tiles">{"".join(f'<div class="tile"><b>{n}</b>{E(l)}</div>' for n, l in tiles)}</div>
<p class="note">{E(d["statement"])}</p>
{llm}
<h2>What could not be checked</h2>
{f'<table><thead><tr><th>Asset</th><th>Coverage</th><th>What is missing</th></tr></thead><tbody>{gap_rows}</tbody></table>' if gaps else '<p>Every asset was fully checked.</p>'}
{cdn_html}
<h2>Findings by asset</h2>
{"".join(body) or "<p>No open findings.</p>"}
<div class="foot">No finding does not mean secure or quantum-ready: check what was and was not assessed. This report never contains keys, tokens or configuration contents.</div>
</body></html>"""
