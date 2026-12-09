"""Printable report: the redesigned report.html in script-free mode (the hub's CSP blocks inline
scripts), plus the latest plain-language (LLM) report injected after the header. Print to PDF from the browser."""
from __future__ import annotations

import html
import re
from collections import Counter

from ..reports import render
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


def html_report(ws, title: str = "Cryptography readiness report") -> str:
    """The hub's printable report: the redesigned report.html (reports/render.py) in STATIC mode -
    no inline scripts, because the hub serves pages under a CSP that blocks them; collapsible lists
    are native <details> and the print stylesheet works either way. The latest plain-language
    (LLM) report, if one exists, is injected after the header: it rewrites the findings, it is not
    an assessment."""
    run = S.current_run(ws, include_closed=False)
    html = render.html_report(run, interactive=False)
    reps = LLM.reports(ws)
    if reps:
        llm = ('<section id="plainlanguage"><h2>Plain-language summary</h2>'
               f'<p class="note">Written by {E(reps[0]["model"])} on {E(reps[0]["generated"][:10])}. It rewrites the findings below; it is not an assessment.</p>'
               + md_html(reps[0]["text"]) + "</section>")
        html = html.replace("</header>", "</header>" + llm, 1)
    return html
