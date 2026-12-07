"""Markdown and static-HTML renderers (no external assets; the HTML works offline and filters the inventory client-side)."""
from __future__ import annotations

import html
import json

from .. import TOOL_NAME, __version__
from ..run import RunResult
from . import core


def _c(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")[:220]


def _table(head: list[str], rows: list[list]) -> str:
    if not rows:
        return "_none_\n"
    return "| " + " | ".join(head) + " |\n|" + "|".join("---" for _ in head) + "|\n" + "\n".join("| " + " | ".join(_c(x) for x in r) + " |" for r in rows) + "\n"


def _assetcell(r: dict) -> str:
    """Asset cell for report tables: the CDN-edge attribution travels with the finding into every report."""
    return r["asset_name"] + (f" [behind {r['cdn_provider']} edge]" if r.get("cdn_provider") else "")


def markdown(run: RunResult, bundle: dict | None = None, inventory_limit: int = 150) -> str:
    b = bundle or core.build_all(run)
    S, R, K, C, M = b["summary"], b["readiness"], b["risk"], b["coverage"], b["roadmap"]
    o = []
    w = o.append
    w(f"# Post-Quantum Cryptography Discovery & Readiness Report\n\n_Run `{run.run_id}` - scope `{run.scope_name}` - {run.started} to {run.finished} - {run.tool_version}, KB {run.kb_version}_\n")
    w("> **How to read this report.** Findings state what was *observed, configured or declared* - never inferred from package installation. A PQC-capable library, TLS 1.3 or AES-256 is **not** evidence of post-quantum security, and an asset with no classical algorithm found is **not** labelled ready. Coverage gaps below are part of the result.\n")
    w("## 1. Executive summary\n")
    w(f"- Assets discovered: **{S['assets']}**; findings: **{S['findings']}**; coverage gaps: **{S['gaps']}**")
    w(f"- Coverage status counts: {json.dumps(S['coverage_totals'])}")
    w(f"- PQC readiness (top-level assets): {json.dumps(S['readiness_summary'])}")
    w(f"- Post-quantum or hybrid algorithms **observed in actual use**: **{S['pq_observed_in_use']}**; classical public-key findings: **{S['classical_public_key_findings']}**")
    w(f"- Priority counts: {json.dumps(S['priority_counts'])}\n")
    w("## 2. PQC readiness (Report B)\n")
    w(R["statement"] + "\n")
    w(_table(["Class", "Meaning"], [[k, v] for k, v in R["classes"].items()]))
    w("\n" + _table(["Class", "Type", "Asset", "Coverage", "Why", "PQ scope by function", "Caveats"],
                    [[r["readiness_class"], r["asset_type"], r["asset_name"], r["coverage_status"], "; ".join(r["reasons"])[:160], json.dumps(r["pq_scope"]), "; ".join(r["caveats"])[:160]] for r in R["assets"]]))
    w("\n## 3. Risk report (Report C)\n")
    w(f"{K['timeline_statement']} HNDL planning horizon assumption: **{K['hndl_horizon_years_assumption']} years** (configurable). Dimensions are rated separately - there is no combined score ({K['methodology']}).\n")
    w("### Priority tiers by track\n" + _table(["Tier/track", "Findings"], [[k, v] for k, v in K["tier_counts"].items()]))
    w("\n### Top findings\n" + _table(["Prio", "Track", "Asset", "Algorithm", "Purpose", "Usage", "Classical", "Quantum", "HNDL", "Exposure", "Readiness", "Evidence", "Conf.", "Caveats"],
                                     [[r["priority"], r["track"], _assetcell(r), r["algorithm"], r["purpose"], r["usage_state"], r["classical_risk"], r["quantum_risk"], r["hndl"], r["operational_exposure"], r["migration_readiness"], r["evidence_quality"], r["confidence"], "; ".join(r.get("limitations") or [])] for r in K["top_findings"][:40]]))
    w("\n### Harvest-now-decrypt-later exposure (confidentiality mechanisms only)\n" + _table(["Asset", "Algorithm", "HNDL", "Exposure", "Usage", "Evidence"], [[_assetcell(r), r["algorithm"], r["hndl"], r["operational_exposure"], r["usage_state"], r["evidence_quality"]] for r in K["hndl_exposed"][:30]]))
    w("\n### By algorithm\n" + _table(["Algorithm", "Findings", "Assets", "Quantum class", "Highest priority"], [[r["algorithm"], r["findings"], r["assets"], r["quantum_class"], r["highest_priority"]] for r in K["by_algorithm"][:40]]))
    w("\n## 4. Coverage report (Report D)\n")
    w(C["methodology"] + "\n")
    w("### Asset coverage by type\n" + _table(["Asset type", "Status counts"], [[k, json.dumps(v)] for k, v in C["by_asset_type"].items()]))
    w("\n### Gaps (every asset not fully assessed)\n" + _table(["Type", "Asset", "Status", "Missing methods", "Why"], [[g["type"], g["asset"], g["status"], ", ".join(g["missing_methods"]), "; ".join(f"{p['method']}={p['result']}: {p.get('reason', '')[:90]}" for p in g["problems"][:3])] for g in C["gaps"]]))
    if C["required_categories_missing"]:
        w(f"\n**Required categories with zero discovered assets:** {', '.join(C['required_categories_missing'])}\n")
    if C.get("cdn_fronted"):
        w("\n### CDN-fronted endpoints (attributed from published IP ranges)\n")
        w(_table(["Provider", "Endpoints", "Matched ranges"],
                 [[r["provider"], f"{len(r['endpoints'])} scanned endpoint(s): " + ", ".join(r["endpoints"][:12]) + (" ..." if len(r["endpoints"]) > 12 else ""),
                   ", ".join(r["matched_cidrs"][:8]) + (" ..." if len(r["matched_cidrs"]) > 8 else "")] for r in C["cdn_fronted"]]))
        w("\nAttribution is inferred from the provider's published IP ranges (not proof of proxying): the results for these endpoints describe the CDN edge; each origin is a separate, unassessed target.\n")
    w("\n### Kubernetes / OpenShift clusters\n")
    for k in C["kubernetes_clusters"]:
        w(k8s_markdown(k))
    w("\n### Platform blind spots (always applicable)\n" + _table(["Blind spot", "Description", "Impact"], [[x["id"], x["description"], x["impact"]] for x in C["blind_spots"]]))
    w("\n### Assessed assets with no findings\n" + C["no_findings_statement"] + "\n" + _table(["Asset", "Type", "Status"], [[x["asset"], x["type"], x["status"]] for x in C["assessed_assets_with_no_findings"]]))
    if C["notes"]:
        w("\n### Run notes\n" + "\n".join(f"- {_c(n)}" for n in C["notes"]))
    w("\n## 5. Migration roadmap (Report E)\n\n" + M["statement"] + "\n")
    for p in M["phases"]:
        w(f"### Phase {p['phase']}: {p['name']}  ({p['findings']} finding group(s))\n")
        w("- Dependencies: " + "; ".join(p["dependencies"]) + "\n- Verification: " + "; ".join(p["verification"]))
        if p["items"]:
            w(_table(["Asset", "Algorithm", "Why"], [[i["asset"], i.get("algorithm", ""), i["why"]] for i in p["items"][:15]]))
    w("\n**Never:** " + "; ".join(M["never"]) + "\n")
    w(f"\n## 6. Inventory (Report A) - first {inventory_limit} rows (full, searchable inventory: `report.html`, `inventory.csv`, `run.json`)\n")
    w(_table(["Prio", "Asset", "Algorithm", "Purpose", "Params", "Usage", "Quantum class", "Readiness", "Evidence", "Location"],
             [[r["priority"], _assetcell(r), r["algorithm"], r["purpose"], r["params"], r["usage_state"], r["quantum_class"], r["migration_readiness"], r["evidence_quality"], r["location"]] for r in b["inventory"][:inventory_limit]]))
    return "\n".join(o) + "\n"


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


HTML_TMPL = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<style>body{{font:14px/1.45 system-ui,sans-serif;margin:1.5rem;color:#1b1f23}}h1,h2{{border-bottom:1px solid #d0d7de;padding-bottom:.3rem}}table{{border-collapse:collapse;width:100%;font-size:12.5px}}
th,td{{border:1px solid #d0d7de;padding:3px 6px;text-align:left;vertical-align:top}}th{{background:#f6f8fa;position:sticky;top:0;cursor:pointer}}.warn{{background:#fff8c5;border:1px solid #d4a72c;padding:.6rem;margin:.6rem 0}}
.P0,.P1{{background:#ffebe9}}.P2{{background:#fff1e5}}input,select{{margin:0 .5rem .5rem 0;padding:3px}}code{{background:#f6f8fa;padding:1px 4px}}pre{{white-space:pre-wrap;background:#f6f8fa;padding:.8rem;overflow:auto}}</style></head><body>
<h1>{title}</h1><div class="warn"><b>Read with care:</b> findings state what was observed, configured or declared. PQC-capable libraries, TLS 1.3 or AES-256 are not evidence of post-quantum security, and no asset is labelled "ready". Coverage gaps are part of the result.</div>
<p>Run <code>{run_id}</code> &middot; {started} &rarr; {finished} &middot; {tool} &middot; KB {kb}</p>
<h2>Searchable inventory (Report A)</h2>
<input id="q" placeholder="search asset / algorithm / location / title" size="44">
<select id="fp"><option value="">priority: any</option>{prios}</select><select id="fs"><option value="">PQC state: any</option>{states}</select><select id="fu"><option value="">usage: any</option>{usages}</select><select id="fa"><option value="">asset status: any</option>{astat}</select>
<span id="cnt"></span><div style="max-height:62vh;overflow:auto"><table id="inv"><thead><tr></tr></thead><tbody></tbody></table></div>
<h2>Report</h2><pre>{md}</pre>
<script id="data" type="application/json">{data}</script>
<script>
const rows=JSON.parse(document.getElementById('data').textContent);
const cols=["priority","asset_name","asset_type","asset_status","algorithm","purpose","params","pqc_state","usage_state","classical_risk","quantum_risk","hndl","operational_exposure","migration_readiness","evidence_quality","confidence","location","title"];
const th=document.querySelector('#inv thead tr');cols.forEach(c=>{{const e=document.createElement('th');e.textContent=c;e.onclick=()=>{{sortBy=c;asc=!asc;draw()}};th.appendChild(e)}});
let sortBy=null,asc=true;const tb=document.querySelector('#inv tbody');
function draw(){{const q=document.getElementById('q').value.toLowerCase(),fp=document.getElementById('fp').value,fs=document.getElementById('fs').value,fu=document.getElementById('fu').value,fa=document.getElementById('fa').value;
let r=rows.filter(x=>(!fp||x.priority==fp)&&(!fs||x.pqc_state==fs)&&(!fu||x.usage_state==fu)&&(!fa||x.asset_status==fa)&&(!q||(x.asset_name+' '+x.algorithm+' '+x.location+' '+x.title+' '+x.params).toLowerCase().includes(q)));
if(sortBy)r.sort((a,b)=>String(a[sortBy]).localeCompare(String(b[sortBy]))*(asc?1:-1));document.getElementById('cnt').textContent=r.length+' of '+rows.length+' findings';
tb.textContent='';r.slice(0,3000).forEach(x=>{{const tr=document.createElement('tr');tr.className=x.priority;cols.forEach(c=>{{const td=document.createElement('td');td.textContent=x[c]==null?'':x[c];tr.appendChild(td)}});tb.appendChild(tr)}})}}
['q','fp','fs','fu','fa'].forEach(i=>document.getElementById(i).addEventListener('input',draw));draw();
</script></body></html>"""


def html_report(run: RunResult, bundle: dict | None = None) -> str:
    b = bundle or core.build_all(run)
    inv = b["inventory"]
    opts = lambda key: "".join(f'<option>{html.escape(str(v))}</option>' for v in sorted({r[key] for r in inv}))
    slim = [{k: r[k] for k in ("priority", "asset_name", "asset_type", "asset_status", "algorithm", "purpose", "params", "pqc_state", "usage_state", "classical_risk", "quantum_risk", "hndl", "operational_exposure",
                               "migration_readiness", "evidence_quality", "confidence", "location", "title", "limitations")} for r in inv]
    data = json.dumps(slim).replace("</", "<\\/")
    return HTML_TMPL.format(title=f"PQC readiness - {html.escape(run.scope_name)}", run_id=html.escape(run.run_id), started=run.started, finished=run.finished, tool=html.escape(run.tool_version), kb=html.escape(run.kb_version),
                            prios=opts("priority"), states=opts("pqc_state"), usages=opts("usage_state"), astat=opts("asset_status"), md=html.escape(markdown(run, b, 60)), data=data)
