"""Run comparison: what is new, resolved or changed between two runs, plus migration-progress metrics."""
from __future__ import annotations

from collections import Counter

from ..run import RunResult
from . import core


def metrics(run: RunResult) -> dict:
    rows = core.inventory_rows(run)
    rd = core.readiness_report(run)["summary"]
    pk = [r for r in rows if r["pqc_state"] in ("classical_public_key", "pqc", "hybrid")]
    return {"run_id": run.run_id, "started": run.started, "assets": len(run.assets), "findings": len(rows),
            "public_key_findings": len(pk), "classical_public_key": sum(1 for r in pk if r["pqc_state"] == "classical_public_key"),
            "pqc_or_hybrid_observed_in_use": sum(1 for r in pk if r["pqc_state"] in ("pqc", "hybrid") and r["usage_state"] == "observed_in_use"),
            "pqc_or_hybrid_configured_unverified": sum(1 for r in pk if r["pqc_state"] in ("pqc", "hybrid") and r["usage_state"] != "observed_in_use"),
            "classical_hygiene_p0_p2": sum(1 for r in rows if r["track"] == "classical_hygiene" and r["priority"] in ("P0", "P1", "P2")),
            "hndl_exposed_findings": sum(1 for r in rows if r["hndl"] in ("critical", "high")), "unresolved_findings": sum(1 for r in rows if r["algorithm"] == "UNKNOWN"),
            "assessed_assets": sum(1 for v in run.statuses.values() if v.get("status") == "assessed"), "gap_assets": sum(1 for v in run.statuses.values() if v.get("status") != "assessed"),
            "readiness": rd}


def diff_runs(old: RunResult, new: RunResult) -> dict:
    ro = {r["finding_id"]: r for r in core.inventory_rows(old)}
    rn = {r["finding_id"]: r for r in core.inventory_rows(new)}
    fields = ("priority", "migration_readiness", "usage_state", "quantum_risk", "classical_risk", "hndl", "evidence_quality", "confidence", "pqc_state")
    changed = []
    for fid in ro.keys() & rn.keys():
        d = {k: (ro[fid][k], rn[fid][k]) for k in fields if ro[fid][k] != rn[fid][k]}
        if d:
            changed.append({"finding_id": fid, "asset": rn[fid]["asset_name"], "algorithm": rn[fid]["algorithm"], "title": rn[fid]["title"], "changes": d})
    # an asset that was not rescanned in `new` cannot have "resolved" findings: only report resolution for assets present in both runs
    shared_assets = set(old.assets) & set(new.assets)
    new_f = [rn[f] for f in rn.keys() - ro.keys()]
    resolved = [ro[f] for f in ro.keys() - rn.keys() if ro[f]["asset_id"] in shared_assets and new.statuses.get(ro[f]["asset_id"], {}).get("status") in ("assessed", "partially_assessed")]
    absent_asset = [ro[f] for f in ro.keys() - rn.keys() if ro[f]["asset_id"] not in shared_assets]
    status_changes = []
    for aid in shared_assets:
        so, sn = old.statuses.get(aid, {}).get("status"), new.statuses.get(aid, {}).get("status")
        if so != sn:
            status_changes.append({"asset": new.assets[aid].name, "type": new.assets[aid].type, "from": so, "to": sn})
    mo, mn = metrics(old), metrics(new)
    delta = {k: mn[k] - mo[k] for k in mo if isinstance(mo[k], int) and k not in ("assets",) or k == "assets"}
    brief = lambda r: {k: r[k] for k in ("finding_id", "asset_name", "algorithm", "purpose", "priority", "usage_state", "migration_readiness", "title")}
    return {"old_run": old.run_id, "new_run": new.run_id, "new_findings": [brief(r) for r in new_f], "resolved_findings": [brief(r) for r in resolved], "changed_findings": changed,
            "findings_on_assets_absent_from_new_run": len(absent_asset), "assets_added": sorted(new.assets[a].name for a in set(new.assets) - set(old.assets)),
            "assets_removed": sorted(old.assets[a].name for a in set(old.assets) - set(new.assets)), "coverage_status_changes": status_changes, "metrics_old": mo, "metrics_new": mn, "metric_delta": delta,
            "regressions": [c for c in changed if "priority" in c["changes"] and core.TIER_ORDER[c["changes"]["priority"][1]] < core.TIER_ORDER[c["changes"]["priority"][0]]] + [brief(r) for r in new_f if r["priority"] in ("P0", "P1")],
            "note": "'resolved' is reported only for assets that were re-assessed in the newer run; an asset missing from a partial/incremental run is not treated as fixed."}


def markdown(d: dict) -> str:
    o = [f"# Run comparison\n\n`{d['old_run']}` -> `{d['new_run']}`\n", f"- New findings: **{len(d['new_findings'])}**, resolved: **{len(d['resolved_findings'])}**, changed: **{len(d['changed_findings'])}**, assets added/removed: {len(d['assets_added'])}/{len(d['assets_removed'])}",
         f"- Regressions (priority up or new P0/P1): **{len(d['regressions'])}**", f"- Metric delta: {d['metric_delta']}", f"- {d['note']}\n"]
    for title, key in (("New findings", "new_findings"), ("Resolved findings", "resolved_findings")):
        o.append(f"## {title}\n")
        o += [f"- [{r['priority']}] {r['asset_name']}: {r['algorithm']} ({r['purpose']}) - {r['title'][:100]}" for r in d[key][:80]]
    o.append("\n## Changed findings\n")
    o += [f"- {c['asset']}: {c['algorithm']} - " + ", ".join(f"{k}: {a} -> {b}" for k, (a, b) in c["changes"].items()) for c in d["changed_findings"][:80]]
    o.append("\n## Coverage status changes\n")
    o += [f"- {c['asset']} ({c['type']}): {c['from']} -> {c['to']}" for c in d["coverage_status_changes"][:80]]
    return "\n".join(o) + "\n"
