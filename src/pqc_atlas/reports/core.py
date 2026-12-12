"""Report builders. Every function takes a RunResult and returns plain JSON-serialisable dicts (renderers/exports consume these).

Nothing here re-assesses: all ratings come from the findings produced by the deterministic pipeline. The only logic added here is
aggregation, and the aggregation rules are written so that absence of evidence can never produce a 'ready' label.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from ..coverage import PLATFORM_BLIND_SPOTS, required_methods
from .. import kb
from ..kb import KB_VERSION
from ..run import RunResult

TIER_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}
LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4, "unknown": 5}
UNASSESSABLE = {"not_assessed", "inaccessible", "assessment_failed", "unknown", "excluded"}
PUBLIC_KEY_PURPOSES = ("key_establishment", "signature", "encryption", "key_transport", "key_agreement")

READINESS_CLASSES = {
    "uses_pqc": "Post-quantum algorithms observed in actual use for every public-key function found",
    "hybrid": "Hybrid (classical + PQ) observed in actual use; other public-key functions (typically authentication/signatures) may remain classical - see pq_scope",
    "supports_pqc": "PQC is supported or configured but not confirmed in use; classical cryptography stays in effect unless pq_scope says otherwise",
    "classical": "Classical public-key cryptography in use; no PQC support or use found",
    "not_ready": "Concrete blockers exist (legacy/broken protocols, vendor- or code-change-blocked, stack lacks a PQC offering, or PQC explicitly disabled)",
    "cannot_be_assessed": "Asset could not be assessed (inaccessible / not assessed / failed / excluded / unknown); NO conclusion is drawn",
    "incomplete_evidence": "Assessment was partial, only ambiguous/unknown algorithms were found, or the handshake probably reached a default vhost or another operator's server (default or wrong-name certificate), so PQC observations may not describe the intended service; no conclusion about PQC readiness",
    "no_public_key_crypto_observed": "No public-key cryptography was observed; not evidence of quantum safety, not a ready state",
}


def _tier(f) -> str:
    return (f.priority or {}).get("tier", "P4")


def _asset_name(run: RunResult, aid: str) -> str:
    a = run.assets.get(aid)
    return a.name if a else aid


def _status(run: RunResult, aid: str) -> str:
    return (run.statuses.get(aid) or {}).get("status", "unknown")


def _cdn_cols(f, a) -> tuple[str, str]:
    """(cdn_provider, cdn_ranges) columns for an inventory row: the endpoint's own attribution, or the provider
    of the grouped CDN-EDGE finding. Additive only: empty strings when no attribution exists."""
    ident = (a.identifiers if a else {}) or {}
    if f.algorithm == "CDN-EDGE":
        return str(f.attrs.get("provider") or ""), ",".join(f.attrs.get("matched_cidrs") or [])
    return ",".join(ident.get("cdn_providers") or []), ",".join(ident.get("cdn_matches") or [])


def inventory_rows(run: RunResult) -> list[dict]:
    rows = []
    for f in run.findings.values():
        a = run.assets.get(f.asset_id)
        p = f.params or {}
        pshort = ", ".join(f"{k}={v}" for k, v in sorted(p.items()) if v not in (None, ""))
        cdn_provider, cdn_ranges = _cdn_cols(f, a)
        rows.append({
            "finding_id": f.id, "asset_id": f.asset_id, "asset_name": a.name if a else f.asset_id, "asset_type": a.type if a else "", "asset_status": _status(run, f.asset_id),
            "parent_id": a.parent_id if a else None, "algorithm": f.algorithm, "raw_algorithm": f.raw_algorithm, "category": f.category, "purpose": f.purpose, "params": pshort,
            "pqc_state": f.pqc_state, "usage_state": f.usage_state, "classical_risk": f.classical_risk.level, "quantum_risk": f.quantum_risk.level, "quantum_class": f.quantum_class,
            "hndl": f.hndl.level, "operational_exposure": f.exposure.level, "migration_readiness": f.migration_readiness.level, "evidence_quality": f.evidence_quality,
            "confidence": f.confidence, "business_criticality": f.business_criticality, "priority": _tier(f), "track": (f.priority or {}).get("track", ""),
            "actionability": (f.priority or {}).get("actionability", "unknown"),
            "trust_status": f.attrs.get("trust_status", ""), "remediation_owner": f.attrs.get("remediation_owner", ""),
            "needs_context": bool((f.priority or {}).get("needs_context")),
            "location": f.first_location, "methods": ",".join(f.methods), "title": f.title, "status": f.status, "evidence_count": len(f.evidence),
            "last_observed": max((e.timestamp for e in f.evidence), default=""), "tool_version": run.tool_version,
            "classical_reasons": f.classical_risk.reasons, "quantum_reasons": f.quantum_risk.reasons, "hndl_reasons": f.hndl.reasons, "readiness_reasons": f.migration_readiness.reasons,
            "limitations": sorted({l for e in f.evidence for l in e.limitations})[:6],
            "cdn_provider": cdn_provider, "cdn_ranges": cdn_ranges,
        })
    rows.sort(key=lambda r: (TIER_ORDER.get(r["priority"], 9), LEVEL_ORDER.get(r["hndl"], 9), r["asset_name"], r["algorithm"]))
    return rows


def cdn_fronted(run: RunResult) -> list[dict]:
    """The 'CDN-fronted endpoints' table: one row per provider, from the endpoint attributions (there is no
    attribution finding; every endpoint keeps its own results)."""
    rows: dict[str, dict] = {}
    for a in run.assets.values():
        ident = (a.identifiers or {}) if hasattr(a, "identifiers") else {}
        provs = ident.get("cdn_providers") or []
        if not provs:
            continue
        matches = ident.get("cdn_matches") or []
        for p in provs:
            e = rows.setdefault(p, {"provider": p, "endpoints": [], "matched_cidrs": set()})
            e["endpoints"].append(a.name)
            e["matched_cidrs"] |= {c.split(":", 1)[1] for c in matches if c.startswith(p + ":")}
    return sorted(({"provider": v["provider"], "endpoints": sorted(set(v["endpoints"])), "matched_cidrs": sorted(v["matched_cidrs"])}
                   for v in rows.values()), key=lambda r: r["provider"])


def filter_rows(rows: list[dict], text: str | None = None, **flt) -> list[dict]:
    out = rows
    for k, v in flt.items():
        if v in (None, ""):
            continue
        vals = {x.strip() for x in str(v).split(",")}
        out = [r for r in out if str(r.get(k, "")) in vals]
    if text:
        t = text.lower()
        out = [r for r in out if t in " ".join(str(r.get(k, "")) for k in ("asset_name", "algorithm", "raw_algorithm", "title", "location", "params", "purpose", "category")).lower()]
    return out


# ---------------------------------------------------------------- readiness
IDENTITY_FINDINGS = ("CERT-DEFAULT-FAKE", "CERT-HOSTNAME-MISMATCH")


# Certificate-validity/chain hygiene findings: urgent CLASSICAL fixes, but they do not block
# PQ key exchange (unlike a legacy protocol version), so they are not PQC-readiness blockers.
CERT_HYGIENE_FINDINGS = ("CERT-EXPIRED", "CERT-NOT-YET-VALID", "CERT-EXPIRING-SOON", "CERT-UNTRUSTED-CHAIN")


def _bucket(f) -> str | None:
    """Per-finding public-key bucket, or None if the finding has no bearing on PQC readiness (symmetric/hash/protocol hygiene)."""
    if f.algorithm in IDENTITY_FINDINGS:
        return "identity_failed"        # the observation may describe a default vhost or another operator's server
    rd = f.migration_readiness.level
    if rd == "pqc_disabled_by_configuration":
        return "not_ready"
    if f.pqc_state == "pqc":
        return "uses_pqc" if f.usage_state == "observed_in_use" else "supports_pqc"
    if f.pqc_state == "hybrid":
        return "hybrid" if f.usage_state == "observed_in_use" else "supports_pqc"
    if f.pqc_state == "component":
        cap = f.attrs.get("pqc_capability")
        return "supports_pqc" if cap == "capable" else ("not_ready" if cap == "not_capable" else None)
    if f.pqc_state == "classical_public_key":
        if rd in ("classical_blocked_vendor", "classical_blocked_code_change", "classical_requires_stack_upgrade", "classical_fix_required"):
            return "not_ready" if rd != "classical_blocked_vendor" else "classical"
        return "classical"
    if f.pqc_state == "protocol_version" and rd == "classical_fix_required" \
            and f.algorithm not in ("TLS-VERIFY-DISABLED",) + CERT_HYGIENE_FINDINGS:
        return "not_ready"      # legacy TLS/SSH versions and plaintext paths cannot carry PQ key exchange; verification-disabled is hygiene only
    if f.pqc_state == "unknown" or f.algorithm == "UNKNOWN":
        return "unresolved"
    return None


TOP_TYPES = ("host", "network_endpoint", "container_image", "repository", "k8s_cluster", "storage", "kms_key", "cloud_resource", "sbom", "other", "saas_dependency", "config_file", "network_appliance", "cdn_zone")


def root_of(run: RunResult, aid: str) -> str:
    seen = 0
    while seen < 12:
        a = run.assets.get(aid)
        if a is None or a.type in TOP_TYPES or not a.parent_id or a.parent_id not in run.assets:
            return aid
        aid = a.parent_id
        seen += 1
    return aid


def readiness_by_asset(run: RunResult) -> list[dict]:
    """Per TOP-LEVEL asset (host, endpoint, image, repo, cluster, storage, KMS key...). Findings on sub-assets (certificates, cluster
    sub-objects, libraries) roll up into their root so each deployed thing gets exactly one readiness class."""
    by_asset: dict[str, list] = defaultdict(list)
    for f in run.findings.values():
        by_asset[root_of(run, f.asset_id)].append(f)
    out = []
    container_ids = {a.parent_id for a in run.assets.values() if a.type in TOP_TYPES and a.parent_id}
    for aid, a in run.assets.items():
        if a.type not in TOP_TYPES:
            continue
        if aid in container_ids and not by_asset.get(aid):
            continue      # pure container (e.g. a cloud export holding KMS keys): its keys are reported individually
        st = _status(run, aid)
        fs = by_asset.get(aid, [])
        buckets = Counter()
        matrix: dict[str, Counter] = defaultdict(Counter)
        blockers, caveats = [], []
        for f in fs:
            b = _bucket(f)
            if b:
                buckets[b] += 1
            for p in f.purpose.split("|"):
                if p in PUBLIC_KEY_PURPOSES and f.pqc_state in ("classical_public_key", "pqc", "hybrid"):
                    key = {"classical_public_key": "classical", "pqc": "pqc_in_use" if f.usage_state == "observed_in_use" else "pqc_configured_or_declared",
                           "hybrid": "hybrid_in_use" if f.usage_state == "observed_in_use" else "hybrid_configured_or_declared"}[f.pqc_state]
                    matrix[p][key] += 1
            if b == "not_ready":
                blockers.append(f"{kb.readable(f.algorithm)}: {f.migration_readiness.reasons[0] if f.migration_readiness.reasons else f.title}")
        if buckets["hybrid"] and (buckets["classical"] or matrix.get("signature", {}).get("classical")):
            caveats.append("hybrid key establishment does not make the certificate chain/signatures post-quantum")
        status_partial = st == "partially_assessed"
        if buckets["identity_failed"]:
            ident_reasons = []
            for x in fs:
                if x.algorithm in IDENTITY_FINDINGS and x.migration_readiness.reasons and x.migration_readiness.reasons[0] not in ident_reasons:
                    ident_reasons.append(x.migration_readiness.reasons[0])
            cls, why = "incomplete_evidence", ident_reasons + ["the handshake probably reached a default vhost or another operator's server, "
                                                               "so the PQC observations may not describe the intended service"]
        elif st in UNASSESSABLE and not fs:
            cls, why = "cannot_be_assessed", [f"coverage status is '{st}': " + "; ".join(f"{p['method']}={p['result']}" for p in (run.statuses.get(aid, {}).get('detail', {}).get('problems') or [])[:4])]
        elif st in UNASSESSABLE:
            cls, why = "cannot_be_assessed", [f"coverage status '{st}'; {len(fs)} finding(s) exist from partial/other evidence but no conclusion is drawn for the asset"]
        elif buckets["not_ready"]:
            cls, why = "not_ready", blockers[:5]
        elif buckets["uses_pqc"] or buckets["hybrid"]:
            if buckets["classical"]:
                cls, why = "hybrid", ["PQ/hybrid observed in use alongside classical public-key functions"]
            else:
                cls = "uses_pqc" if not buckets["hybrid"] else "hybrid"
                why = ["PQ/hybrid observed in actual use"]
        elif buckets["classical"]:
            cls, why = ("supports_pqc", ["PQC supported/configured but classical in effect"]) if buckets["supports_pqc"] else ("classical", ["classical public-key cryptography in use; no PQC support found"])
        elif buckets["supports_pqc"]:
            cls, why = "supports_pqc", ["PQC supported/configured; use not confirmed"]
        elif buckets["unresolved"] or status_partial:
            cls, why = "incomplete_evidence", ["only unresolved/unknown algorithms or partial coverage"]
        elif st == "assessed" and a.type in ("host", "network_endpoint", "container_image", "repository", "k8s_cluster", "storage", "kms_key", "cloud_resource"):
            cls, why = "no_public_key_crypto_observed", ["no public-key cryptography observed by the methods run; this is not evidence of quantum safety"]
        else:
            cls, why = "incomplete_evidence", ["no findings and status not 'assessed'"]
        if status_partial and cls in ("uses_pqc", "hybrid", "classical", "supports_pqc"):
            caveats.append("coverage is partial: other cryptography on this asset may not have been observed (see coverage report)")
        out.append({"asset_id": aid, "asset_name": a.name, "asset_type": a.type, "coverage_status": st, "readiness_class": cls, "reasons": why, "caveats": caveats, "evidence_complete": st == "assessed",
                    "pq_scope": {k: dict(v) for k, v in matrix.items()}, "bucket_counts": dict(buckets), "findings": len(fs)})
    out.sort(key=lambda r: (["not_ready", "classical", "supports_pqc", "hybrid", "uses_pqc", "incomplete_evidence", "cannot_be_assessed", "no_public_key_crypto_observed"].index(r["readiness_class"]), r["asset_name"]))
    return out


def readiness_report(run: RunResult) -> dict:
    rows = readiness_by_asset(run)
    return {"classes": READINESS_CLASSES, "summary": dict(Counter(r["readiness_class"] for r in rows)), "assets": rows,
            "statement": "No asset is labelled 'ready'. PQC-capable libraries, TLS 1.3, AES-256 and the absence of classical algorithms are not evidence of post-quantum security; 'uses_pqc' and 'hybrid' require observed use."}


# ---------------------------------------------------------------- risk
def risk_report(run: RunResult, top: int = 50) -> dict:
    rows = inventory_rows(run)
    tiers = Counter((r["priority"], r["track"]) for r in rows)
    by_alg = defaultdict(lambda: {"findings": 0, "assets": set(), "quantum_class": "", "highest_tier": "P4"})
    for r in rows:
        d = by_alg[r["algorithm"] if r["algorithm"] != "UNKNOWN" else f"UNKNOWN:{r['raw_algorithm']}"]
        d["findings"] += 1
        d["assets"].add(r["asset_id"])
        d["quantum_class"] = r["quantum_class"]
        if TIER_ORDER[r["priority"]] < TIER_ORDER[d["highest_tier"]]:
            d["highest_tier"] = r["priority"]
    alg_rows = sorted(({"algorithm": k, "findings": v["findings"], "assets": len(v["assets"]), "quantum_class": v["quantum_class"], "highest_priority": v["highest_tier"]} for k, v in by_alg.items()),
                      key=lambda x: (TIER_ORDER[x["highest_priority"]], -x["findings"]))
    hndl = [r for r in rows if r["hndl"] in ("critical", "high", "medium")]
    classical = [r for r in rows if r["track"] == "classical_hygiene"]
    quantum = [r for r in rows if r["track"] == "quantum_migration"]
    return {
        "methodology": "docs/RISK_METHODOLOGY.md - dimensions are rated separately; there is deliberately no single combined score. Priority tiers are a documented ordering rule over the dimensions.",
        "dimensions": ["classical_risk", "quantum_risk", "hndl", "operational_exposure", "migration_readiness", "evidence_quality", "confidence", "business_criticality"],
        "hndl_horizon_years_assumption": run.scope.get("hndl_horizon_years", 10),
        "timeline_statement": "Cryptographically relevant quantum computer timelines are uncertain and are NOT asserted. The HNDL horizon is a configurable planning assumption, not a prediction.",
        "tier_counts": {f"{t}/{tr}": n for (t, tr), n in sorted(tiers.items())},
        "by_level": {d: dict(Counter(r[d] for r in rows)) for d in ("classical_risk", "quantum_risk", "hndl", "operational_exposure", "evidence_quality", "confidence")},
        "top_findings": [{k: r[k] for k in ("finding_id", "priority", "track", "asset_name", "algorithm", "purpose", "usage_state", "classical_risk", "quantum_risk", "hndl", "operational_exposure", "migration_readiness", "evidence_quality", "confidence", "title", "location", "limitations")} for r in rows[:top]],
        "hndl_exposed": [{k: r[k] for k in ("finding_id", "asset_name", "algorithm", "hndl", "operational_exposure", "usage_state", "evidence_quality", "title")} for r in hndl[:top]],
        "classical_hygiene_count": len(classical), "quantum_migration_count": len(quantum),
        "by_algorithm": alg_rows, "unresolved": [r for r in rows if r["status"] == "unresolved" or r["algorithm"] == "UNKNOWN"][:200],
        "disclaimer": "Findings from heuristic or declared evidence are capped at priority P3 and carry low confidence; verify before acting.",
    }


# ---------------------------------------------------------------- coverage
def descendants(run: RunResult, root_id: str) -> set[str]:
    kids: dict[str, list] = defaultdict(list)
    for a in run.assets.values():
        if a.parent_id:
            kids[a.parent_id].append(a.id)
    seen, stack = set(), [root_id]
    while stack:
        x = stack.pop()
        for k in kids.get(x, []):
            if k not in seen:
                seen.add(k)
                stack.append(k)
    return seen


def coverage_report(run: RunResult) -> dict:
    by_type: dict[str, Counter] = defaultdict(Counter)
    gaps = []
    for aid, a in run.assets.items():
        st = _status(run, aid)
        by_type[a.type][st] += 1
        det = (run.statuses.get(aid) or {}).get("detail", {})
        if st != "assessed" and not det.get("inherited_from") and a.type not in ("certificate", "k8s_resource", "k8s_workload"):
            gaps.append({"asset_id": aid, "asset": a.name, "type": a.type, "status": st, "missing_methods": det.get("missing", []), "problems": det.get("problems", [])})
    gaps.sort(key=lambda g: (g["type"], g["asset"]))
    total = Counter(_status(run, a) for a in run.assets)
    cov_by_method = Counter((c["method"], c["result"]) for c in run.coverage)
    failures = [c for c in run.coverage if c["result"] in ("failed", "timeout")]
    multi = Counter(len({m.split(".")[0] for m in a.discovered_by}) for a in run.assets.values())
    no_findings = [{"asset": a.name, "type": a.type, "status": _status(run, a.id)} for a in run.assets.values()
                   if a.type in ("host", "network_endpoint", "container_image", "repository")
                   and _status(run, a.id) == "assessed"                 # never list unreachable/failed assets here: they are coverage gaps, not "no findings"
                   and not any(f.asset_id == a.id for f in run.findings.values())]
    clusters = [kubernetes_cluster_report(run, a) for a in run.assets.values() if a.type == "k8s_cluster"]
    return {
        "methodology": "docs/COVERAGE_METHODOLOGY.md. An asset is 'assessed' only if EVERY method required for its type succeeded. Anything else is reported as a gap.",
        "totals": dict(total), "by_asset_type": {k: dict(v) for k, v in sorted(by_type.items())}, "gaps": gaps, "method_results": {f"{m}:{r}": n for (m, r), n in sorted(cov_by_method.items())},
        "failures": failures, "required_categories_missing": run.scope.get("required_categories_missing", []), "blind_spots": run.blind_spots or PLATFORM_BLIND_SPOTS,
        "assets_discovered_by_n_method_families": {str(k): v for k, v in sorted(multi.items())},
        "assessed_assets_with_no_findings": no_findings,
        "no_findings_statement": "An assessed asset with no findings means the methods run observed no cryptography - it does not mean the asset uses none or is quantum-safe.",
        "notes": run.notes, "kubernetes_clusters": clusters, "authorization": run.scope.get("authorization", {}),
        "cdn_fronted": cdn_fronted(run),
    }


def kubernetes_cluster_report(run: RunResult, cluster) -> dict:
    k = (cluster.context or {}).get("k8s", {})
    st = _status(run, cluster.id)
    det = (run.statuses.get(cluster.id) or {}).get("detail", {})
    desc = descendants(run, cluster.id)
    fs = [f for f in run.findings.values() if f.asset_id in desc or f.asset_id == cluster.id]
    comps = k.get("components", [])
    planes = {}
    for pl in ("control_plane", "workload", "node", "underlying_infrastructure"):
        items = [c for c in comps if c["plane"] == pl]
        cnt = Counter(c["status"] for c in items)
        if not items:
            ps = "not_assessed"
        elif set(cnt) == {"assessed"}:
            ps = "assessed"
        elif "assessed" in cnt or "partially_assessed" in cnt or "inventory_only" in cnt:
            ps = "partially_assessed"
        elif set(cnt) <= {"unavailable_managed"}:
            ps = "unavailable_managed"
        elif "inaccessible" in cnt and set(cnt) <= {"inaccessible", "not_assessed"}:
            ps = "inaccessible"
        else:
            ps = "not_assessed"
        planes[pl] = {"status": ps, "components": items, "counts": dict(cnt)}
    node_assets = [a for a in run.assets.values() if a.type == "k8s_node" and a.id in desc]
    nodes_inspected = sum(1 for a in node_assets if (run.statuses.get(a.id) or {}).get("status") == "assessed")
    img = k.get("images", {})
    reasons = [f"{p['method']}: {p['result']} - {p.get('reason', '')}" for p in det.get("problems", [])]
    return {
        "cluster": cluster.name, "asset_id": cluster.id, "overall_status": st,
        "overall_statement": ("FULLY ASSESSED across required methods (still subject to documented blind spots)" if st == "assessed" else
                              "NOT fully assessed. API reachability alone does not establish visibility into the OS, container runtime, host cryptography, running processes or underlying infrastructure. Outstanding: " + "; ".join(reasons[:9])),
        "identity": k.get("identity", {}), "distribution": k.get("distribution"), "managed_control_plane": k.get("managed_control_plane"),
        "inventory": {**k.get("counts", {}), "nodes_discovered": len(node_assets) or k.get("counts", {}).get("nodes", 0), "nodes_inspected_with_node_access": nodes_inspected,
                      "workload_controllers": k.get("counts", {}).get("controllers"), "pods": k.get("counts", {}).get("pods")},
        "planes": planes, "control_plane_components_assessed": [c["component"] for c in comps if c["plane"] == "control_plane" and c["status"] == "assessed"],
        "infrastructure_components_assessed": [c["component"] for c in comps if c["plane"] in ("workload", "underlying_infrastructure") and c["domain"] in ("networking", "storage", "identity", "infrastructure") and c["status"] == "assessed"],
        "images": {"unique": img.get("unique", 0), "inspected": img.get("inspected", 0), "not_inspected": img.get("unique", 0) - img.get("inspected", 0)},
        "running_workloads_inspected": k.get("running_workloads_inspected", 0),
        "running_workloads_statement": "0 = no in-pod/runtime inspection was performed (no authorised agent/exec). Pod specs and images are not running behaviour.",
        "crypto_findings": {"total": len(fs), "by_priority": dict(Counter(_tier(f) for f in fs)), "by_quantum_class": dict(Counter(f.quantum_class for f in fs)),
                            "by_readiness": dict(Counter(f.migration_readiness.level for f in fs))},
        "rbac_inaccessible_resources": k.get("rbac_inaccessible", []), "unavailable_via_managed_service": k.get("managed_unavailable", []), "excluded_by_policy": k.get("excluded_by_policy", []),
        "unknown_or_unverified_crypto_behaviour": k.get("unknown", []), "termination_points": k.get("termination_points", []), "unprobed_endpoints": k.get("unprobed_endpoints", []),
        "resource_access": k.get("resource_access", {}),
        "visibility_summary": {pl: planes[pl]["status"] for pl in planes},
    }


# ---------------------------------------------------------------- roadmap
def roadmap(run: RunResult) -> dict:
    rows = inventory_rows(run)
    rd = readiness_by_asset(run)
    phases = []

    def items(rs, key="asset_name", n=25):
        seen, out = set(), []
        for r in rs:
            k = (r[key], r["algorithm"])
            if k not in seen:
                seen.add(k)
                out.append({"asset": r["asset_name"], "algorithm": r["algorithm"], "finding_id": r["finding_id"], "why": r["title"][:140], "location": r["location"]})
        return out[:n], len(seen)

    p0 = [r for r in rows if r["track"] == "classical_hygiene" and r["priority"] in ("P0", "P1", "P2")]
    it, n = items(p0)
    phases.append({"phase": 0, "name": "Fix classical weaknesses (independent of quantum migration)", "findings": n, "items": it, "dependencies": ["change windows", "client compatibility review"],
                   "verification": ["re-scan and confirm the finding is resolved", "protocol/cipher probe after change"]})
    gaps = [r for r in rd if r["readiness_class"] in ("cannot_be_assessed", "incomplete_evidence")]
    phases.append({"phase": 1, "name": "Close visibility gaps before deciding", "findings": len(gaps), "items": [{"asset": g["asset_name"], "why": "; ".join(g["reasons"])[:160]} for g in gaps[:25]],
                   "dependencies": ["credentials/authorisation for active probing, node access, cloud exports", "asset owners"], "verification": ["coverage report shows status 'assessed' for the asset or a documented reason it cannot be"]})
    kex = [r for r in rows if r["purpose"].startswith("key_establishment") and r["pqc_state"] == "classical_public_key" and r["hndl"] in ("critical", "high", "medium")]
    it, n = items(kex)
    phases.append({"phase": 2, "name": "Protect long-lived confidentiality first (harvest-now-decrypt-later): hybrid key establishment where the stack supports it", "findings": n, "items": it,
                   "dependencies": ["PQC-capable TLS/SSH/VPN stack versions", "client support (negotiation falls back to classical)", "middlebox/handshake-size compatibility"],
                   "verification": ["active probe shows a hybrid group negotiated (observed_in_use)", "fallback behaviour tested", "performance/size impact measured"]})
    sig = [r for r in rows if r["pqc_state"] == "classical_public_key" and "signature" in r["purpose"]]
    it, n = items(sig)
    phases.append({"phase": 3, "name": "Plan signatures, PKI and code-signing migration (no HNDL, but long-lived trust anchors and firmware/code signing need lead time)", "findings": n, "items": it,
                   "dependencies": ["CA/PKI and HSM support for PQ or composite signatures", "relying-party validators", "trust-store distribution", "LMS/XMSS for firmware where stateful signatures are acceptable"],
                   "verification": ["test PQ/composite certificate validated by every relying party in non-production"]})
    blocked = [r for r in rows if r["migration_readiness"] in ("classical_blocked_vendor", "classical_blocked_code_change", "classical_requires_stack_upgrade")]
    it, n = items(blocked)
    phases.append({"phase": 4, "name": "Unblock vendor-, code- and stack-dependent items", "findings": n, "items": it, "dependencies": ["vendor roadmaps/contracts", "code ownership", "platform upgrade plans"],
                   "verification": ["vendor written confirmation of PQC support timeline", "code change merged and re-scanned"]})
    unres = [r for r in rows if r["algorithm"] == "UNKNOWN" or r["status"] == "unresolved"]
    it, n = items(unres)
    phases.append({"phase": 5, "name": "Resolve unknown/unidentified cryptography", "findings": n, "items": it, "dependencies": ["owners of the affected components"], "verification": ["algorithm identified and KB entry added or finding closed with evidence"]})
    phases.append({"phase": 6, "name": "Verify, monitor and re-scan", "findings": 0, "items": [], "dependencies": ["scheduled re-scans", "baseline comparison (pqc-atlas diff)"],
                   "verification": ["migration metrics trend in the run history; regressions flagged by diff"]})
    return {"statement": "This roadmap is a sequenced plan for humans. The scanner performs NO automatic changes (read-only). Phases are ordered by dependency and exposure, not by calendar dates; quantum timelines are not asserted.",
            "hndl_horizon_years_assumption": run.scope.get("hndl_horizon_years", 10), "phases": phases, "never": ["replace all classical cryptography with PQC (symmetric/hash primitives with adequate margins need no PQC replacement)", "treat TLS 1.3, AES-256 or PQC-capable libraries as evidence of PQ security"]}


def summary(run: RunResult) -> dict:
    rd = readiness_report(run)
    cov = coverage_report(run)
    rows = inventory_rows(run)
    return {"run_id": run.run_id, "scope": run.scope_name, "started": run.started, "finished": run.finished, "tool_version": run.tool_version, "kb_version": run.kb_version,
            "assets": len(run.assets), "findings": len(run.findings), "coverage_totals": cov["totals"], "readiness_summary": rd["summary"], "priority_counts": dict(Counter(r["priority"] for r in rows)),
            "pq_observed_in_use": sum(1 for r in rows if r["pqc_state"] in ("pqc", "hybrid") and r["usage_state"] == "observed_in_use"),
            "classical_public_key_findings": sum(1 for r in rows if r["pqc_state"] == "classical_public_key"), "gaps": len(cov["gaps"]), "notes": len(run.notes)}


def build_all(run: RunResult) -> dict:
    return {"summary": summary(run), "inventory": inventory_rows(run), "readiness": readiness_report(run), "risk": risk_report(run), "coverage": coverage_report(run), "roadmap": roadmap(run)}
