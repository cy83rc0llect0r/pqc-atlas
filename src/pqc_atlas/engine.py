"""Scan orchestration: collectors -> observations -> findings -> coverage statuses -> RunResult.

Collectors are independent and failure-isolated: an exception in one never aborts the run and is recorded as an
`assessment_failed` coverage gap rather than silently dropping assets.
"""
from __future__ import annotations

import uuid

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import TOOL_NAME, __version__, pipeline, risk
from .audit import AuditLog
from .collectors import atrest, cicd, cloud, deps, host, image, k8s, netprobe, upload, cdn
from .collectors.base import Ctx
from .coverage import PLATFORM_BLIND_SPOTS, summarize
from .kb import KB_VERSION
from .model import make_asset, now_iso, stable_id
from .run import RunResult
from .scope import Scope

CATEGORY_ASSET_TYPES = {"hosts": ("host",), "filesystems": ("host",), "network": ("network_endpoint",), "kubernetes": ("k8s_cluster",), "cloud": ("kms_key", "cloud_resource"),
                        "repositories": ("repository",), "images": ("container_image",), "storage": ("storage",), "sbom": ("sbom",)}


def _sbom(ctx: Ctx):
    for t in ctx.scope.targets.get("sbom", []):
        p = Path(t["path"])
        a = ctx.add_asset(make_asset("sbom", t.get("name") or p.name, None, path=str(p)), "deps.sbom")
        if not p.is_file():
            ctx.cov.record(a.id, "deps.sbom", "inaccessible", f"{p} not found", plane="supply_chain")
            continue
        try:
            n, _ = deps.scan_sbom(ctx, a, p, p.name)
            ctx.cov.record(a.id, "deps.sbom", "success" if n else "partial", f"{n} components ingested; an SBOM lists packages only - it does not show how a package is configured or used", plane="supply_chain")
        except Exception as e:  # noqa: BLE001
            ctx.cov.record(a.id, "deps.sbom", "failed", f"{type(e).__name__}: {e}", plane="supply_chain")


COLLECTORS = [("host", host.collect), ("network", netprobe.collect), ("kubernetes", k8s.collect), ("images", image.collect), ("repositories", cicd.collect),
              ("storage", atrest.collect), ("cloud", cloud.collect), ("sbom", _sbom), ("artifacts", upload.collect), ("cdn", cdn.collect)]


def _sanitised_scope(scope: Scope) -> dict:
    a = scope.auth
    return {"name": scope.name, "shard": f"{scope.shard[0]}/{scope.shard[1]}", "read_only": True, "hndl_horizon_years": scope.hndl_horizon_years,
            "policy_profile": scope.policy_profile,
            "deprecation_date": scope.deprecation_date if scope.policy_profile == "custom" else "",
            "authorization": {"active_scan": a.active_scan, "authorized_by": a.authorized_by, "allowed_networks": a.allowed_networks, "allowed_hosts": a.allowed_hosts,
                              "allowed_ports": a.allowed_ports, "excluded_hosts": a.excluded_hosts, "kubernetes_api": a.kubernetes_api, "cloud_api": a.cloud_api, "runtime_inspection": a.runtime_inspection},
            "targets": {k: [(t.get("name") or t.get("host") or t.get("path") or t.get("context") or "?") for t in v] for k, v in scope.targets.items()},
            "limits": {"timeout_seconds": scope.timeout, "retries": scope.retries, "rate_limit_per_second": scope.rate_limit, "max_file_bytes": scope.max_file_bytes, "workers": scope.workers},
            "required_categories": scope.required_categories, "exclusion_globs": scope.exclude_globs}


def run_scan(scope: Scope, audit_path: str | None = None, settings: risk.Settings | None = None, collectors=None) -> RunResult:
    started = now_iso()
    audit = AuditLog(audit_path)
    ctx = Ctx(scope, audit)
    settings = settings or risk.Settings(hndl_horizon_years=scope.hndl_horizon_years, policy_profile=scope.policy_profile,
                                         deprecation_date=scope.deprecation_date, disallow_date=scope.disallow_date)
    run_id = stable_id(scope.name, started, scope.shard, uuid.uuid4().hex, prefix="run-")   # nonce: runs in the same second must not collide in the append-only history
    audit.log("run_start", run_id=run_id, scope=scope.name, tool=f"{TOOL_NAME}/{__version__}", kb=KB_VERSION, read_only=True, shard=f"{scope.shard[0]}/{scope.shard[1]}",
              active_scan=scope.auth.active_scan, authorized_by=scope.auth.authorized_by)
    chosen = [(n, f) for n, f in COLLECTORS if collectors is None or n in collectors]

    def run_one(item):
        name, fn = item
        try:
            fn(ctx)
        except Exception as e:  # noqa: BLE001
            a = ctx.add_asset(make_asset("other", f"collector:{name}", None, collector=name), "engine")
            ctx.cov.record(a.id, "collector.run", "failed", f"collector '{name}' crashed: {type(e).__name__}: {e}")
            ctx.note(f"collector {name} failed: {type(e).__name__}: {e}")
            audit.log("collector_error", collector=name, error=f"{type(e).__name__}: {e}")
    with ThreadPoolExecutor(max_workers=max(1, min(len(chosen), scope.workers))) as ex:
        list(ex.map(run_one, chosen))

    pipeline.apply_context(ctx.assets, scope.context_rules)
    findings = pipeline.build_findings(ctx.observations, ctx.assets, settings)
    pipeline.finalize_findings(findings, ctx.assets, settings)

    statuses = {}
    for aid, a in ctx.assets.items():
        st, detail = ctx.cov.asset_status(a)
        statuses[aid] = {"status": st, "detail": detail}
    # leaf artefacts (certificates, keys, k8s sub-objects, libraries) take their parent's status; they are never "assessed" on their own authority
    base = dict(statuses)
    for aid, a in ctx.assets.items():
        if not statuses[aid]["detail"]["required"] and not statuses[aid]["detail"]["by_method"]:
            p = ctx.assets.get(a.parent_id) if a.parent_id else None
            seen = 0
            while p is not None and seen < 5:
                pst = base.get(p.id)
                if pst and (pst["detail"]["required"] or pst["detail"]["by_method"]):
                    statuses[aid] = {"status": pst["status"], "detail": {"inherited_from": p.id, "note": "assessed only as part of its parent asset; own status follows the parent's coverage", "parent_missing": pst["detail"].get("missing", [])}}
                    break
                p = ctx.assets.get(p.parent_id) if p.parent_id else None
                seen += 1
    present = {a.type for a in ctx.assets.values()}
    missing_required = [c for c in scope.required_categories if not any(t in present for t in CATEGORY_ASSET_TYPES.get(c, (c,)))]
    if missing_required:
        ctx.note("required categories with ZERO discovered assets: " + ", ".join(missing_required))
    res = RunResult(run_id=run_id, started=started, finished=now_iso(), scope_name=scope.name, scope=_sanitised_scope(scope))
    res.scope["required_categories_missing"] = missing_required
    res.assets, res.findings = ctx.assets, findings
    res.coverage = [r.to_dict() for r in ctx.cov.records]
    res.statuses = statuses
    res.blind_spots = PLATFORM_BLIND_SPOTS
    res.notes = ctx.notes
    summ = summarize(list(ctx.assets.values()), {k: (v["status"], v["detail"]) for k, v in statuses.items()})
    audit.log("run_end", run_id=run_id, assets=len(ctx.assets), findings=len(findings), observations=len(ctx.observations), coverage=summ["by_status"])
    res.audit = {"path": audit_path, "chain_head": audit._prev}
    return res
