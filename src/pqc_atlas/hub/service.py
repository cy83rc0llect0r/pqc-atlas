"""Workspace services: asset upsert with field states, run ingestion with resolve/regression detection, finding workflow,
dashboard/coverage/migration views. Reports are produced by the SAME report code as the CLI, over a RunResult rebuilt from the workspace."""
from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter, defaultdict

from .. import cdnranges
from ..cdnranges import PRESET_URLS, is_stale as _range_stale, norm_provider, preset_urls, snapshot_age_days
from ..coverage import PLATFORM_BLIND_SPOTS
from ..model import Asset, now_iso
from ..reports import core
from ..run import RunResult, finding_from_dict
from .db import FINDING_STATUSES, Workspace

CORE_TO_WTYPE = {"host": "server", "network_endpoint": "endpoint", "saas_dependency": "saas_platform"}
OPEN_STATES = ("open", "triaged", "in_progress")
ACTIVE_STATES = OPEN_STATES + ("mitigated",)
FIELD_STATES = ("confirmed", "inferred", "missing", "not_applicable")
# The grouped CDN-attribution finding needs an asset to live on (one per provider, listing every affected
# endpoint). That anchor is a grouping artefact, NOT discovered infrastructure: it is hidden from the
# inventory/coverage/overview lists and only appears as the finding's group in Findings.
ANCHOR_HIDE = "NOT (name LIKE 'cdn-edge:%' AND core_type IN ('cdn', 'saas_dependency'))"   # saas_dependency: pre-1.1 anchors
SCANNABLE_TYPES = frozenset({"domain", "subdomain", "ip_address", "ip_range", "endpoint", "server", "vm", "web_server", "load_balancer",
                             "reverse_proxy", "api_gateway", "waf", "firewall", "vpn_gateway", "router", "switch", "service"})


def wtype_for(core_type: str) -> str:
    return CORE_TO_WTYPE.get(core_type, core_type)


def _fv(v, state="confirmed", src="", by="source"):
    return {"v": v, "state": state, "src": src, "by": by}


# ------------------------------------------------------------------------------------------------------------- assets
def upsert_asset(ws: Workspace, a: Asset, source_id: str | None, *, wtype: str | None = None, attrs: dict | None = None, declared: bool = False,
                 status: dict | None = None, class_state: str = "confirmed", class_reason: str = "", now: str | None = None) -> str:
    now = now or now_iso()
    wt = ws.ensure_type(wtype or (a.context or {}).get("wtype") or wtype_for(a.type), list((attrs or {}).keys()) + list(a.identifiers.keys()))
    ex = ws.one("SELECT * FROM assets WHERE id=?", (a.id,))
    merged = json.loads(ex["attrs_json"]) if ex else {}
    incoming = {k: (v if isinstance(v, dict) and "v" in v else _fv(v, src=", ".join(a.discovered_by[:2]) or "source")) for k, v in (attrs or {}).items()}
    for k, v in a.identifiers.items():
        if v not in (None, "", [], {}) and k not in incoming:
            incoming[k] = _fv(v, src=", ".join(a.discovered_by[:2]) or "source")
    for k, v in incoming.items():
        cur = merged.get(k)
        if cur and cur.get("by") == "user":          # a human's answer is never overwritten by a scanner
            continue
        merged[k] = v
    srcs = set(json.loads(ex["source_ids_json"])) if ex else set()
    if source_id:
        srcs.add(source_id)
    cov_status = (status or {}).get("status") or (ex["cov_status"] if ex else "not_assessed" if declared else "unknown")
    cov_detail = json.dumps(status or ({} if not ex else json.loads(ex["cov_json"] or "{}")), default=str)
    assessed_now = cov_status in ("assessed", "partially_assessed")
    core_json = json.dumps(a.to_dict(), default=str)
    if ex:
        # a classification the user confirmed stays; scanner may only refine inferred ones
        keep_class = ex["class_state"] == "confirmed" and ex["class_reason"].startswith("user")
        ws.x("""UPDATE assets SET core_type=?, core_json=?, attrs_json=?, source_ids_json=?, last_seen=?, last_assessed=COALESCE(?, last_assessed),
                cov_status=?, cov_json=?, exposure=?, parent_id=COALESCE(?, parent_id), declared=?, type=CASE WHEN ?=1 THEN type ELSE ? END,
                class_state=CASE WHEN ?=1 THEN class_state ELSE ? END, class_reason=CASE WHEN ?=1 THEN class_reason ELSE ? END WHERE id=?""",
             (a.type, core_json, json.dumps(merged, default=str), json.dumps(sorted(srcs)), now, now if assessed_now else None, cov_status, cov_detail,
              a.exposure or "unknown", a.parent_id, 1 if (declared and not assessed_now and ex["declared"]) else 0, 1 if keep_class else 0, wt,
              1 if keep_class else 0, class_state, 1 if keep_class else 0, class_reason, a.id))
    else:
        ws.x("""INSERT INTO assets(id,type,name,core_type,core_json,attrs_json,class_state,class_reason,parent_id,source_ids_json,first_seen,last_seen,last_assessed,
                cov_status,cov_json,exposure,tags_json,declared,criticality) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
             (a.id, wt, a.name, a.type, core_json, json.dumps(merged, default=str), class_state, class_reason, a.parent_id, json.dumps(sorted(srcs)), now, now,
              now if assessed_now else None, cov_status, cov_detail, a.exposure or "unknown", json.dumps(a.tags), 1 if declared else 0, (a.context or {}).get("criticality", "")))
        ws.event("asset", a.id, "discovered", note=f"type={wt}; {class_reason}".strip("; "))
    return a.id


def add_relationship(ws: Workspace, src: str, dst: str, kind: str, state: str = "inferred", source_id: str | None = None):
    if src == dst:
        return
    ws.x("INSERT OR IGNORE INTO relationships(src,dst,kind,state,source_id,created) VALUES(?,?,?,?,?,?)", (src, dst, kind, state, source_id, now_iso()))


def field_view(ws: Workspace, row: dict) -> list[dict]:
    """Every attribute the type defines is shown with an explicit state: confirmed / inferred / missing / not_applicable."""
    t = ws.get_type(row["type"]) or {"attrs": []}
    have = json.loads(row["attrs_json"] or "{}")
    out, seen = [], set()
    for a in t["attrs"]:
        seen.add(a["name"])
        f = have.get(a["name"])
        if f and f.get("state") == "not_applicable":
            out.append({"name": a["name"], "label": a["label"], "value": None, "state": "not_applicable", "src": f.get("src", "")})
        elif f and f.get("v") not in (None, "", [], {}):
            out.append({"name": a["name"], "label": a["label"], "value": f["v"], "state": f.get("state", "confirmed"), "src": f.get("src", "")})
        else:
            out.append({"name": a["name"], "label": a["label"], "value": None, "state": "missing", "src": ""})
    for k, f in have.items():
        if k not in seen and f.get("v") not in (None, "", [], {}):
            out.append({"name": k, "label": k.replace("_", " "), "value": f["v"], "state": f.get("state", "confirmed"), "src": f.get("src", "")})
    return out


def set_field(ws: Workspace, asset_id: str, name: str, value, state: str = "confirmed", actor: str = "user"):
    if state not in ("confirmed", "inferred", "not_applicable"):
        raise ValueError("state must be confirmed, inferred or not_applicable (missing is computed)")
    row = ws.one("SELECT attrs_json FROM assets WHERE id=?", (asset_id,))
    if not row:
        raise KeyError(asset_id)
    attrs = json.loads(row["attrs_json"] or "{}")
    old = (attrs.get(name) or {}).get("v")
    attrs[name] = _fv(value, state, "user", "user")
    ws.x("UPDATE assets SET attrs_json=? WHERE id=?", (json.dumps(attrs, default=str), asset_id))
    ws.event("asset", asset_id, "field_changed", actor, name, old, value if state != "not_applicable" else "(not applicable)")


def reclassify(ws: Workspace, asset_id: str, new_type: str, actor: str = "user"):
    row = ws.one("SELECT type FROM assets WHERE id=?", (asset_id,))
    if not row:
        raise KeyError(asset_id)
    ws.ensure_type(new_type)
    ws.x("UPDATE assets SET type=?, class_state='confirmed', class_reason='user confirmed' WHERE id=?", (new_type, asset_id))
    ws.event("asset", asset_id, "reclassified", actor, "type", row["type"], new_type)


# ----------------------------------------------------------------------------------------------------------- run ingest
def ingest_run(ws: Workspace, run: RunResult, source_id: str | None, kind: str = "scan", label: str = "", declared_ids: set | None = None,
               type_overrides: dict | None = None, class_info: dict | None = None) -> dict:
    now = now_iso()
    type_overrides, class_info = type_overrides or {}, class_info or {}
    # migration: CDN attribution was once a FINDING on a 'cdn-edge:<provider>' anchor; since the redesign it is a
    # plain asset row with the grouping detail in its context. Archive old anchors and resolve their findings so a
    # workspace never shows the removed per-provider finding.
    legacy = [r["id"] for r in ws.q("SELECT id FROM assets WHERE archived=0 AND name LIKE 'cdn-edge:%'")]
    if legacy:
        marks = ",".join("?" * len(legacy))
        ws.x(f"UPDATE assets SET archived=1 WHERE id IN ({marks})", legacy)
        ws.x(f"UPDATE findings SET status='resolved', resolved_at=? WHERE asset_id IN ({marks}) AND algorithm='CDN-EDGE' AND status IN ('open','triaged','in_progress','mitigated')", (now, *legacy))
    rows = {r["finding_id"]: r for r in core.inventory_rows(run)}
    cov_by_asset: dict[str, list] = defaultdict(list)
    for c in run.coverage:
        cov_by_asset[c["asset_id"]].append(c)
    stats = Counter()
    if not ws.get_setting("inaccessible_is_failure", True):
        # The user chose that unreachable is NOT a failure. A probe that could not reach the target records
        # 'timeout'/'inaccessible', which the engine labels assessment_failed - re-label those endpoints 'inaccessible'
        # (honest: not reachable from this machine) so the Coverage page never says "assessment failed" for them.
        # A record of 'failed' (the port answered but the assessment broke) is a genuine failure and stays.
        for aid in run.assets:
            if (run.statuses.get(aid) or {}).get("status") != "assessment_failed":
                continue
            results = {c.get("result") for c in cov_by_asset.get(aid, [])}
            if results and results <= {"timeout", "inaccessible"}:
                run.statuses[aid] = {**run.statuses[aid], "status": "inaccessible",
                                    "note": "could not be reached from this machine; recorded as not reachable (per your Settings), not as a failed assessment"}
    for aid, a in run.assets.items():
        st = run.statuses.get(aid) or {"status": "unknown"}
        upsert_asset(ws, a, source_id, wtype=type_overrides.get(aid), status=st, declared=bool(declared_ids and aid in declared_ids), now=now,
                     class_state=class_info.get(aid, ("confirmed", ""))[0], class_reason=class_info.get(aid, ("confirmed", ""))[1])
        ws.x("DELETE FROM coverage_records WHERE asset_id=?", (aid,))
        for c in cov_by_asset.get(aid, []):
            ws.x("INSERT INTO coverage_records(asset_id,run_id,rec_json) VALUES(?,?,?)", (aid, run.run_id, json.dumps(c, default=str)))
        if a.parent_id:
            add_relationship(ws, a.parent_id, aid, "contains", "confirmed", source_id)
        for rel in (a.context or {}).get("relations", []):
            if rel.get("to") in run.assets:
                add_relationship(ws, aid, rel["to"], rel["kind"], "inferred", source_id)
    seen = set()
    for fid, f in run.findings.items():
        seen.add(fid)
        r = rows.get(fid, {})
        ex = ws.one("SELECT status FROM findings WHERE id=?", (fid,))
        vals = (f.asset_id, r.get("priority"), r.get("track"), f.algorithm, f.usage_state, f.evidence_quality, f.confidence, f.title, f.first_location,
                json.dumps(f.to_dict(), default=str), json.dumps(r, default=str))
        if not ex:
            ws.x("""INSERT INTO findings(id,asset_id,priority,track,algorithm,usage_state,evidence_quality,confidence,title,location,core_json,row_json,status,first_seen,last_seen,first_run,last_run)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'open',?,?,?,?)""", (fid, *vals, now, now, run.run_id, run.run_id))
            ws.event("finding", fid, "discovered", note=f"run {run.run_id}; methods: {', '.join(f.methods)}")
            stats["new"] += 1
        else:
            ws.x("""UPDATE findings SET asset_id=?,priority=?,track=?,algorithm=?,usage_state=?,evidence_quality=?,confidence=?,title=?,location=?,core_json=?,row_json=?,
                    last_seen=?, last_run=? WHERE id=?""", (*vals, now, run.run_id, fid))
            if ex["status"] in ("resolved", "mitigated"):
                kind_ev = "regressed" if ex["status"] == "resolved" else "mitigation_not_effective"
                ws.x("UPDATE findings SET status='open', resolved_at=NULL WHERE id=?", (fid,))
                ws.event("finding", fid, kind_ev, "system", "status", ex["status"], "open", f"observed again in run {run.run_id}")
                stats["regressed"] += 1
            else:
                stats["unchanged"] += 1
    # resolution: only for assets that were genuinely re-assessed in this run (same rule as run diff)
    for aid, st in run.statuses.items():
        if st.get("status") not in ("assessed", "partially_assessed"):
            continue
        for ex in ws.q("SELECT id, status FROM findings WHERE asset_id=? AND status IN ('open','triaged','in_progress','mitigated')", (aid,)):
            if ex["id"] in seen:
                continue
            partial = st["status"] == "partially_assessed"
            ws.x("UPDATE findings SET status='resolved', resolved_at=? WHERE id=?", (now, ex["id"]))
            ws.event("finding", ex["id"], "auto_resolved", "system", "status", ex["status"], "resolved",
                     f"not observed in run {run.run_id}" + ("; asset coverage was PARTIAL, so absence is not proof of a fix - verify" if partial else "; asset fully assessed by the methods run"))
            stats["resolved"] += 1
    summary = {"assets": len(run.assets), "findings": len(run.findings), "coverage": dict(Counter(s.get("status") for s in run.statuses.values())), **{k: v for k, v in stats.items()}}
    gids = ",".join(g.get("id", "") for g in (run.scope.get("groups") or []))
    ws.x("INSERT OR REPLACE INTO runs(id,source_id,kind,label,started,finished,summary_json,blob,group_ids) VALUES(?,?,?,?,?,?,?,?,?)",
         (run.run_id, source_id, kind, label, run.started, run.finished, json.dumps(summary), Workspace.pack(run.to_dict()), gids))
    eps = [aid for aid, a in run.assets.items() if a.type == "network_endpoint"]
    rollup(ws, eps if eps else None)      # batch scans pass only their own endpoints: same result, without re-deriving the whole workspace per batch
    snapshot_metrics(ws, run.run_id, label or kind)
    return summary


# -------------------------------------------------------------------------------------------------------- current state
def current_run(ws: Workspace, include_closed: bool = False) -> RunResult:
    """The workspace's current state as a RunResult, so all existing reports/exports apply unchanged.
    The time window is the latest ingested run's (or 'imported at' the newest observation); priorities
    are recomputed with the current rules (flagged in run.scope so the report header can say so)."""
    last = ws.one("SELECT started, finished FROM runs ORDER BY id DESC LIMIT 1")
    newest_obs = ws.one("SELECT MAX(last_seen) t FROM findings")["t"] if ws.one("SELECT COUNT(*) n FROM findings")["n"] else ""
    started = (last or {}).get("started") or newest_obs or now_iso()
    finished = (last or {}).get("finished") or newest_obs or started
    r = RunResult(run_id="workspace-current", started=started, finished=finished, scope_name="workspace",
                  scope={"hndl_horizon_years": ws.get_setting("hndl_horizon_years", 10), "policy_profile": "nist-ir-8547",
                         "reassessed_with_current_rules": True, "generated_at": now_iso()})
    for row in ws.q("SELECT id, core_json, cov_status, cov_json FROM assets WHERE archived=0"):
        d = json.loads(row["core_json"])
        r.assets[row["id"]] = Asset(**d)
        st = json.loads(row["cov_json"] or "{}")
        st["status"] = row["cov_status"]
        r.statuses[row["id"]] = st
    clause = "" if include_closed else "WHERE status NOT IN ('resolved')"
    for row in ws.q(f"SELECT id, core_json FROM findings {clause}"):
        f = finding_from_dict(json.loads(row["core_json"]))
        if f.asset_id in r.assets:
            r.findings[row["id"]] = f
    r.coverage = [json.loads(x["rec_json"]) for x in ws.q("SELECT rec_json FROM coverage_records")]
    r.blind_spots = PLATFORM_BLIND_SPOTS
    # C9 at report time: a leaf certificate whose names do not cover the endpoint's hostname is a
    # classical finding, computable from STORED data (subject, SANs, endpoint name) - no rescan
    # needed. The scan-time check in netprobe stays; this covers runs scanned before it existed.
    _synthesize_name_mismatches(r)
    # Re-assess with the CURRENT rules: findings may have been ingested by an older version of the
    # prioritisation policy, and every report/export must reflect the rules in force NOW, not the
    # rules at scan time. Assessment is pure computation over stored evidence - nothing is invented.
    from .. import pipeline
    pipeline.finalize_findings(r.findings, r.assets)
    return r


def _cn(dn) -> str:
    m = re.search(r"CN\s*=\s*([^,]+)", str(dn or ""))
    return m.group(1).strip() if m else ""


def _synthesize_name_mismatches(r) -> None:
    """For every leaf certificate finding whose names do not cover the presenting endpoint's
    hostname: mark it (covers_hostname=False) and add a CERT-HOSTNAME-MISMATCH finding on the
    endpoint. Idempotent: re-runs find the existing synthesized finding and skip."""
    import re as _re
    from ..collectors.certs import names_cover
    from ..model import Evidence, Finding, now_iso

    def host_of(aid):
        a = r.assets.get(aid)
        if a is None or a.parent_id is None:
            return ""
        par = r.assets.get(a.parent_id)
        name = par.name if par else ""
        h = name.rsplit(":", 1)[0] if ":" in name else name
        return "" if _re.fullmatch(r"[\d.]+", h) else h          # an IP claims no name: nothing to mismatch

    seen = {f.attrs.get("_mismatch_key") for f in r.findings.values() if f.algorithm == "CERT-HOSTNAME-MISMATCH"}
    seen_fake = {(f.attrs.get("issuer"), f.attrs.get("subject"), f.asset_id) for f in r.findings.values() if f.algorithm == "CERT-DEFAULT-FAKE"}
    for f in list(r.findings.values()):
        if f.category != "certificate" or f.attrs.get("covers_hostname") is not None:
            continue
        # C10 at report time: a self-signed NON-CA certificate (default/placeholder, e.g. an
        # ingress controller's fake certificate) gets its classical finding synthesized from
        # stored attrs - runs scanned before the check existed benefit without a rescan
        if f.attrs.get("self_signed") and not f.attrs.get("is_ca"):
            keyf = (str(f.attrs.get("issuer") or ""), str(f.attrs.get("subject") or ""), f.asset_id)
            if keyf not in seen_fake:
                seen_fake.add(keyf)
                a0 = r.assets.get(f.asset_id)
                ep0 = r.assets.get(a0.parent_id) if a0 is not None and a0.parent_id else None
                if ep0 is not None:
                    import hashlib as _hl0
                    fid0 = "synth-default-fake-" + _hl0.sha256("|".join(keyf).encode()).hexdigest()[:12]
                    r.findings[fid0] = Finding(
                        id=fid0, asset_id=ep0.id, category="config", algorithm="CERT-DEFAULT-FAKE",
                        raw_algorithm="CERT-DEFAULT-FAKE", title=f"Default or self-signed certificate served: {_cn(f.attrs.get('subject'))}",
                        purpose="protocol", pqc_state="protocol_version", usage_state="observed_in_use",
                        evidence=[Evidence(method="net.tls_handshake", kind="confirmed_observed", location=ep0.name)],
                        attrs={"subject": str(f.attrs.get("subject") or ""), "issuer": str(f.attrs.get("issuer") or ""),
                               "serial": str(f.attrs.get("serial") or ""), "san": list(f.attrs.get("san") or [])[:10],
                               "self_signed_leaf": True, "cert_names": [_cn(f.attrs.get("subject"))]},
                        first_location=ep0.name)
            continue
        tags = set(f.attrs.get("trust_tags") or [])
        if tags & {"root_ca", "intermediate_ca"} or (f.attrs.get("self_signed") and not f.attrs.get("is_ca")):
            continue                                              # CAs and fake/default certs are handled separately
        host = host_of(f.asset_id)
        if not host or names_cover(str(f.attrs.get("subject") or ""), f.attrs.get("san") or [], host):
            continue
        f.attrs["covers_hostname"] = False
        key = f"{f.asset_id}|{host}"
        if key in seen:
            continue
        seen.add(key)
        names = [n for n in [_cn(f.attrs.get("subject"))] + list(f.attrs.get("san") or [])[:5] if n]
        ep_id = r.assets.get(f.asset_id).parent_id
        import hashlib as _hl
        fid = "synth-name-mismatch-" + _hl.sha256(key.encode()).hexdigest()[:12]
        r.findings[fid] = Finding(
            id=fid, asset_id=ep_id, category="config",
            algorithm="CERT-HOSTNAME-MISMATCH", raw_algorithm="CERT-HOSTNAME-MISMATCH",
            title="Presented certificate does not cover the scanned hostname", purpose="protocol",
            pqc_state="protocol_version", usage_state="observed_in_use",
            evidence=[Evidence(method="net.tls_handshake", kind="confirmed_observed", location=r.assets.get(ep_id).name if r.assets.get(ep_id) else "")],
            attrs={"scanned_hostname": host, "cert_names": names, "covers_hostname": False,
                   "serial": str(f.attrs.get("serial") or ""), "subject": str(f.attrs.get("subject") or ""),
                   "_mismatch_key": key},
            first_location=r.assets.get(ep_id).name if r.assets.get(ep_id) else "")


# ----------------------------------------------------------------------------------------------------- finding workflow
def update_finding(ws: Workspace, fid: str, status: str | None = None, owner: str | None = None, team: str | None = None, note: str | None = None, actor: str = "user") -> dict:
    row = ws.one("SELECT status, owner, team FROM findings WHERE id=?", (fid,))
    if not row:
        raise KeyError(fid)
    if status is not None and status not in FINDING_STATUSES:
        raise ValueError(f"status must be one of {', '.join(FINDING_STATUSES)}")
    if status is not None and status != row["status"]:
        ws.x("UPDATE findings SET status=?, resolved_at=CASE WHEN ?='resolved' THEN ? ELSE resolved_at END WHERE id=?", (status, status, now_iso(), fid))
        ws.event("finding", fid, "status_changed", actor, "status", row["status"], status, note or "")
        note = None
    for field, val in (("owner", owner), ("team", team)):
        if val is not None and val != row[field]:
            ws.x(f"UPDATE findings SET {field}=? WHERE id=?", (val, fid))
            ws.event("finding", fid, "assigned", actor, field, row[field], val)
    if note:
        ws.event("finding", fid, "note", actor, note=note)
    return finding_detail(ws, fid)


def bulk_update(ws: Workspace, ids: list[str], **kw) -> int:
    n = 0
    for fid in ids:
        try:
            update_finding(ws, fid, **kw)
            n += 1
        except KeyError:
            pass
    return n


def _finding_row(r: dict) -> dict:
    row = json.loads(r["row_json"] or "{}")
    row.update({"workflow_status": r["status"], "owner": r["owner"], "team": r["team"], "first_seen": r["first_seen"], "last_seen": r["last_seen"], "resolved_at": r["resolved_at"]})
    return row


def _descendants(ws: Workspace, ids: list[str]) -> set:
    out, todo = set(), list(ids)
    while todo:
        i = todo.pop()
        if i in out:
            continue
        out.add(i)
        todo += [r["id"] for r in ws.q("SELECT id FROM assets WHERE parent_id=?", (i,))]
    return out


def list_findings(ws: Workspace, q: str = "", status: str = "", priority: str = "", track: str = "", asset_id: str = "", owner: str = "", team: str = "",
                  confidence: str = "", usage_state: str = "", limit: int = 500, offset: int = 0, include_closed: bool = False, page_by_group: bool = False,
                  include_observations: bool = True, hide_cdn_fronted: bool = False, actionability: str = "", group: str = "") -> dict:
    where, args = [], []
    if not status and not include_closed:
        where.append("f.status NOT IN ('resolved')")
    if not include_observations:
        # observations = positive/informational findings: NO risk on ANY track (classical AND quantum AND
        # hndl all "none"). A classical weakness (e.g. "Server accepts TLSv1.0") is a risk and stays visible
        # even when positive observations are hidden; unknown levels also stay visible (never "fine").
        where.append("(COALESCE(json_extract(f.row_json,'$.quantum_risk'),'') != 'none' OR COALESCE(json_extract(f.row_json,'$.hndl'),'') != 'none'"
                     " OR COALESCE(json_extract(f.row_json,'$.classical_risk'),'') != 'none')")
    if asset_id:
        asset_id = ",".join(sorted(_descendants(ws, [a for a in asset_id.split(",") if a])))
    for col, val in (("f.status", status), ("f.priority", priority), ("f.track", track), ("f.asset_id", asset_id), ("f.owner", owner), ("f.team", team),
                     ("f.confidence", confidence), ("f.usage_state", usage_state)):
        if val:
            vs = [v for v in val.split(",") if v]
            where.append(f"{col} IN ({','.join('?' * len(vs))})")
            args += vs
    if actionability:
        vs = [v for v in actionability.split(",") if v]
        where.append(f"json_extract(f.row_json,'$.actionability') IN ({','.join('?' * len(vs))})")
        args += vs
    if group:
        from . import groups as _G
        g = _G.resolve_group(ws, group)
        # the finding's ROOT asset (the one the UI groups under) carries the group; the root is
        # f.asset_id or its parent chain - computed once in Python, matched with IN (...)
        ids = set(_G.group_asset_ids(ws, g["id"]))
        # include the root's descendants (certificates, ports): their findings belong to the group
        desc = {r["id"] for r in ws.q("SELECT id, parent_id FROM assets WHERE parent_id IS NOT NULL AND archived=0") if r["parent_id"] in ids}
        members = sorted(ids | desc)
        where.append(f"f.asset_id IN ({','.join('?' * len(members))})" if members else "0")
        args += members
    if q:
        where.append("(LOWER(f.title) LIKE ? OR LOWER(f.algorithm) LIKE ? OR LOWER(a.name) LIKE ? OR LOWER(f.location) LIKE ?)")
        args += [f"%{q.lower()}%"] * 4
    w = ("WHERE " + " AND ".join(where)) if where else ""
    base = f"FROM findings f JOIN assets a ON a.id=f.asset_id {w}"
    par = {r["id"]: (r["parent_id"], r["name"]) for r in ws.q("SELECT id, parent_id, name FROM assets")}
    # CDN edge attribution per asset id (for the red 'behind X' badge in the finding details drawer)
    cdn_of = {}
    for r in ws.q("SELECT id, core_json FROM assets WHERE archived=0 AND core_json LIKE '%\"cdn_providers\"%' LIMIT 20000"):
        ident = json.loads(r["core_json"] or "{}").get("identifiers", {})
        if ident.get("cdn_providers"):
            cdn_of[r["id"]] = ident["cdn_providers"]
    # the findings page groups fronted assets under the CDN entry instead, so their groups are skipped when paging
    fronted_groups = set()
    if hide_cdn_fronted and cdn_of and not asset_id:
        for aid in cdn_of:
            root, hops = aid, 0
            while par.get(root, (None,))[0] and hops < 8:
                root, hops = par[root][0], hops + 1
            fronted_groups.add(root)
    total_findings = ws.one(f"SELECT COUNT(*) n {base}", args)["n"]
    if page_by_group:
        # the findings page shows findings GROUPED BY ASSET, so a page must hold N ASSETS with ALL their findings -
        # paging by raw findings would show 10 findings of 2-3 assets and look like '2-3 rows per page'
        light = ws.q(f"SELECT f.id, f.asset_id {base} ORDER BY f.priority, f.first_seen DESC LIMIT 100000", args)
        root_of, groups, gset = {}, [], set()
        for r in light:
            root, hops = r["asset_id"], 0
            while par.get(root, (None,))[0] and hops < 8:           # a finding on a port or certificate belongs to the host that was declared
                root, hops = par[root][0], hops + 1
            root_of[r["id"]] = root
            if root in fronted_groups:                             # fronted assets group under the CDN entry instead
                continue
            if root not in gset:
                gset.add(root)
                groups.append(root)
        page = set(groups[offset:offset + max(1, limit)])
        ids = [r["id"] for r in light if root_of[r["id"]] in page]
        rows, by_id = [], {}
        for i in range(0, len(ids), 500):                           # SQLite parameter limit: fetch in chunks
            chunk = ids[i:i + 500]
            got = ws.q(f"SELECT f.*, a.name asset_name, a.type asset_type FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id IN ({','.join('?' * len(chunk))})", chunk)
            rows += got
            by_id.update({r["id"]: r for r in got})
        rows = [by_id[i] for i in ids if i in by_id]                # keep the display order (priority, first_seen)
        out_total = len(groups)
    else:
        rows = ws.q(f"SELECT f.*, a.name asset_name, a.type asset_type {base} ORDER BY f.priority, f.first_seen DESC LIMIT ? OFFSET ?", (*args, min(limit, 2000), offset))
        out_total = total_findings
    out = []
    for r in rows:
        root, hops = r["asset_id"], 0
        while par.get(root, (None,))[0] and hops < 8:           # a finding on a port or certificate belongs to the host that was declared
            root, hops = par[root][0], hops + 1
        row = {**_finding_row(r), "id": r["id"], "asset_name": r["asset_name"], "asset_type": r["asset_type"], "group_id": root, "group_name": par.get(root, (None, r["asset_name"]))[1]}
        row["cdn"] = cdn_of.get(r["asset_id"]) or []             # providers whose published ranges the endpoint resolved into
        row["card"], row["port"] = finding_card(row)
        out.append(row)
    return {"total": out_total, "items": out, "total_findings": total_findings}


def finding_card(f: dict) -> tuple[str, str]:
    """Which service the finding is about (SSH, TLS on a port, certificate ...), so the page can group findings into cards."""
    m = (f.get("methods") or "") if isinstance(f.get("methods"), str) else ",".join(f.get("methods") or [])
    loc = f.get("location") or ""
    mm = re.search(r":(\d{1,5})(?:#|$)", loc)
    port = mm.group(1) if mm else ""
    suffix = f" (port {port})" if port else ""
    if "ssh" in m.lower() or (f.get("title") or "").lower().startswith("ssh"):
        return "SSH" + suffix, port
    if f.get("category") == "certificate" or f.get("asset_type") == "certificate":
        return "Certificates" + suffix, port
    if "tls" in m.lower() or "net." in m.lower():
        return "TLS" + suffix, port
    t = (f.get("asset_type") or "other").replace("_", " ")
    return "Configuration: " + t if "config" in m.lower() or "artifact" in m.lower() else t[:1].upper() + t[1:], port


def finding_detail(ws: Workspace, fid: str) -> dict:
    r = ws.one("SELECT f.*, a.name asset_name, a.type asset_type, a.cov_status asset_cov FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?", (fid,))
    if not r:
        raise KeyError(fid)
    d = json.loads(r["core_json"])
    row = _finding_row(r)
    ident = json.loads(ws.one("SELECT core_json FROM assets WHERE id=?", (r["asset_id"],))["core_json"] or "{}").get("identifiers", {})
    return {"id": fid, "asset": {"id": r["asset_id"], "name": r["asset_name"], "type": r["asset_type"], "coverage_status": r["asset_cov"]}, "workflow": {
            "status": r["status"], "owner": r["owner"], "team": r["team"], "first_seen": r["first_seen"], "last_seen": r["last_seen"], "resolved_at": r["resolved_at"],
            "first_run": r["first_run"], "last_run": r["last_run"]}, "finding": d, "row": row, "history": ws.events("finding", fid),
            "cdn": ident.get("cdn_providers") or [],             # the red 'behind X' badges in the drawer
            "why_flagged": explain(d, row)}


def explain(f: dict, row: dict) -> dict:
    """Evidence-based explanation: why flagged, what is known, what is uncertain, what to do."""
    ev = f.get("evidence", [])
    known = [f"Algorithm/feature: {f.get('algorithm')} ({f.get('purpose')}); usage state: {f.get('usage_state')}",
             f"Evidence quality: {f.get('evidence_quality')}; found by: {', '.join(sorted({e['method'] for e in ev})) or 'n/a'}"]
    for k in ("classical_risk", "quantum_risk", "hndl"):
        r = f.get(k) or {}
        if r.get("reasons"):
            known.append(f"{k.replace('_', ' ')}: {r.get('level')} - {'; '.join(r['reasons'][:3])}")
    at = f.get("attrs") or {}
    if at.get("trust_status"):
        known.append(f"Trust-path status: {at.get('trust_status')}" + (f" ({at.get('trust_basis') or at.get('verify_error')})" if (at.get("trust_basis") or at.get("verify_error")) else ""))
    if at.get("remediation_owner"):
        known.append(f"Remediation owner: {at.get('remediation_owner')} (ownership affects the remediation plan, never the technical tier)")
    if (f.get("priority") or {}).get("actionability") and f.get("priority", {}).get("actionability") != "unknown":
        known.append(f"Actionability: {f.get('priority', {}).get('actionability')}")
    unc = []
    if (f.get("priority") or {}).get("needs_context"):
        unc.append("Confidentiality lifetime is unknown: record the data's retention period and sensitivity (context rules) to refine this priority.")
    if f.get("usage_state") in ("configured", "declared_only", "supported_not_enabled", "used_in_code"):
        unc.append(f"'{f.get('usage_state')}' is not proof of use in production traffic.")
    if f.get("evidence_quality") in ("heuristic", "declared", "inferred"):
        unc.append(f"Evidence is '{f.get('evidence_quality')}': verify before acting.")
    for e in ev:
        unc += [x for x in e.get("limitations", [])][:2]
    return {"why": (f.get("priority") or {}).get("reasons", []), "known": known, "uncertain": list(dict.fromkeys(unc))[:6],
            "recommended": [r.get("action") for r in f.get("recommendations", [])], "recommendation_details": f.get("recommendations", [])}


# ------------------------------------------------------------------------------------------------------------- metrics
def snapshot_metrics(ws: Workspace, run_id: str = "", label: str = ""):
    active = "('open','triaged','in_progress','mitigated')"
    by_status = {r["status"]: r["n"] for r in ws.q("SELECT status, COUNT(*) n FROM findings GROUP BY status")}
    by_prio = {r["priority"]: r["n"] for r in ws.q(f"SELECT priority, COUNT(*) n FROM findings WHERE status IN {active} GROUP BY priority")}
    by_track = {r["track"]: r["n"] for r in ws.q(f"SELECT track, COUNT(*) n FROM findings WHERE status IN {active} GROUP BY track")}
    cov = {r["cov_status"]: r["n"] for r in ws.q(f"SELECT cov_status, COUNT(*) n FROM assets WHERE archived=0 AND parent_id IS NULL AND {ANCHOR_HIDE} GROUP BY cov_status")}
    # additive split: positive/informational observations (NO risk on ANY track: classical, quantum and
    # hndl all "none") vs everything else; open_by_priority still carries the raw total
    is_obs = "(json_extract(row_json,'$.quantum_risk')='none' AND json_extract(row_json,'$.hndl')='none' AND json_extract(row_json,'$.classical_risk')='none')"
    open_observations = ws.one(f"SELECT COUNT(*) n FROM findings WHERE status IN {active} AND {is_obs}")["n"]
    open_risks = ws.one(f"SELECT COUNT(*) n FROM findings WHERE status IN {active} AND NOT {is_obs}")["n"]
    hndl_unknown = ws.one(f"SELECT COUNT(*) n FROM findings WHERE status IN {active} AND json_extract(row_json,'$.hndl')='unknown' AND track='quantum_migration'")["n"]
    ws.x("INSERT INTO metrics(ts,run_id,label,json) VALUES(?,?,?,?)", (now_iso(), run_id, label,
          json.dumps({"findings_by_status": by_status, "open_by_priority": by_prio, "open_by_track": by_track, "coverage": cov,
                      "open_risks": open_risks, "open_observations": open_observations, "hndl_unknown_needs_context": hndl_unknown})))

def trend(ws: Workspace) -> list[dict]:
    return [{"ts": r["ts"], "run_id": r["run_id"], "label": r["label"], **json.loads(r["json"])} for r in ws.q("SELECT * FROM metrics ORDER BY id")]


# ---------------------------------------------------------------------------------------------------------------- views
def dashboard(ws: Workspace) -> dict:
    run = current_run(ws)
    rd = core.readiness_by_asset(run)
    top_assets = [r for r in ws.q(f"SELECT id FROM assets WHERE archived=0 AND parent_id IS NULL AND {ANCHOR_HIDE}")]
    cov = Counter(r["cov_status"] for r in ws.q(f"SELECT cov_status FROM assets WHERE archived=0 AND parent_id IS NULL AND {ANCHOR_HIDE}"))
    fst = {r["status"]: r["n"] for r in ws.q("SELECT status, COUNT(*) n FROM findings GROUP BY status")}
    active = "('open','triaged','in_progress','mitigated')"
    prio = {r["priority"]: r["n"] for r in ws.q(f"SELECT priority, COUNT(*) n FROM findings WHERE status IN {active} GROUP BY priority")}
    tracks = {r["track"]: r["n"] for r in ws.q(f"SELECT track, COUNT(*) n FROM findings WHERE status IN {active} GROUP BY track")}
    types = ws.q(f"SELECT type, COUNT(*) n FROM assets WHERE archived=0 AND parent_id IS NULL AND {ANCHOR_HIDE} GROUP BY type ORDER BY n DESC")
    gaps = ws.q(f"SELECT id, name, type, cov_status FROM assets WHERE archived=0 AND parent_id IS NULL AND {ANCHOR_HIDE} AND cov_status NOT IN ('assessed') ORDER BY cov_status LIMIT 8")
    unassigned = ws.one(f"SELECT COUNT(*) n FROM findings WHERE status IN {active} AND owner='' AND team=''")["n"]
    hndl = ws.one(f"SELECT COUNT(*) n FROM findings WHERE status IN {active} AND json_extract(row_json,'$.hndl') IN ('high','critical')")["n"]
    # needs-context: quantum-track findings whose confidentiality lifetime is unknown (never silently P2;
    # they are P3 until retention/sensitivity context is recorded)
    hndl_unknown = ws.one(f"SELECT COUNT(*) n FROM findings WHERE status IN {active} AND json_extract(row_json,'$.hndl')='unknown' AND track='quantum_migration'")["n"]
    # Risks vs Observations: a finding with NO risk on ANY track (classical, quantum and hndl all "none") is a
    # positive/informational observation (hybrid/PQC in use, strong ciphers, acceptable protocol versions), not
    # something to fix. A classical weakness (e.g. "Server accepts TLSv1.0") is a RISK even though its quantum
    # side is "none". Unknown levels count as risks: missing evidence is never presented as "fine".
    is_obs = "(json_extract(row_json,'$.quantum_risk')='none' AND json_extract(row_json,'$.hndl')='none' AND json_extract(row_json,'$.classical_risk')='none')"
    observations = ws.one(f"SELECT COUNT(*) n FROM findings WHERE status IN {active} AND {is_obs}")["n"]
    risks = ws.one(f"SELECT COUNT(*) n FROM findings WHERE status IN {active} AND NOT {is_obs}")["n"]
    return {"assets_top_level": len(top_assets), "assets_total": ws.one("SELECT COUNT(*) n FROM assets WHERE archived=0")["n"], "coverage": dict(cov),
            "readiness": dict(Counter(r["readiness_class"] for r in rd)), "findings_by_status": fst, "open_by_priority": prio, "open_by_track": tracks,
            "open_risks": risks, "open_observations": observations,
            "asset_types": types, "least_covered": gaps, "unassigned_open_findings": unassigned, "hndl_high": hndl, "hndl_unknown_needs_context": hndl_unknown,
            "pending_proposals": ws.one("SELECT COUNT(*) n FROM proposals WHERE status='pending'")["n"],
            "sources": ws.one("SELECT COUNT(*) n FROM sources")["n"], "trend": trend(ws)[-30:],
            "statement": "No asset is ever labelled 'ready'. Readiness classes describe evidence, not safety; unassessed or partially assessed assets are listed under coverage."}


def coverage_view(ws: Workspace, offset: int = 0, limit: int = 10, group: str = "") -> dict:
    run = current_run(ws)
    if group:
        from . import groups as _G
        g = _G.resolve_group(ws, group)
        ids = set(_G.group_asset_ids(ws, g["id"]))
        desc = {r["id"] for r in ws.q("SELECT id, parent_id FROM assets WHERE parent_id IS NOT NULL AND archived=0") if r["parent_id"] in ids}
        members = ids | desc
        run.assets = {k: v for k, v in run.assets.items() if k in members}
        run.statuses = {k: v for k, v in run.statuses.items() if k in members}
        run.coverage = [c for c in run.coverage if c.get("asset_id") in members]
    rep = core.coverage_report(run)
    rows = []
    for a in ws.q(f"SELECT id, name, type, cov_status, cov_json, last_assessed, declared, parent_id FROM assets WHERE archived=0 AND parent_id IS NULL AND {ANCHOR_HIDE} ORDER BY name LIMIT 500"):
        det = json.loads(a["cov_json"] or "{}").get("detail", {})
        recs = [json.loads(x["rec_json"]) for x in ws.q("SELECT rec_json FROM coverage_records WHERE asset_id=?", (a["id"],))]
        rows.append({"id": a["id"], "name": a["name"], "type": a["type"], "status": a["cov_status"], "last_assessed": a["last_assessed"], "declared_only": bool(a["declared"]),
                     "missing_methods": det.get("missing", []), "problems": det.get("problems", [])[:6],
                     "methods": [{"method": c["method"], "result": c["result"], "reason": c.get("reason", "")} for c in recs][:40]})
    ids = {x["id"] for x in rows}
    gaps_all = [g for g in rep.get("gaps", []) if g["asset_id"] in ids]
    gaps = gaps_all[offset:offset + limit]                     # 10 per page: a 90000-asset workspace must not render one huge table
    return {"summary": rep.get("totals"), "blind_spots": run.blind_spots, "assets": rows, "gaps": gaps, "gaps_total": len(gaps_all),
            "confidence_note": "An asset with no findings is NOT secure or PQC-ready: see its status and missing methods. Fewer assessed methods lower confidence in every conclusion."}


def migration_view(ws: Workspace, group: str = "") -> dict:
    """Phase membership uses the same rules as the roadmap report but over ALL findings (the roadmap lists a capped sample), so progress is real."""
    run = current_run(ws, include_closed=True)
    if group:
        from . import groups as _G
        g = _G.resolve_group(ws, group)
        ids = set(_G.group_asset_ids(ws, g["id"]))
        # findings live on certificates/ports too: include the group's descendants
        desc = {r["id"] for r in ws.q("SELECT id, parent_id FROM assets WHERE parent_id IS NOT NULL AND archived=0") if r["parent_id"] in ids}
        members = ids | desc
        run.assets = {k: v for k, v in run.assets.items() if k in members}
        run.findings = {k: v for k, v in run.findings.items() if v.asset_id in members}
    status = {r["id"]: r["status"] for r in ws.q("SELECT id, status FROM findings")}
    rm = core.roadmap(run)
    rows = core.inventory_rows(run)
    member = {
        0: [r for r in rows if r["track"] == "classical_hygiene" and r["priority"] in ("P0", "P1", "P2")],
        2: [r for r in rows if r["purpose"].startswith("key_establishment") and r["pqc_state"] == "classical_public_key" and r["hndl"] in ("critical", "high", "medium")],
        3: [r for r in rows if r["pqc_state"] == "classical_public_key" and "signature" in r["purpose"]],
        4: [r for r in rows if r["migration_readiness"] in ("classical_blocked_vendor", "classical_blocked_code_change", "classical_requires_stack_upgrade")],
        5: [r for r in rows if r["algorithm"] == "UNKNOWN" or r["status"] == "unresolved"],
    }
    gap_assets = [x for x in core.readiness_by_asset(run) if x["readiness_class"] in ("cannot_be_assessed", "incomplete_evidence")]
    phases = []
    for p in rm.get("phases", []):
        n = p["phase"]
        base = {"phase": n, "name": p["name"], "dependencies": p.get("dependencies", []), "verification": p.get("verification", [])}
        if n in member:
            ids = list(dict.fromkeys(r["finding_id"] for r in member[n]))
            c = Counter(status.get(i, "open") for i in ids)
            done = c["resolved"] + c["mitigated"]
            phases.append({**base, "kind": "findings", "total": len(ids), "by_status": dict(c), "done": done, "progress_pct": round(100 * done / len(ids)) if ids else None})
        elif n == 1:
            phases.append({**base, "kind": "visibility", "total": len(gap_assets), "by_status": {"gap": len(gap_assets)}, "done": 0, "progress_pct": None,
                           "assets": [{"id": g["asset_id"], "name": g["asset_name"], "class": g["readiness_class"], "why": "; ".join(g["reasons"])[:200]} for g in gap_assets[:50]]})
        else:
            phases.append({**base, "kind": "ongoing", "total": 0, "by_status": {}, "done": 0, "progress_pct": None})
    return {"phases": phases, "statement": rm.get("statement"), "never": rm.get("never"), "trend": trend(ws)}


# ------------------------------------------------------------------------------------------------------ asset queries
def _asset_row(r: dict, nf: dict | None = None) -> dict:
    ident = json.loads(r["core_json"] or "{}").get("identifiers", {})
    return {"id": r["id"], "name": r["name"], "type": r["type"], "core_type": r["core_type"], "class_state": r["class_state"], "class_reason": r["class_reason"],
            "coverage": r["cov_status"], "exposure": r["exposure"], "owner": r["owner"], "team": r["team"], "criticality": r["criticality"], "declared": bool(r["declared"]),
            "first_seen": r["first_seen"], "last_seen": r["last_seen"], "last_assessed": r["last_assessed"], "parent_id": r["parent_id"], "tags": json.loads(r["tags_json"] or "[]"),
            "open_findings": (nf or {}).get(r["id"], 0), "ports": (json.loads(r["attrs_json"] or "{}").get("ports") or {}).get("v", ""),
            "cdn": ident.get("cdn_providers") or [],
            "group_id": r.get("group_id") or "", "group_name": r.get("group_name") or "Ungrouped"}          # which CDN providers' published ranges the endpoint resolved into (edge attribution)


def list_assets(ws: Workspace, q: str = "", type_: str = "", coverage: str = "", exposure: str = "", owner: str = "", team: str = "", cdn: str = "", limit: int = 500, offset: int = 0, children: bool = False, group: str = "") -> dict:
    where, args = ["a.archived=0", ANCHOR_HIDE.replace("core_type", "a.core_type").replace("name", "a.name")], []   # grouping anchors are not inventory, in either view
    if not children:
        where.append("a.parent_id IS NULL")
    if coverage == "gaps":                                      # everything that is not fully assessed
        where.append("a.cov_status != 'assessed'")
        coverage = ""
    if group:
        from . import groups as _G
        g = _G.resolve_group(ws, group)
        # an asset belongs to the group via its OWN group_id or its PARENT's (scan-created
        # endpoints/certificates have no group of their own; they ride on the grouped subdomain)
        if g["id"] == _G.UNGROUPED:
            where.append("(a.group_id IS NULL OR a.group_id='') AND (a.parent_id IS NULL OR (SELECT group_id FROM assets WHERE id=a.parent_id) IS NULL)")
        else:
            where.append("(a.group_id=? OR (a.parent_id IS NOT NULL AND (SELECT group_id FROM assets WHERE id=a.parent_id)=?))")
            args += [g["id"], g["id"]]
    for col, val in (("a.type", type_), ("a.cov_status", coverage), ("a.exposure", exposure), ("a.owner", owner), ("a.team", team)):
        if val:
            vs = [v for v in val.split(",") if v]
            where.append(f"{col} IN ({','.join('?' * len(vs))})")
            args += vs
    if cdn:                                                      # assets whose own or their child endpoints resolved into a provider's published ranges
        vs = [v.strip() for v in cdn.split(",") if v.strip()]
        marks = ",".join("?" * len(vs))
        ident_hit = f"EXISTS (SELECT 1 FROM json_each(json_extract(x.core_json, '$.identifiers.cdn_providers')) WHERE value IN ({marks}))"
        where.append(f"({ident_hit.replace('x.core_json', 'a.core_json')} OR EXISTS (SELECT 1 FROM assets ch WHERE ch.archived=0 AND ch.parent_id=a.id AND {ident_hit.replace('x.core_json', 'ch.core_json')}))")
        args += vs + vs
    if q:
        where.append("(LOWER(a.name) LIKE ? OR LOWER(a.attrs_json) LIKE ?)")
        args += [f"%{q.lower()}%"] * 2
    w = " AND ".join(where)
    total = ws.one(f"SELECT COUNT(*) n FROM assets a WHERE {w}", args)["n"]
    rows = ws.q(f"SELECT a.*, g.name AS group_name FROM assets a LEFT JOIN asset_groups g ON g.id = a.group_id WHERE {w} ORDER BY a.name LIMIT ? OFFSET ?", (*args, min(limit, 2000), offset))
    parent = {r["id"]: r["parent_id"] for r in ws.q("SELECT id, parent_id FROM assets")}
    nf: dict = {}
    for r in ws.q("SELECT asset_id, COUNT(*) n FROM findings WHERE status IN ('open','triaged','in_progress') GROUP BY asset_id"):
        a, hops = r["asset_id"], 0
        while a and hops < 8:                       # a finding on a port counts toward the host (and any higher parent)
            nf[a] = nf.get(a, 0) + r["n"]
            a, hops = parent.get(a), hops + 1
    kids = Counter(v for v in parent.values() if v)
    items = [_asset_row(r, nf) for r in rows]
    for it in items:
        it["children"] = kids.get(it["id"], 0)
    # a host row also shows the CDN attribution of the endpoints probed under it (the badge describes the scan result)
    by_id = {it["id"]: it for it in items}
    ph = ",".join("?" * len(by_id)) or "''"
    for ch in ws.q(f"SELECT parent_id, core_json FROM assets WHERE archived=0 AND parent_id IN ({ph})", list(by_id)):
        provs = json.loads(ch["core_json"] or "{}").get("identifiers", {}).get("cdn_providers") or []
        if provs and ch["parent_id"] in by_id:
            cur = by_id[ch["parent_id"]].get("cdn") or []
            by_id[ch["parent_id"]]["cdn"] = sorted(set(cur) | set(provs))
    return {"total": total, "items": items}


# --------------------------------------------------------------------------- CDN range attribution (reference data, never scan targets)
def get_cdn_ranges(ws: Workspace) -> dict:
    """Stored published-range snapshots: {provider: {"url": snapshot | None, "manual": snapshot | None}}."""
    return ws.get_setting("cdn_ranges") or {}


def get_cdn_ranges(ws: Workspace) -> dict:
    """Stored published-range snapshots: {provider: {"url": snapshot | None, "manual": snapshot | None}}."""
    return ws.get_setting("cdn_ranges") or {}


def _cdn_ranges_off(ws: Workspace) -> set:
    """Providers whose bundled default the user explicitly switched OFF (a removal must stick: the default
    otherwise comes back on every scan). Fetching or pasting a list for the provider switches it back on."""
    return set(ws.get_setting("cdn_ranges_off") or [])


def _set_cdn_ranges_off(ws: Workspace, off: set) -> None:
    ws.set_setting("cdn_ranges_off", sorted(off))


def _bundled_snapshot(provider: str) -> dict:
    """The provider's list as shipped with the tool (a frozen copy of its published list): used as the DEFAULT until
    the user fetches a fresh one or pastes their own. Reference data, never scanned."""
    d = cdnranges.BUNDLED_DEFAULTS.get(provider) or {}
    return {"provider": provider, "source": "bundled", "url": d.get("url") or (preset_urls(provider) or [""])[0],
            "fetched_at": cdnranges.BUNDLED_FETCHED_AT, "lines": len(d.get("cidrs") or []), "valid": len(d.get("cidrs") or []),
            "invalid": 0, "sha256": "", "cidrs": list(d.get("cidrs") or []), "private_flagged": []}


def cdn_range_view(ws: Workspace) -> dict:
    """What the Connections page shows: the bundled defaults plus every stored snapshot with its age (a fetch never
    happens implicitly). The bundled lists apply to every scan until replaced or switched off."""
    stored = get_cdn_ranges(ws)
    off = _cdn_ranges_off(ws)
    ranges = []
    for prov in sorted(set(cdnranges.BUNDLED_DEFAULTS) | set(stored)):
        if prov in stored:                                # a stored list replaces the bundled default for that provider
            for kind in ("url", "manual"):
                snap = (stored[prov] or {}).get(kind)
                if snap:
                    snap = dict(snap)
                    snap["age_days"] = snapshot_age_days(snap)
                    snap["stale"] = _range_stale(snap)
                    snap["list_kind"] = kind
                    snap["bundled_default"] = False
                    ranges.append(snap)
        elif prov in cdnranges.BUNDLED_DEFAULTS and prov in off:   # explicitly switched off: shown, restorable
            snap = _bundled_snapshot(prov)
            snap["age_days"] = snapshot_age_days(snap)
            snap["stale"] = _range_stale(snap)
            snap["list_kind"] = "bundled"
            snap["bundled_default"] = True
            snap["off"] = True
            ranges.append(snap)
        elif prov in cdnranges.BUNDLED_DEFAULTS:          # never configured: the shipped default is in effect
            snap = _bundled_snapshot(prov)
            snap["age_days"] = snapshot_age_days(snap)
            snap["stale"] = _range_stale(snap)
            snap["list_kind"] = "bundled"
            snap["bundled_default"] = True
            ranges.append(snap)
    return {"presets": {p: preset_urls(p) for p in sorted(PRESET_URLS)},
            "ranges": ranges,
            "providers": sorted({str(s.get("provider")) for s in ranges}),
            "attribution": cdn_fronted_findings(ws),
            "stale_after_days": 30,
            "note": "The bundled lists of the three providers are in effect from the first scan; the buttons replace "
                    "them with a fresh fetch or your own pasted ranges (kept as the last snapshot, so the tool stays "
                    "usable offline). A list older than 30 days is marked stale. These ranges are reference data for "
                    "attribution: they are never scanned."}


def save_cdn_range(ws: Workspace, snap: dict, kind: str) -> dict:
    """Store one snapshot (kind 'url' or 'manual'); it coexists with the provider's other list (union at match time)
    and switches the provider's bundled default back ON if it was off."""
    ranges = get_cdn_ranges(ws)
    prov = str(snap.get("provider"))
    parts = dict(ranges.get(prov) or {})
    parts[kind] = snap
    ranges[prov] = parts
    ws.set_setting("cdn_ranges", ranges)
    off = _cdn_ranges_off(ws)
    if prov in off:
        _set_cdn_ranges_off(ws, off - {prov})
    return snap


def delete_cdn_range(ws: Workspace, provider: str, kind: str = "") -> dict:
    """Remove one list of a provider (kind 'url'/'manual'), or the whole provider when kind is empty. Removing a
    BUNDLED default (or its last stored list) switches that provider's attribution OFF; it can be restored by
    fetching or pasting a list for it again."""
    ranges = get_cdn_ranges(ws)
    prov = norm_provider(provider)
    if prov in ranges:
        if kind in ("url", "manual") and kind in ranges[prov]:
            del ranges[prov][kind]
            if not ranges[prov]:
                del ranges[prov]
        else:
            del ranges[prov]
        ws.set_setting("cdn_ranges", ranges)
    if kind in ("", "bundled") or prov not in ranges:      # the request was the provider's effective default: switch it off
        off = _cdn_ranges_off(ws)
        if prov in cdnranges.BUNDLED_DEFAULTS or prov in off:
            _set_cdn_ranges_off(ws, off | {prov})
    return {"provider": prov, "left": sorted(set(cdnranges.BUNDLED_DEFAULTS) & (set(get_cdn_ranges(ws)) | (set(cdnranges.BUNDLED_DEFAULTS) - _cdn_ranges_off(ws))))}


def cdn_ranges_for_scan(ws: Workspace) -> list[dict]:
    """Every snapshot that applies to a scan: the user's stored lists, falling back to each provider's bundled
    default when nothing was fetched or pasted for it and it was not switched off. Reference data only, never scan targets."""
    stored = get_cdn_ranges(ws)
    off = _cdn_ranges_off(ws)
    out = []
    for prov in sorted(set(cdnranges.BUNDLED_DEFAULTS) | set(stored)):
        parts = stored.get(prov) or {}
        got = False
        for kind in ("url", "manual"):
            snap = parts.get(kind)
            if snap and snap.get("cidrs"):
                out.append(snap)
                got = True
        if not got and prov in cdnranges.BUNDLED_DEFAULTS and prov not in off:
            out.append(_bundled_snapshot(prov))
    return out


def cdn_fronted_findings(ws: Workspace) -> list[dict]:
    """The CDN attribution rows: one per provider, every endpoint behind it (with its asset id, so the UI can open
    that endpoint's findings). There is no attribution FINDING: the endpoints' own findings are reached through
    these rows."""
    rows: dict[str, dict] = {}
    for r in ws.q("SELECT id, name, parent_id, core_json FROM assets WHERE archived=0 AND core_json LIKE '%\"cdn_providers\"%' LIMIT 20000"):
        ident = json.loads(r["core_json"] or "{}").get("identifiers", {})
        provs = ident.get("cdn_providers") or []
        if not provs:
            continue
        matches = ident.get("cdn_matches") or []
        for p in provs:
            e = rows.setdefault(p, {"provider": p, "endpoints": [], "matched_cidrs": set(), "asset_ids": set(), "group_ids": set()})
            e["endpoints"].append({"name": r["name"], "asset_id": r["id"],
                                   "cidrs": sorted(c.split(":", 1)[1] for c in matches if c.startswith(p + ":"))})
            e["asset_ids"].add(r["id"])
            e["group_ids"].add(r["parent_id"] or r["id"])
            e["matched_cidrs"] |= {c.split(":", 1)[1] for c in matches if c.startswith(p + ":")}
    return sorted(({"provider": v["provider"], "endpoints": sorted(v["endpoints"], key=lambda x: x["name"]),
                    "matched_cidrs": sorted(v["matched_cidrs"]), "asset_ids": sorted(v["asset_ids"]), "group_ids": sorted(v["group_ids"])}
                   for v in rows.values()), key=lambda x: x["provider"])


# --------------------------------------------------------------------------- CDN-discovered hosts (DNS-only, origins)
def _addr_kind(v: str) -> str:
    """'private' / 'public' for IP literals, '' for names (they are neither)."""
    try:
        ip = ipaddress.ip_address(str(v or "").strip())
    except ValueError:
        return ""
    return "private" if (ip.is_private or ip.is_loopback or ip.is_link_local) else "public"


def _norm_host(v: str) -> str:
    v = str(v or "").strip().strip("[]").lower()
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return v


def cdn_candidate_hosts(ws: Workspace, zone_id: str | None = None, include_declined: bool = False) -> list[dict]:
    """Hosts found through CDN imports that are not assets the user manages yet: DNS-only A/AAAA targets (private AND
    public) plus discovered origin addresses, deduplicated by address, all hostnames for one address kept together
    (they become SNI names when it is scanned). Addresses the user declined are left out unless include_declined
    (the zone page still offers them). Private and public are treated alike: through a VPN a private address is as
    scannable as a public one."""
    from . import classify as K
    zones = {r["id"]: r["name"].split(":", 1)[-1] for r in ws.q("SELECT id, name FROM assets WHERE archived=0 AND core_type='cdn_zone'")}
    managed = {_norm_host(r["name"]) for r in ws.q("SELECT name, type FROM assets WHERE archived=0") if r["type"] in SCANNABLE_TYPES}
    declined = {_norm_host(x) for x in ws.get_setting("cdn_declined_hosts", [])}
    out: dict[str, dict] = {}

    def add(addr: str, kind: str, zone: str, origin: bool, hostname: str = "", port=None) -> dict | None:
        key = _norm_host(addr)
        if not key or key in managed or (not include_declined and key in declined):
            return None
        if hostname and _norm_host(hostname) in managed:        # the user already tracks this host by its name
            return None
        e = out.setdefault(key, {"address": addr.strip("[]"), "kind": kind, "hostnames": [], "origin": origin, "zone": zone, "port": port, "wtype": "ip_address" if kind else "domain"})
        if hostname and hostname not in e["hostnames"]:
            e["hostnames"].append(hostname)
        return e

    for r in ws.q("SELECT core_json, parent_id FROM assets WHERE archived=0 AND core_type='cdn_hostname'"):
        d = json.loads(r["core_json"])
        ident = d.get("identifiers") or {}
        if ident.get("proxied") or str(ident.get("record_type") or "").upper() not in ("A", "AAAA"):
            continue
        if zone_id and r["parent_id"] != zone_id:
            continue
        tgt = str(ident.get("origin") or "").strip()
        kind = _addr_kind(tgt)
        if kind:
            add(tgt, kind, zones.get(r["parent_id"], "?"), False, hostname=str(ident.get("hostname") or d.get("name") or "").strip())
    for r in ws.q("SELECT id, core_json FROM assets WHERE archived=0 AND core_type='other' AND name LIKE 'origin:%'"):
        d = json.loads(r["core_json"])
        ident = d.get("identifiers") or {}
        if ident.get("role") != "cdn_origin":
            continue
        addr = str(ident.get("address") or r["name"].split(":", 1)[-1]).strip()
        zid = next((x["dst"] for x in ws.q("SELECT dst FROM relationships WHERE src=? AND kind='origin_of' LIMIT 1", (r["id"],))), None)
        if zone_id and zid != zone_id:
            continue
        kind = _addr_kind(addr)
        e = add(addr, kind, zones.get(zid, "?"), True, port=ident.get("port"))
        if e and not kind:
            g = K.classify_host_token(addr)
            e["wtype"] = g[0] if g and g[0] in SCANNABLE_TYPES else "domain"
    return sorted(out.values(), key=lambda e: (e["kind"], e["address"]))


def cdn_pending_dns_only(ws: Workspace, zone_id: str) -> list[dict]:
    """What the zone page offers: this zone's DNS-only A/AAAA targets that are not user assets yet (declined ones included)."""
    return [t for t in cdn_candidate_hosts(ws, zone_id=zone_id, include_declined=True) if not t["origin"]]


def asset_detail(ws: Workspace, aid: str) -> dict:
    r = ws.one("SELECT * FROM assets WHERE id=?", (aid,))
    if not r:
        raise KeyError(aid)
    core_d = json.loads(r["core_json"])
    ctx = core_d.get("context") or {}
    rels = ws.q("SELECT rel.src, rel.dst, rel.kind, rel.state, sa.name sname, da.name dname, sa.type stype, da.type dtype FROM relationships rel "
                "LEFT JOIN assets sa ON sa.id=rel.src LEFT JOIN assets da ON da.id=rel.dst WHERE rel.src=? OR rel.dst=?", (aid, aid))
    cov = [json.loads(x["rec_json"]) for x in ws.q("SELECT rec_json FROM coverage_records WHERE asset_id=?", (aid,))]
    for ch in ws.q("SELECT id, name FROM assets WHERE parent_id=? AND archived=0 AND core_type='network_endpoint'", (aid,)):      # what was checked on its ports counts here
        cov += [{**json.loads(x["rec_json"]), "scope": ch["name"]} for x in ws.q("SELECT rec_json FROM coverage_records WHERE asset_id=?", (ch["id"],))]
    st = json.loads(r["cov_json"] or "{}")
    t = ws.get_type(r["type"]) or {}
    srcs = [ws.one("SELECT id, kind, name FROM sources WHERE id=?", (s,)) for s in json.loads(r["source_ids_json"] or "[]")]
    return {**_asset_row(r), "fields": field_view(ws, r), "type_info": t, "coverage_status": r["cov_status"], "coverage_detail": st, "coverage_records": cov,
            "visibility_gaps": ctx.get("visibility_gaps", []), "relationships": [{"from": x["src"], "from_name": x["sname"], "to": x["dst"], "to_name": x["dname"], "kind": x["kind"], "state": x["state"]} for x in rels],
            "findings": list_findings(ws, asset_id=aid, include_closed=True, limit=500)["items"],
            "children": [dict(c) for c in ws.q("SELECT id, name, type, cov_status coverage FROM assets WHERE parent_id=? AND archived=0 ORDER BY name", (aid,))],
            "needs": [{"text": t, "to": k} for t, k in NEEDS.get(r["type"], [])] if r["cov_status"] in ("not_assessed", "unknown") and not json.loads(r["source_ids_json"] or "[]") or (r["declared"] and r["type"] in NEEDS) else [],
            "history": ws.events("asset", aid), "sources": [s for s in srcs if s],
            "statement": "No findings does not mean secure or PQC-ready: check what was and was not assessed." if r["cov_status"] != "assessed" else "Every method required for this asset type succeeded; this still does not make it PQC-ready.",
            **({"dns_only_pending": cdn_pending_dns_only(ws, aid)} if r["core_type"] == "cdn_zone" else {})}


def asset_detail_min(ws: Workspace, aid: str) -> dict | None:
    r = ws.one("SELECT id, name, type, attrs_json FROM assets WHERE id=? AND archived=0", (aid,))
    if not r:
        return None
    d = dict(r)
    at = json.loads(d.pop("attrs_json") or "{}")
    d["ports"] = (at.get("ports") or {}).get("v", "")
    d["aliases"] = (at.get("aliases") or {}).get("v", "")       # hostnames sharing this address; sent as SNI when scanned
    return d


# ------------------------------------------------------------------------------------------- host/port roll-up, delete, needs
def _host_of(endpoint_name: str) -> str:
    n = endpoint_name.strip()
    if n.startswith("[") and "]" in n:
        return n[1:n.index("]")]
    return n.rsplit(":", 1)[0] if n.count(":") == 1 else n


def rollup(ws: Workspace, endpoint_ids: list | None = None):
    """Scanned 'host:port' endpoints become children of the asset the user declared for that host, and the declared asset's coverage is derived
    from its ports (so 443 being assessed is no longer shown as 'declared only'). 'Assessed' then means: every port you asked to check was assessed -
    other ports were not probed, and the note says so. The inaccessible_is_failure setting decides whether ports that could not be reached
    make the host 'assessment failed' (default) or leave it 'not assessed' - reachability depends on where this machine runs.

    endpoint_ids: recompute only for those endpoints' hosts (used after each scan batch, so a 90000-target run does not
    re-derive the whole workspace 450 times); the host statuses are still derived from ALL their ports, so the result is
    identical to the full pass."""
    strict = ws.get_setting("inaccessible_is_failure", True)
    fail_states = ("assessment_failed", "inaccessible") if strict else ("assessment_failed",)
    if endpoint_ids is not None and not endpoint_ids:
        return
    if endpoint_ids is None:
        hosts = {}
        for r in ws.q("SELECT id, name FROM assets WHERE archived=0 AND core_type NOT IN ('network_endpoint','certificate')"):
            hosts.setdefault(r["name"].lower(), r["id"])
        eps = ws.q("SELECT id, name, parent_id FROM assets WHERE archived=0 AND core_type='network_endpoint'")
    else:
        ph = ",".join("?" * len(endpoint_ids))
        names = [_host_of(r["name"]) for r in ws.q(f"SELECT name FROM assets WHERE id IN ({ph})", endpoint_ids)]
        hosts = {}
        for nm in {n.lower() for n in names}:
            r = ws.one("SELECT id FROM assets WHERE archived=0 AND core_type NOT IN ('network_endpoint','certificate') AND LOWER(name)=?", (nm,))
            if r:
                hosts[nm] = r["id"]
        eps = ws.q(f"SELECT id, name, parent_id FROM assets WHERE id IN ({ph})", endpoint_ids)
    touched = set()
    for e in eps:
        hid = hosts.get(e["name"].lower()) or hosts.get(_host_of(e["name"]).lower())
        if hid and hid != e["id"]:
            if e["parent_id"] != hid:
                ws.x("UPDATE assets SET parent_id=? WHERE id=?", (hid, e["id"]))
            add_relationship(ws, hid, e["id"], "contains", "confirmed")
            touched.add(hid)
    for hid in touched:
        kids = ws.q("SELECT name, cov_status, last_assessed FROM assets WHERE parent_id=? AND core_type='network_endpoint'", (hid,))
        sts = [k["cov_status"] for k in kids]
        if not sts:
            continue
        if all(x == "assessed" for x in sts):
            agg = "assessed"
        elif any(x in ("assessed", "partially_assessed") for x in sts):
            agg = "partially_assessed"
        elif any(x in fail_states for x in sts):
            agg = "assessment_failed"
        else:
            agg = "not_assessed"
        ports = {k["name"].rsplit(":", 1)[-1]: k["cov_status"] for k in kids}
        la = max((k["last_assessed"] for k in kids if k["last_assessed"]), default=None)
        det = {"status": agg, "ports": ports, "note": "Status is derived from the ports that were probed. Ports that were not probed are not covered.",
               "detail": {"missing": [], "problems": [{"method": f"port {p}", "result": c, "reason": "probe did not complete" if c not in ("assessed", "partially_assessed") else ""} for p, c in ports.items() if c != "assessed"]}}
        ws.x("UPDATE assets SET cov_status=?, cov_json=?, declared=0, last_assessed=COALESCE(?, last_assessed) WHERE id=?", (agg, json.dumps(det), la, hid))


def reapply_inaccessible_policy(ws: Workspace):
    """After the setting changes: endpoints whose probes could not reach the target are re-labelled to match it.
    Turning it OFF turns pure timeout/inaccessible 'assessment_failed' endpoints into 'inaccessible'; turning it ON
    is the default and needs no re-label (the host rollup counts unreachable as failed). Hosts are then re-derived."""
    if ws.get_setting("inaccessible_is_failure", True):
        rollup(ws)
        return
    for e in ws.q("SELECT id FROM assets WHERE archived=0 AND core_type='network_endpoint' AND cov_status='assessment_failed'"):
        results = {json.loads(x["rec_json"]).get("result") for x in ws.q("SELECT rec_json FROM coverage_records WHERE asset_id=?", (e["id"],))}
        if results and results <= {"timeout", "inaccessible"}:
            ws.x("UPDATE assets SET cov_status='inaccessible' WHERE id=?", (e["id"],))
    rollup(ws)


def delete_assets(ws: Workspace, ids: list[str], progress=None) -> int:
    """Hard delete (asset, its children, their findings, coverage and relationships). History events stay, so deletion is itself recorded.
    `progress(done, total)` is called after each asset so a background job can show live progress on large deletes."""
    todo, seen = list(ids), set()
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        todo += [r["id"] for r in ws.q("SELECT id FROM assets WHERE parent_id=?", (i,))]
    n = 0
    total = len(seen)
    for i in seen:
        row = ws.one("SELECT name FROM assets WHERE id=?", (i,))
        if not row:
            continue
        ws.x("DELETE FROM findings WHERE asset_id=?", (i,))
        ws.x("DELETE FROM coverage_records WHERE asset_id=?", (i,))
        ws.x("DELETE FROM relationships WHERE src=? OR dst=?", (i, i))
        ws.x("DELETE FROM assets WHERE id=?", (i,))
        ws.event("asset", i, "deleted", "user", note=row["name"])
        n += 1
        if progress:
            progress(n, total)
    return n


# What an asset type needs before anything can be said about it (shown instead of leaving a bare placeholder).
NEEDS = {
    "sbom": [("Upload the SBOM file (CycloneDX or SPDX JSON)", "upload")],
    "certificate": [("Upload the certificate (PEM) or probe the host that serves it", "upload")],
    "repository": [("Upload an archive (zip or tar) of the repository", "upload")],
    "config_file": [("Upload the configuration file", "upload")],
    "container_image": [("Upload the image as a tar from docker save", "upload")],
    "k8s_cluster": [("Connect the cluster with its API address and a read-only token", "connections")],
    "k8s_node": [("Connect the cluster", "connections")], "k8s_workload": [("Connect the cluster", "connections")],
    "cloud_account": [("Connect the cloud account", "connections")], "cloud_resource": [("Connect the cloud account or import an export", "connections")],
    "kms": [("Connect the cloud account or import a key export", "connections")], "kms_key": [("Connect the cloud account or import a key export", "connections")],
    "key_vault": [("Connect the cloud account or import a key export", "connections")],
    "cdn": [("Connect the CDN account", "connections")], "cdn_zone": [("Connect the CDN account", "connections")],
    "network_appliance": [("Upload the device configuration export", "upload")], "firewall": [("Upload its configuration export, or probe its management or VPN address", "upload")],
    "vpn_gateway": [("Probe its address, or upload its configuration", "upload")],
    "database": [("Probe its address, or upload its configuration", "upload")], "storage": [("Upload an inventory export, or probe its address", "upload")],
    "pki": [("Upload the CA certificates", "upload")], "certificate_authority": [("Upload the CA certificate", "upload")], "hsm": [("Upload an inventory export", "upload")],
    "identity_provider": [("Probe its address, or upload its configuration", "upload")], "saas_platform": [("Third-party services expose little; probe the public endpoint", "none")],
    "pipeline": [("Upload the repository containing the pipeline definitions", "upload")], "library": [("Upload the SBOM or repository that contains it", "upload")], "binary": [("Upload the file or the host filesystem", "upload")],
}


def recent_changes(ws: Workspace, limit: int = 200) -> list[dict]:
    """Everything people (and imports) changed, newest first, with readable names: for the Activity page."""
    out = []
    for e in ws.q("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)):
        name = ""
        if e["entity"] == "asset":
            r = ws.one("SELECT name FROM assets WHERE id=?", (e["entity_id"],))
            name = r["name"] if r else (e["note"] or "")
        elif e["entity"] == "finding":
            r = ws.one("SELECT a.name n, f.title t FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?", (e["entity_id"],))
            name = f"{r['t']} ({r['n']})" if r else ""
        elif e["entity"] == "credential":
            name = "Stored key"
        elif e["entity"] == "source":
            r = ws.one("SELECT name FROM sources WHERE id=?", (e["entity_id"],))
            name = r["name"] if r else ""
        out.append({"ts": e["ts"], "entity": e["entity"], "kind": e["kind"], "actor": e["actor"], "name": name, "field": e["field"], "old": e["old"], "new": e["new"], "note": (e["note"] or "")[:200]})
    return out


# ---------------------------------------------------------------- findings by root cause + coverage summary (same model as the report)
_RC_CACHE: dict = {}
_RC_LOCK = __import__("threading").Lock()


def root_cause_view(ws: Workspace, group: str = "") -> dict:
    """The report's own finding cards (one per root cause, PQA-001...), the severity counts and the coverage
    summary, computed from the workspace with the SAME report model (reports/model.py) the PDF/HTML/Markdown use -
    so the hub and the report show the same findings, titles, counts and order. Cached per workspace revision."""
    import time as _t
    base = (str(ws.dir), group or "")
    hit = _RC_CACHE.get(base)
    # one computation per workspace revision, shared by every tab and request; never stale (a new revision recomputes)
    if hit and hit[0] == ws.rev:
        return hit[2]
    with _RC_LOCK:
        hit = _RC_CACHE.get(base)
        if hit and hit[0] == ws.rev:
            return hit[2]
        rev_at = ws.rev
        out = _root_cause_build(ws, group)
        if len(_RC_CACHE) > 32:
            _RC_CACHE.clear()
        _RC_CACHE[base] = (rev_at, _t.monotonic(), out)
        return out


def _root_cause_build(ws: Workspace, group: str) -> dict:
    from dataclasses import asdict
    from ..reports import model as RM
    from . import groups as G
    if group:
        g = G.resolve_group(ws, group)
        meta = G.latest_run_for_group(ws, g["id"])
        run = G.workspace_run_for_group(ws, g["id"], meta) if meta else None
    else:
        run = current_run(ws, include_closed=False)
    if run is None or not run.assets:
        out = {"cards": [], "tiers": {}, "coverage": {"probed": 0, "assessed": 0, "partial": 0, "not_reached": 0}, "causes": [], "assessed_group": bool(run)}
    else:
        m = RM.build_model(run)
        cards = RM.build_cards(m)
        tiers = {t: sum(1 for c in cards if c.tier == t) for t in ("P0", "P1", "P2", "P3")}
        out = {"cards": [asdict(c) for c in cards], "tiers": tiers, "coverage": RM.coverage_counts(run), "causes": m.causes,
               "verified": [{"title": t, "endpoints": n, "caveats": cav} for t, n, cav in RM.verified_observations(m)], "assessed_group": True}
    return out
