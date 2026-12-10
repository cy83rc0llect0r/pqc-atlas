"""Upload -> proposal -> (confirm) -> ingest. Everything is staged read-only, analysed by the normal engine (one model for all paths), then stored in the
workspace with provenance. Ambiguity produces a QUESTION, never a silent guess. Declared inventory (host lists, CSV) is stored as 'not assessed'."""
from __future__ import annotations

import csv
import io
import json
import re
import secrets
import shutil
import tarfile
import zipfile
from pathlib import Path

from ..engine import run_scan
from ..model import Asset, make_asset, now_iso, stable_id
from ..scope import scope_from_dict
from . import classify as K
from . import service as S
from .db import Workspace

ARCHIVE_MAX_FILES, ARCHIVE_MAX_BYTES = 50_000, 1_000_000_000
K8S_KEYS = {"nodes", "pods", "namespaces", "deployments", "secrets", "configmaps", "version"}
KIND_TO_KEY = {"Pod": "pods", "Node": "nodes", "Namespace": "namespaces", "Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets", "Job": "jobs",
               "CronJob": "cronjobs", "ServiceAccount": "serviceaccounts", "Secret": "secrets", "ConfigMap": "configmaps", "Service": "services", "Ingress": "ingresses",
               "NetworkPolicy": "networkpolicies", "Role": "roles", "RoleBinding": "rolebindings", "ClusterRole": "clusterroles", "ClusterRoleBinding": "clusterrolebindings"}


# ------------------------------------------------------------------------------------------------------------ archives
def safe_extract(data: bytes, dest: Path, fmt: str) -> int:
    """Extract regular files only: no links/devices, no absolute or '..' paths, bounded count and size."""
    dest.mkdir(parents=True, exist_ok=True)
    root, n, total = dest.resolve(), 0, 0

    def target(name: str) -> Path | None:
        p = (dest / name).resolve()
        return p if (root == p or root in p.parents) and not name.startswith("/") else None
    if fmt == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                if i.is_dir():
                    continue
                t = target(i.filename)
                if (i.external_attr >> 16) & 0o170000 == 0o120000 or t is None:
                    continue
                n, total = n + 1, total + i.file_size
                if n > ARCHIVE_MAX_FILES or total > ARCHIVE_MAX_BYTES:
                    raise ValueError("archive exceeds size/file-count limits")
                t.parent.mkdir(parents=True, exist_ok=True)
                with z.open(i) as src, open(t, "wb") as out:
                    out.write(src.read(i.file_size + 1))
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for m in tf:
                if not m.isfile():
                    continue
                t = target(m.name)
                if t is None:
                    continue
                n, total = n + 1, total + m.size
                if n > ARCHIVE_MAX_FILES or total > ARCHIVE_MAX_BYTES:
                    raise ValueError("archive exceeds size/file-count limits")
                t.parent.mkdir(parents=True, exist_ok=True)
                f = tf.extractfile(m)
                if f:
                    t.write_bytes(f.read())
    return n


def inspect_dir(d: Path) -> list[K.Candidate]:
    names = {p.name for p in d.rglob("*") if p.is_file()}
    top = {p.name for p in d.iterdir()}
    sub = [p for p in d.iterdir() if p.is_dir()]
    if len(sub) == 1 and not top - {sub[0].name}:
        d = sub[0]
        top = {p.name for p in d.iterdir()}
    stems = {n.rsplit(".", 1)[0] for n in top}
    out = []
    if len(stems & K8S_KEYS) >= 2:
        out.append(K.Candidate("k8s_export", "Kubernetes / OpenShift export directory", 0.92, f"contains {', '.join(sorted(stems & K8S_KEYS))}", "k8s_dir", "k8s_cluster", {"dir": str(d)}))
    if "etc" in top and ({"usr", "var", "opt", "bin"} & top):
        out.append(K.Candidate("host_rootfs", "Host filesystem snapshot", 0.88, "has etc/ plus usr/var/opt", "host_dir", "server", {"dir": str(d)}))
    if {"package.json", "requirements.txt", "go.mod", "pom.xml", ".git", "Dockerfile", "Cargo.lock"} & names or any(n.endswith((".py", ".go", ".java", ".js", ".ts")) for n in list(names)[:2000]):
        out.append(K.Candidate("repository", "Source repository", 0.7, "source files / manifests present", "repo_dir", "repository", {"dir": str(d)}))
    return out


# ------------------------------------------------------------------------------------------------------------ propose
def propose(ws: Workspace, filename: str, data: bytes, source_id: str | None = None) -> dict:
    art = ws.store_artifact(filename, data, source_id)
    info, cands = K.candidates(filename, data)
    extra = {}
    if info["fmt"] in ("zip", "tar"):
        try:
            dest = Path(ws.dir) / "staging" / art["id"]
            if not dest.exists():
                extra["files"] = safe_extract(data, dest, info["fmt"])
            cands = inspect_dir(dest) or []
            cands.sort(key=lambda c: -c.conf)
        except Exception as e:  # noqa: BLE001
            extra["error"] = f"{type(e).__name__}: {e}"
    top, ask = K.decide(cands)
    pid = "prop-" + secrets.token_hex(5)
    p = {"id": pid, "artifact": {"id": art["id"], "filename": filename, "size": art["size"], "sha256": art["sha256"]}, "format": info["fmt"], "extra": extra,
         "candidates": [c.to_dict() for c in cands], "chosen": None if ask else top.id, "needs_confirmation": ask,
         "question": None, "summary": ""}
    if not cands:
        p["question"] = {"text": "I could not recognise this file. What is it?", "options": [{"id": "ignore", "label": "Keep as evidence only (no analysis)"}]}
    elif ask:
        p["question"] = {"text": "This could be more than one thing - which is it?" if len(cands) > 1 else f"Is this a {cands[0].label}?",
                         "options": [{"id": c.id, "label": c.label, "hint": c.reason} for c in cands[:5]] + [{"id": "ignore", "label": "None of these - keep as evidence only"}]}
    ws.x("INSERT INTO proposals(id,status,proposal_json,created) VALUES(?,?,?,?)", (pid, "pending", json.dumps(p, default=str), now_iso()))
    return p


def get_proposal(ws: Workspace, pid: str) -> dict:
    r = ws.one("SELECT proposal_json FROM proposals WHERE id=?", (pid,))
    if not r:
        raise KeyError(pid)
    return json.loads(r["proposal_json"])


# ------------------------------------------------------------------------------------------------------------ declared items
def _merge_ports(attrs_json: str, new) -> str:
    old = (json.loads(attrs_json or "{}").get("ports") or {}).get("v", "")
    return ",".join(map(str, sorted(set(K.parse_ports(old)) | set(K.parse_ports(new)))))


def _declare(ws: Workspace, items: list[dict], source_id: str, label: str) -> dict:
    """items: {name, wtype, attrs}. Stored as DECLARED, not assessed: nothing about them has been observed."""
    n_new = n_exist = 0
    ids: list = []
    now = now_iso()
    for it in items:
        wt = it["wtype"]
        a = make_asset(wt, it["name"], None, **{k: v for k, v in (it.get("attrs") or {}).items() if k != "name"})
        a.discovered_by = ["import.declared"]
        a.exposure = it.get("exposure") or "unknown"
        a.context["wtype"] = wt
        existed = ws.one("SELECT attrs_json FROM assets WHERE id=?", (a.id,))
        at = dict(it.get("attrs") or {})
        if existed and at.get("ports"):
            at["ports"] = _merge_ports(existed["attrs_json"], at["ports"])
        S.upsert_asset(ws, a, source_id, wtype=wt, attrs={k: S._fv(v, "confirmed", label, "import") for k, v in at.items()}, declared=True,
                       status={"status": "not_assessed", "reason": "declared by import: nothing about this asset has been observed or probed"}, class_state=it.get("class_state", "inferred"),
                       class_reason=it.get("reason", ""), now=now)
        n_exist, n_new = (n_exist + 1, n_new) if existed else (n_exist, n_new + 1)
        ids.append(a.id)
    return {"declared": n_new, "already_known": n_exist, "ids": ids}


def items_from_hostlist(text: str) -> list[dict]:
    by: dict = {}
    for l in text.splitlines():
        c = K.parse_target(l.split()[0]) if l.strip() and not l.strip().startswith("#") else None
        if not c:
            continue
        wt, val, ports, note = c
        it = by.setdefault(val, {"name": val, "wtype": wt, "attrs": {"value": val}, "reason": "inferred from the shape of the value", "_ports": set(), "_notes": []})
        it["_ports"].update(ports)
        if note and note not in it["_notes"]:
            it["_notes"].append(note)
    out = []
    for it in by.values():
        ps = sorted(it.pop("_ports"))
        notes = it.pop("_notes")
        if ps:
            it["attrs"]["ports"] = ",".join(map(str, ps))
        if notes:
            it["attrs"]["note"] = "; ".join(notes)       # e.g. 'plain HTTP on port 80, no TLS': nothing to probe for TLS
        out.append(it)
    return out


def items_from_csv(text: str, namecol: str, typecol: str | None) -> list[dict]:
    out = []
    for row in csv.DictReader(io.StringIO(text)):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        nm = row.get(namecol)
        if not nm:
            continue
        guess = K.classify_host_token(nm)
        t = row.get(typecol, "").lower().replace(" ", "_") if typecol else ""
        wt, why, state = (K.TYPE_SYNONYMS.get(t), f"type column '{t}'", "confirmed") if t in K.TYPE_SYNONYMS else (t or None, "type column (new type)", "confirmed") if t else (None, "", "")
        if not wt:
            wt, why, state = (guess[0], "inferred from the value", "inferred") if guess else ("other", "type unknown", "inferred")
        attrs = {k: v for k, v in row.items() if v and k not in (namecol, typecol)}
        out.append({"name": nm, "wtype": wt, "attrs": attrs, "reason": why, "class_state": state or "inferred",
                    "exposure": "external" if row.get("exposure", "").lower() in ("external", "public", "internet") else ""})
    return out


# ------------------------------------------------------------------------------------------------------------ execute
def _scan(ws: Workspace, name: str, targets: dict, source_id: str, kind: str, label: str, overrides: dict | None = None, class_info=None, auth: dict | None = None) -> dict:
    scope = scope_from_dict({"run": {"name": name, "workers": 2}, "authorization": {"authorized_by": "workspace-import", **(auth or {})}, "targets": targets}, Path(ws.dir))
    run = run_scan(scope, str(Path(ws.dir) / "audit.jsonl"))
    ov = {aid: wt for aid, wt in (overrides or {}).items()}
    return S.ingest_run(ws, run, source_id, kind, label, type_overrides=ov, class_info=class_info)


def execute(ws: Workspace, pid: str, choice: str | None = None, wtype: str | None = None) -> dict:
    p = get_proposal(ws, pid)
    cid = choice or p.get("chosen")
    if not cid:
        raise ValueError("a choice is required: the file could not be classified automatically")
    art = ws.one("SELECT * FROM artifacts WHERE id=?", (p["artifact"]["id"],))
    path, fname = art["path"], p["artifact"]["filename"]
    if not Path(path).exists():                                   # stored by an older version as a path relative to the launch folder
        alt = Path(ws.dir) / "artifacts" / Path(path).name
        if alt.exists():
            path = str(alt)
    src = f"src-{p['artifact']['id'][4:14]}"
    if not ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
        ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "upload", fname, now_iso()))
    ws.x("UPDATE artifacts SET source_id=?, detected_json=? WHERE id=?", (src, json.dumps({"choice": cid}), art["id"]))
    if cid == "ignore":
        res = {"note": "kept as evidence only; nothing analysed"}
    else:
        c = next((x for x in p["candidates"] if x["id"] == cid), None)
        if not c:
            raise ValueError("unknown choice")
        wt = wtype or c.get("wtype") or ""
        kind, params = c["kind"], c.get("params") or {}
        text = Path(path).read_text("utf-8", "replace") if kind in ("declared_list", "declared_csv", "inventory_json") else ""
        cs = "confirmed" if (choice and choice != p.get("chosen")) or wtype else "inferred"
        crs = "user confirmed" if cs == "confirmed" and (choice or wtype) else f"auto: {c['reason']}"
        if kind == "declared_list":
            res = _declare(ws, items_from_hostlist(text), src, fname)
        elif kind == "declared_csv":
            res = _declare(ws, items_from_csv(text, params["namecol"], params.get("typecol")), src, fname)
        elif kind == "inventory_json":
            o = json.loads(text)
            items = [{"name": str(i.get("name") or i.get("id") or i.get("hostname") or "?"), "wtype": K.TYPE_SYNONYMS.get(str(i.get("type", "")).lower().split("/")[-1], wt or "other"),
                      "attrs": {k: v for k, v in i.items() if isinstance(v, (str, int, float, bool)) and k != "name"}, "reason": "generic inventory item"} for i in o if isinstance(i, dict)]
            res = _declare(ws, items, src, fname)
        elif kind in ("pem", "fortios", "config"):
            t = {"name": Path(fname).name, "path": path, "kind": {"pem": "pem", "fortios": "fortios"}.get(kind, params.get("cfg_kind", "")), "rel": Path(fname).name, "original": fname}
            # the uploaded file is stored under a content-hash name; the real name drives config-type detection
            if kind == "config":
                t["rel"] = f"etc/{params.get('cfg_kind')}/{Path(fname).name}" if not Path(fname).name.endswith((".conf", ".cfg", ".cnf")) else Path(fname).name
            targets = {"artifacts": [t]}
            probe = Path(ws.dir) / "staging" / f"{art['id']}-parse"
            res = _scan(ws, f"upload:{fname}", targets, src, "upload", fname, _overrides_for(ws, targets, wt, kind), _class_for(wt, cs, crs))
        elif kind == "cdn":
            try:
                doc = json.loads(Path(path).read_text("utf-8-sig", "replace"))
            except (OSError, ValueError) as e:
                raise ValueError(f"The CDN export could not be read ({type(e).__name__}: {e}). Nothing was imported.") from e
            if not isinstance(doc, dict) or not doc.get("zones"):
                raise ValueError("The CDN export contains no zones, so there is nothing to assess. Nothing was imported.")
            res = _scan(ws, f"cdn:{fname}", {"cdn": [{"path": path}]}, src, "import", fname)
            ws.x("UPDATE assets SET archived=1 WHERE archived=0 AND name LIKE 'cdn:%.json' AND cov_status='assessment_failed'")   # leftovers of an earlier failed import
            # hosts discovered behind the CDN that the user does not manage as assets yet (DNS-only private AND public, origins) -> the caller offers them
            res["cdn_targets"] = S.cdn_candidate_hosts(ws)
        elif kind == "cloud_envelope":
            env = json.loads(Path(path).read_text("utf-8"))
            d = Path(ws.dir) / "staging" / f"{art['id']}-cloud"
            d.mkdir(parents=True, exist_ok=True)
            tg = []
            for i, ex in enumerate(env.get("exports", [])):
                fp = d / f"{i}.json"
                fp.write_text(json.dumps(ex["data"]))
                tg.append({"provider": ex["provider"], "export": str(fp), "name": ex.get("name") or f"{ex['provider']}:{i}"})
            for u in env.get("unavailable", []):
                prov = {"kms": f"{env.get('provider')}-kms", "acm": "aws-acm", "keyvault": "azure-keyvault"}.get(u.get("service"), env.get("provider", "cloud"))
                tg.append({"provider": prov, "name": f"{env.get('provider')}:{u.get('service', '?')}:{u.get('region') or u.get('what', '?')}"[:120], "unavailable": f"{u.get('what')}: {u.get('reason')}"})
            res = _scan(ws, f"cloud:{fname}", {"cloud": tg}, src, "import", fname) if tg else {"note": "nothing returned by the provider"}
        elif kind == "cloud":
            res = _scan(ws, f"cloud:{fname}", {"cloud": [{"provider": params["provider"], "export": path, "name": f"{params['provider']}:{Path(fname).stem}"}]}, src, "import", fname)
        elif kind == "sbom":
            res = _scan(ws, f"sbom:{fname}", {"sbom": [{"path": path, "name": fname}]}, src, "import", fname)
        elif kind == "k8s_list":
            d = Path(ws.dir) / "staging" / f"{art['id']}-k8s"
            d.mkdir(parents=True, exist_ok=True)
            o = json.loads(Path(path).read_text("utf-8"))
            by: dict[str, list] = {}
            for i in o["items"]:
                key = KIND_TO_KEY.get(i.get("kind"))
                if key:
                    by.setdefault(key, []).append(i)
            for k, items in by.items():
                (d / f"{k}.json").write_text(json.dumps({"kind": "List", "items": items}))
            res = _scan(ws, f"k8s:{fname}", {"kubernetes": [{"name": Path(fname).stem, "mode": "export", "export_dir": str(d)}]}, src, "import", fname)
            res["note"] = "partial export: only the resource kinds present in this file were analysed; the rest are reported as not provided"
        elif kind == "k8s_dir":
            res = _scan(ws, f"k8s:{fname}", {"kubernetes": [{"name": Path(fname).stem, "mode": "export", "export_dir": params["dir"]}]}, src, "import", fname)
        elif kind == "host_dir":
            res = _scan(ws, f"host:{fname}", {"hosts": [{"name": Path(fname).stem, "path": params["dir"], "mode": "offline"}]}, src, "import", fname)
        elif kind == "repo_dir":
            res = _scan(ws, f"repo:{fname}", {"repositories": [{"name": Path(fname).stem, "path": params["dir"]}]}, src, "import", fname)
        else:
            raise ValueError(f"no ingest strategy for {kind}")
    ws.x("UPDATE proposals SET status='done', resolved=? WHERE id=?", (now_iso(), pid))
    ws.event("source", src, "ingested", note=f"{fname} as {cid}: {json.dumps(res)[:300]}")
    return {"source_id": src, "result": res}


def _overrides_for(ws, targets, wt, kind):
    """Map the asset ids the artifact collector will create onto the chosen workspace type (e.g. config_file -> web_server)."""
    if not wt or wt in ("config_file", "firewall") and kind == "fortios":
        return {}
    out = {}
    for t in targets.get("artifacts", []):
        out[make_asset("config_file", t["name"], None).id] = wt
    return out


def _class_for(wt, state, reason):
    return {}


def add_manual(ws: Workspace, name: str, wtype: str, attrs: dict | None = None, owner: str = "", team: str = "", criticality: str = "", exposure: str = "") -> dict:
    name, wtype = name.strip(), (wtype or "").strip()
    if not name:
        raise ValueError("name is required")
    attrs = dict(attrs or {})
    pt = K.parse_target(name) if not wtype or wtype in ("domain", "subdomain", "ip_address", "server", "vm", "web_server", "service") else None
    if pt and pt[0] != "endpoint" and pt[1] != name:                 # 'host:443,8443' / 'https://h.example:8443/x' -> host asset + ports
        name = pt[1]
        if pt[2]:
            attrs["ports"] = ",".join(map(str, sorted(set(pt[2]) | set(K.parse_ports(attrs.get("ports", ""))))))
        if pt[3]:
            attrs["note"] = pt[3]                                     # e.g. plain HTTP on port 80: no TLS to assess
    if attrs.get("ports"):
        attrs["ports"] = ",".join(map(str, K.parse_ports(attrs["ports"])))
    if not wtype:
        g = K.classify_host_token(name)
        wtype = g[0] if g else "other"
        reason, state = ("inferred from the shape of the name" if g else "type not given and not inferable"), "inferred"
    else:
        reason, state = "entered by user", "confirmed"
    src = "src-manual"
    if not ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
        ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "manual", "Manual entry", now_iso()))
    ex = ws.one("SELECT attrs_json FROM assets WHERE name=? AND type=? AND archived=0", (name, wtype))
    if ex and attrs.get("ports"):
        attrs["ports"] = _merge_ports(ex["attrs_json"], attrs["ports"])
    ws.ensure_type(wtype, list((attrs or {}).keys()))
    a = make_asset(wtype, name, None, **{k: v for k, v in (attrs or {}).items() if v})
    a.discovered_by = ["manual"]
    a.context["wtype"] = wtype
    a.exposure = exposure or "unknown"
    S.upsert_asset(ws, a, src, wtype=wtype, attrs={k: S._fv(v, "confirmed", "manual", "user") for k, v in (attrs or {}).items() if v}, declared=True,
                   status={"status": "not_assessed", "reason": "manually entered: nothing observed yet"}, class_state=state, class_reason=("user: " if state == "confirmed" else "") + reason)
    ws.x("UPDATE assets SET owner=?, team=?, criticality=?, exposure=CASE WHEN ?='' THEN exposure ELSE ? END WHERE id=?", (owner, team, criticality, exposure, exposure, a.id))
    needs = [{"text": t, "to": k} for t, k in S.NEEDS.get(wtype, [])]
    return {"id": a.id, "type": wtype, "classification": state, "reason": reason, "needs": needs, "ports": attrs.get("ports", "")}


def declare_cdn_hosts(ws: Workspace, targets: list[dict], ports: str) -> list[dict]:
    """Create one DECLARED asset per address for hosts found behind a CDN zone (the user said yes): the hostnames that
    share the address are kept as aliases (sent as SNI when it is scanned), the ports are stored on the asset, and the
    source of every field is 'CDN zone <name>'. Private and public are treated alike: exposure is internal/private."""
    out = []
    by_zone: dict[str, list] = {}
    for t in targets:
        by_zone.setdefault(t.get("zone") or "?", []).append(t)
    for zone, ts in sorted(by_zone.items()):
        sid = "src-cdn-" + stable_id("cdn-zone", zone, length=12)
        if not ws.one("SELECT 1 FROM sources WHERE id=?", (sid,)):
            ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (sid, "cdn", f"CDN zone {zone}", now_iso()))
        items = []
        for t in ts:
            ps = str(t.get("port") or "") or ",".join(str(p) for p in K.parse_ports(ports)) or "443"
            al = ",".join(t.get("hostnames") or [])
            attrs = {}
            if ps:
                attrs["ports"] = ps
            if al:
                attrs["aliases"] = al
            items.append({"name": t["address"], "wtype": t.get("wtype") or ("ip_address" if t.get("kind") in ("private", "public") else "domain"),
                          "attrs": attrs, "reason": f"discovered behind CDN zone {zone}; added on your confirmation",
                          "exposure": {"private": "internal", "public": "external"}.get(t.get("kind"), "unknown")})
        _declare(ws, items, sid, f"CDN zone {zone}")
        out += [{"name": it["name"], "type": it["wtype"], "ports": it["attrs"].get("ports", ""), "aliases": it["attrs"].get("aliases", "")} for it in items]
    return out


def ingest_k8s(ws: Workspace, data: dict, source_id: str) -> dict:
    """Write a live 'pqc-atlas-k8s/1' read as an export directory (only counts and public certificate fields, never Secret values) and analyse it."""
    d = Path(ws.dir) / "staging" / f"k8s-{secrets.token_hex(4)}"
    d.mkdir(parents=True, exist_ok=True)
    for key, v in (data.get("resources") or {}).items():
        if v.get("status") == "ok":
            doc = v["items"][0] if key == "version" else {"kind": "List", "items": v["items"]}
            (d / f"{key}.json").write_text(json.dumps(doc))
        else:
            reason = {"forbidden": "forbidden: ", "not_served": "not served: "}.get(v["status"], v["status"] + ": ") + (v.get("reason") or "")
            (d / f"{key}.status").write_text(reason)
    if data.get("jwks"):
        (d / "jwks.json").write_text(json.dumps(data["jwks"]))
    name = data.get("name") or "cluster"
    r = _scan(ws, f"k8s:{name}", {"kubernetes": [{"name": name, "mode": "export", "export_dir": str(d)}]}, source_id, "scan", f"kubernetes {name}")
    r["limitations"] = data.get("limitations", [])
    shutil.rmtree(d, ignore_errors=True)
    return r
