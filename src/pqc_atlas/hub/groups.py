"""Asset groups: user-named collections with per-group assessment and per-group reports.

Design (implemented as specified; deviations listed in the module docs of each function):
- Each asset belongs to at most ONE group (assets.group_id). group_id NULL is the built-in
  "Ungrouped" group: a real, selectable group that cannot be renamed or deleted.
- Names: user-chosen, 1-64 chars, Unicode letters/digits/space and . _ - allowed (any script),
  no path separators or control characters, trimmed, NFKC-normalised; unique per workspace
  case-insensitively (name_key = casefolded). Stable internal id; renaming keeps the id.
- Deleting a group moves its assets to "Ungrouped"; it never deletes assets. Runs keep a snapshot
  of the group name/id in their scope, so old reports stay explainable.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

from ..coverage import PLATFORM_BLIND_SPOTS
from .db import Workspace
from .service import now_iso

UNGROUPED = "ungrouped"          # the built-in group's stable id (never a row in asset_groups)
UNGROUPED_LABEL = "Ungrouped"
_NAME_RE = re.compile(r"^[\w][\w .\-]{0,63}$", re.UNICODE)   # \w = Unicode letters/digits/underscore
FORBIDDEN = set("/\\:\0") | set(range(0x20)) | {0x7F}


class GroupError(ValueError):
    pass


def normalize_name(name: str) -> str:
    """Trim + NFKC-normalise; validate: 1-64 chars, Unicode letters/digits/space and . _ - only,
    no path separators or control characters. Raises GroupError with a clear message."""
    raw = str(name or "")
    if any(unicodedata.category(ch) in ("Cc", "Cf") for ch in raw if ch not in " 	"):
        raise GroupError("group name contains control characters or path separators")
    n = unicodedata.normalize("NFKC", raw.strip())
    n = " ".join(n.split())                      # collapse internal whitespace
    if not n:
        raise GroupError("group name is empty")
    if len(n) > 64:
        raise GroupError("group name is longer than 64 characters")
    if any(ch in FORBIDDEN or unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in n):
        raise GroupError("group name contains control characters or path separators")
    if not _NAME_RE.match(n):
        raise GroupError("group name may contain only letters, digits, spaces and . _ -")
    if n in (".", "..") or any(part in (".", "..") for part in n.split()):
        raise GroupError("group name may not be a path segment")
    if n != n.strip() or n != unicodedata.normalize("NFKC", n):
        n = unicodedata.normalize("NFKC", n.strip())
    return n


def _name_key(n: str) -> str:
    return unicodedata.normalize("NFKC", n).casefold()


def _group_id(n: str) -> str:
    return "grp-" + hashlib.sha256(_name_key(n).encode("utf-8")).hexdigest()[:12]


def create_group(ws: Workspace, name: str, description: str = "") -> dict:
    n = normalize_name(name)
    key = _name_key(n)
    if key == _name_key(UNGROUPED_LABEL):
        raise GroupError("'Ungrouped' is the built-in group and cannot be created")
    if ws.one("SELECT 1 FROM asset_groups WHERE name_key=?", (key,)):
        raise GroupError(f"a group named '{n}' already exists (names are case-insensitive)")
    gid = _group_id(n)
    ws.x("INSERT INTO asset_groups(id, name, name_key, description, created) VALUES(?,?,?,?,?)",
         (gid, n, key, str(description or "")[:500], now_iso()))
    ws.event("group", gid, "created", note=n)
    return get_group(ws, gid)


def get_group(ws: Workspace, gid: str) -> dict:
    """asset_count counts TOP-LEVEL assets (parent_id IS NULL) - the same things the Assets page
    lists - so the count always matches what you see when you click the group. Scan-created
    children (certificates, endpoints) are covered by their parent's group in reports."""
    if gid == UNGROUPED:
        return {"id": UNGROUPED, "name": UNGROUPED_LABEL, "description": "", "created": "",
                "asset_count": ws.one("SELECT COUNT(*) n FROM assets WHERE archived=0 AND (group_id IS NULL OR group_id='') AND parent_id IS NULL")["n"],
                "builtin": True}
    r = ws.one("SELECT * FROM asset_groups WHERE id=?", (gid,))
    if not r:
        raise GroupError(f"unknown group id {gid}")
    r = dict(r)
    r["asset_count"] = ws.one("SELECT COUNT(*) n FROM assets WHERE archived=0 AND group_id=? AND parent_id IS NULL", (gid,))["n"]
    r["builtin"] = False
    return r


def resolve_group(ws: Workspace, name_or_id: str) -> dict:
    """By id, by exact name, or the built-in 'Ungrouped' (case-insensitive after normalisation)."""
    v = str(name_or_id or "").strip()
    if v == UNGROUPED or _name_key(v) == _name_key(UNGROUPED_LABEL):
        return get_group(ws, UNGROUPED)
    r = ws.one("SELECT id FROM asset_groups WHERE id=? OR name_key=?", (v, _name_key(normalize_name(v))))
    if not r:
        raise GroupError(f"unknown group '{v}'")
    return get_group(ws, r["id"])


def rename_group(ws: Workspace, gid: str, new_name: str, description: str | None = None) -> dict:
    g = get_group(ws, gid)
    if g.get("builtin"):
        raise GroupError("the built-in 'Ungrouped' group cannot be renamed")
    n = normalize_name(new_name)
    key = _name_key(n)
    clash = ws.one("SELECT id FROM asset_groups WHERE name_key=? AND id<>?", (key, gid))
    if clash:
        raise GroupError(f"a group named '{n}' already exists (names are case-insensitive)")
    old = g["name"]
    ws.x("UPDATE asset_groups SET name=?, name_key=? WHERE id=?", (n, key, gid))
    if description is not None:
        ws.x("UPDATE asset_groups SET description=? WHERE id=?", (str(description)[:500], gid))
    ws.event("group", gid, "renamed", "user", "name", old, n)
    return get_group(ws, gid)


def delete_group(ws: Workspace, gid: str) -> dict:
    """Deleting moves the assets to 'Ungrouped'; it NEVER deletes assets or findings. Historical
    runs keep their group snapshot (in the run blob), so old reports stay explainable."""
    g = get_group(ws, gid)
    if g.get("builtin"):
        raise GroupError("the built-in 'Ungrouped' group cannot be deleted")
    moved = g["asset_count"]
    ws.x("UPDATE assets SET group_id=NULL WHERE group_id=?", (gid,))
    ws.x("DELETE FROM asset_groups WHERE id=?", (gid,))
    ws.event("group", gid, "deleted", "user", note=f"{g['name']}; {moved} asset(s) moved to Ungrouped")
    return {"deleted": gid, "moved_to_ungrouped": moved}


def list_groups(ws: Workspace) -> list[dict]:
    """All groups including the built-in 'Ungrouped', with asset counts, last assessed time and
    the latest run's status (per group)."""
    out = [get_group(ws, UNGROUPED)]
    for r in ws.q("SELECT * FROM asset_groups ORDER BY name_key"):
        g = dict(r)
        g["asset_count"] = ws.one("SELECT COUNT(*) n FROM assets WHERE archived=0 AND group_id=?", (r["id"],))["n"]
        g["builtin"] = False
        out.append(g)
    for g in out:
        run = latest_run_for_group(ws, g["id"])
        g["last_assessed"] = (run or {}).get("finished") or ""
        # honest status: a run that exists but has no finish time is still RUNNING - never badge
        # "assessed" mid-run
        if not g["asset_count"]:                 # nothing in it: an old or unstamped run says nothing about "this group"
            g["last_assessed"] = ""
            g["last_run_status"] = "no assets"
            g["assessed"] = False
        elif not run:
            g["last_run_status"] = "never assessed"
            g["assessed"] = False
        elif not run.get("finished"):
            g["last_run_status"] = "assessment running"
            g["assessed"] = False
        else:
            g["last_run_status"] = "done"
            g["assessed"] = True
    return out


def assign_assets(ws: Workspace, asset_ids: list, group: str | None) -> int:
    """Move assets to a group (by name or id); group None/'' moves them to 'Ungrouped'.
    Moving never deletes assets or findings."""
    gid = None
    if group:
        g = resolve_group(ws, group)
        gid = g["id"] if not g.get("builtin") else None
    n = 0
    for aid in asset_ids:
        if ws.one("SELECT 1 FROM assets WHERE id=?", (aid,)):
            ws.x("UPDATE assets SET group_id=? WHERE id=?", (gid, aid))
            n += 1
    if n:
        ws.event("group", gid or UNGROUPED, "assigned", "user", note=f"{n} asset(s)")
    return n


def group_asset_ids(ws: Workspace, gid: str) -> list:
    """The group's TOP-LEVEL asset ids (what gets probed and what the Assets page lists)."""
    if gid == UNGROUPED:
        rows = ws.q("SELECT id FROM assets WHERE archived=0 AND (group_id IS NULL OR group_id='') AND parent_id IS NULL")
    else:
        rows = ws.q("SELECT id FROM assets WHERE archived=0 AND group_id=? AND parent_id IS NULL", (gid,))
    return [r["id"] for r in rows]


# ---------------------------------------------------------------- runs + reports
def latest_run_for_group(ws: Workspace, gid: str) -> dict | None:
    """The newest run whose recorded scope covers this group (runs store their group ids). None for a group
    with no assets: there is nothing it could be an assessment of."""
    if not group_asset_ids(ws, gid):
        return None
    if gid == UNGROUPED:
        r = ws.one("SELECT id, started, finished, summary_json, group_ids FROM runs WHERE (group_ids IS NULL OR group_ids='' OR group_ids LIKE '%ungrouped%') ORDER BY id DESC LIMIT 1")
    else:
        r = ws.one("SELECT id, started, finished, summary_json, group_ids FROM runs WHERE group_ids LIKE ? ORDER BY id DESC LIMIT 1", (f"%{gid}%",))
    if not r:
        return None
    return {"id": r["id"], "started": r["started"], "finished": r["finished"],
            "summary": _loads(r["summary_json"]), "group_ids": (r["group_ids"] or "")}


def _loads(t):
    import json
    try:
        return json.loads(t or "{}")
    except ValueError:
        return {}


def safe_folder_name(name: str, gid: str) -> str:
    """Folder name from the group name: keep Unicode letters/digits/space . _ -, replace everything
    else; guard against path traversal ('..' parts, separators); disambiguate collisions with a
    short id suffix."""
    n = unicodedata.normalize("NFKC", str(name or "")).strip()
    kept = "".join(ch if (ch.isalnum() or ch in " ._-") else "_" for ch in n)
    kept = kept.strip(" .") or "group"
    if kept in (".", "..") or set(kept) <= {"."}:
        kept = "group"
    return f"{kept[:80]}-{gid[-6:]}"


def reports_dir(ws: Workspace, gid: str) -> Path:
    g = get_group(ws, gid)
    return Path(ws.dir) / "reports" / safe_folder_name(g["name"], g["id"])


def report_files(ws: Workspace, gid: str) -> dict:
    """What has already been generated for the group: file names, sizes and when. Never generates anything."""
    try:
        d = reports_dir(ws, gid)
    except GroupError:
        return {"files": [], "generated": ""}
    if not d.is_dir():
        return {"files": [], "generated": ""}
    files = [{"name": f.name, "size": f.stat().st_size, "mtime": datetime.fromtimestamp(f.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
             for f in sorted(d.iterdir()) if f.is_file() and not f.name.startswith(".")]
    return {"files": files, "generated": max((f["mtime"] for f in files), default="")}


# ---------------------------------------------------------------- per-group reports
def _group_run(ws: Workspace, gid: str) -> "object | None":
    """The group's latest run, unserialised from the stored blob (the snapshot the run actually
    assessed). None when the group was never assessed."""
    import json
    from ..run import RunResult
    g = get_group(ws, gid)
    if gid == UNGROUPED:
        r = ws.one("SELECT blob FROM runs WHERE (group_ids IS NULL OR group_ids='') ORDER BY id DESC LIMIT 1")
    else:
        r = ws.one("SELECT blob FROM runs WHERE group_ids LIKE ? ORDER BY id DESC LIMIT 1", (f"%{gid}%",))
    if not r or not r["blob"]:
        return None
    from .db import Workspace as _W
    return RunResult.from_dict(_W.unpack(r["blob"]))


def workspace_run_for_group(ws: Workspace, gid: str, run_meta: dict) -> "object":
    """A RunResult built from the WORKSPACE scoped to the group's assets (members plus their certificates and
    ports), re-assessed with the CURRENT rules. The single construction used by the group reports AND by the
    hub's live 'by root cause' and coverage views, so the hub and the report can never disagree."""
    import json
    from .. import pipeline
    from ..model import Asset
    from ..run import RunResult, finding_from_dict

    g = get_group(ws, gid)
    ids = set(group_asset_ids(ws, gid))
    # ALL descendants, however deep: host -> endpoint -> certificate. Stopping at the first level dropped every
    # certificate (and its findings) from group reports.
    kids: dict = {}
    for r in ws.q("SELECT id, parent_id FROM assets WHERE parent_id IS NOT NULL AND archived=0"):
        kids.setdefault(r["parent_id"], []).append(r["id"])
    members, todo = set(ids), list(ids)
    while todo:
        for c in kids.get(todo.pop(), []):
            if c not in members:
                members.add(c)
                todo.append(c)
    r = RunResult(run_id=run_meta["id"], started=run_meta["started"], finished=run_meta["finished"],
                  scope_name=f"group:{g['name']}",
                  scope={"hndl_horizon_years": ws.get_setting("hndl_horizon_years", 10), "policy_profile": "nist-ir-8547",
                         "reassessed_with_current_rules": True, "generated_at": now_iso(),
                         "group": {"id": g["id"], "name": g["name"]}})
    for row in ws.q("SELECT id, core_json, cov_status, cov_json FROM assets WHERE archived=0"):
        if row["id"] not in members:
            continue
        d = json.loads(row["core_json"])
        r.assets[row["id"]] = Asset(**d)
        st = json.loads(row["cov_json"] or "{}")
        st["status"] = row["cov_status"]
        r.statuses[row["id"]] = st
    for row in ws.q("SELECT id, core_json FROM findings"):
        f = finding_from_dict(json.loads(row["core_json"]))
        if f.asset_id in r.assets:
            r.findings[row["id"]] = f
    r.coverage = [json.loads(x["rec_json"]) for x in ws.q("SELECT rec_json FROM coverage_records") if json.loads(x["rec_json"]).get("asset_id") in members]
    r.blind_spots = list(PLATFORM_BLIND_SPOTS)
    pipeline.finalize_findings(r.findings, r.assets)
    return r


def generate_group_report(ws: Workspace, gid: str) -> dict:
    """Generate ALL report formats for the group, into the group's own folder.

    The report is built from the WORKSPACE scoped to the group's assets (the hub's data model is
    incremental: runs carry only what that pass discovered, so the run blob alone is not a full
    snapshot). The group's latest run provides the time window and the asset-id snapshot for the
    honest membership-change notice: if assets moved in or out of the group since that run, the
    report SAYS so and never silently mixes them in. A never-assessed group has no report - this
    raises GroupError with the honest message."""
    from ..reports import exports, render

    g = get_group(ws, gid)
    if not group_asset_ids(ws, gid):
        raise GroupError(f"group '{g['name']}' has no assets: there is no report to generate")
    run_meta = latest_run_for_group(ws, gid)
    if run_meta is None:
        raise GroupError(f"group '{g['name']}' has not been assessed yet: there is no report to generate")
    r = workspace_run_for_group(ws, gid, run_meta)

    # membership-change notice: the run's snapshot (in the run blob's scope) vs the group's current membership
    snap_ids = set(_run_snapshot_ids(ws, gid))
    if snap_ids:
        current = set(group_asset_ids(ws, gid))
        added = len(current - snap_ids)
        removed = len(snap_ids - current)
        if added or removed:
            r.scope["membership_changed"] = f"group membership changed since this assessment: {added} asset(s) added, {removed} removed; re-assess to include them"

    out_dir = reports_dir(ws, gid)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    cls = str(ws.get_setting("report_classification", "Confidential"))
    for fname, text in (("report.md", render.markdown(r, classification=cls)), ("summary.md", render.summary_markdown(r, classification=cls)),
                        ("report.html", render.html_report(r, classification=cls)), ("inventory.csv", exports.inventory_csv(r)),
                        ("coverage.csv", exports.coverage_csv(r)), ("findings.sarif", exports.sarif(r)),
                        ("cbom.cdx.json", exports.cbom(r)), ("findings.siem.jsonl", exports.siem_jsonl(r)),
                        ("cmdb.csv", exports.cmdb_csv(r)), ("run.json", exports.to_json(r))):
        (out_dir / fname).write_text(text)
        written.append(fname)
    # the PDF: the group's report.html through a headless Chromium (the same path the workspace
    # PDF uses); skipped with a note when no browser binary exists on this machine
    pdf = _render_pdf(out_dir)
    if pdf:
        written.append("report.pdf")
    return {"group": g["name"], "folder": str(out_dir), "files": written,
            "membership_changed": r.scope.get("membership_changed", "")}


def _run_snapshot_ids(ws: Workspace, gid: str) -> list:
    """The group's latest run's recorded asset-id snapshot (from the run blob's scope)."""
    from .db import Workspace as _W
    from ..run import RunResult
    if gid == UNGROUPED:
        r = ws.one("SELECT blob FROM runs WHERE (group_ids IS NULL OR group_ids='') ORDER BY id DESC LIMIT 1")
    else:
        r = ws.one("SELECT blob FROM runs WHERE group_ids LIKE ? ORDER BY id DESC LIMIT 1", (f"%{gid}%",))
    if not r or not r["blob"]:
        return []
    try:
        d = RunResult.from_dict(_W.unpack(r["blob"]))
        return list(d.scope.get("group_asset_ids") or [])
    except Exception:  # noqa: BLE001  a corrupt blob must never block the report
        return []


def _render_pdf(out_dir) -> bool:
    """Render report.html -> report.pdf with a headless Chromium/Chrome (no Python PDF dependency).
    Returns True when the PDF was written; False (silently) when no browser binary exists."""
    import shutil as _sh
    import subprocess as _sp
    import tempfile as _tf
    binary = next((b for b in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "headless_shell") if _sh.which(b)), None)
    if not binary:
        return False
    with _tf.TemporaryDirectory() as td:
        try:
            base = [binary, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                    f"--print-to-pdf={out_dir / 'report.pdf'}", "--virtual-time-budget=5000"]
            for extra in (["--no-pdf-header-footer"], []):
                try:
                    _sp.run(base + extra + [(out_dir / "report.html").as_uri()], capture_output=True, timeout=90, check=True)
                    if (out_dir / "report.pdf").is_file() and (out_dir / "report.pdf").read_bytes().startswith(b"%PDF"):
                        return True
                except (_sp.SubprocessError, OSError):
                    continue
        except Exception:  # noqa: BLE001  a PDF failure must never block the other formats
            pass
    return False
