"""Workspace database (SQLite, single file) + artifact store. Extensible by construction:
asset types are rows (not code), type-specific attributes are a JSON document with a per-field state, original source files are
kept (content-addressed) so any finding can be traced back to its evidence."""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import json
import sqlite3
import threading
from pathlib import Path

from ..model import now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_types(id TEXT PRIMARY KEY, label TEXT, grp TEXT, parent TEXT, attrs_json TEXT, builtin INTEGER DEFAULT 0, created TEXT);
CREATE TABLE IF NOT EXISTS assets(
  id TEXT PRIMARY KEY, type TEXT, name TEXT, core_type TEXT, core_json TEXT, attrs_json TEXT DEFAULT '{}',
  class_state TEXT DEFAULT 'confirmed', class_reason TEXT DEFAULT '', parent_id TEXT, source_ids_json TEXT DEFAULT '[]',
  first_seen TEXT, last_seen TEXT, last_assessed TEXT, cov_status TEXT DEFAULT 'unknown', cov_json TEXT DEFAULT '{}',
  owner TEXT DEFAULT '', team TEXT DEFAULT '', criticality TEXT DEFAULT '', exposure TEXT DEFAULT 'unknown', tags_json TEXT DEFAULT '[]', declared INTEGER DEFAULT 0, archived INTEGER DEFAULT 0, group_id TEXT);
CREATE INDEX IF NOT EXISTS ix_assets_type ON assets(type);
CREATE INDEX IF NOT EXISTS ix_assets_parent ON assets(parent_id);
CREATE TABLE IF NOT EXISTS relationships(id INTEGER PRIMARY KEY AUTOINCREMENT, src TEXT, dst TEXT, kind TEXT, state TEXT DEFAULT 'inferred', source_id TEXT, created TEXT, UNIQUE(src,dst,kind));
CREATE TABLE IF NOT EXISTS sources(id TEXT PRIMARY KEY, kind TEXT, name TEXT, config_json TEXT DEFAULT '{}', created TEXT, last_run TEXT, last_status TEXT DEFAULT '', last_detail TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY, source_id TEXT, filename TEXT, sha256 TEXT, size INTEGER, path TEXT, uploaded TEXT, detected_json TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS credentials(id TEXT PRIMARY KEY, kind TEXT, label TEXT, blob BLOB, created TEXT, updated TEXT, last_used TEXT);
CREATE TABLE IF NOT EXISTS proposals(id TEXT PRIMARY KEY, status TEXT, proposal_json TEXT, created TEXT, resolved TEXT);
CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, source_id TEXT, kind TEXT, label TEXT, started TEXT, finished TEXT, summary_json TEXT, blob BLOB);
CREATE TABLE IF NOT EXISTS coverage_records(id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT, run_id TEXT, rec_json TEXT);
CREATE INDEX IF NOT EXISTS ix_cov_asset ON coverage_records(asset_id);
CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, asset_id TEXT, status TEXT DEFAULT 'open', owner TEXT DEFAULT '', team TEXT DEFAULT '',
  first_seen TEXT, last_seen TEXT, first_run TEXT, last_run TEXT, resolved_at TEXT,
  priority TEXT, track TEXT, algorithm TEXT, usage_state TEXT, evidence_quality TEXT, confidence TEXT, title TEXT, location TEXT,
  core_json TEXT, row_json TEXT);
CREATE INDEX IF NOT EXISTS ix_find_asset ON findings(asset_id);
CREATE INDEX IF NOT EXISTS ix_find_status ON findings(status);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, entity TEXT, entity_id TEXT, ts TEXT, actor TEXT, kind TEXT, field TEXT, old TEXT, new TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS ix_events_entity ON events(entity, entity_id);
CREATE TABLE IF NOT EXISTS metrics(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, run_id TEXT, label TEXT, json TEXT);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS asset_groups(id TEXT PRIMARY KEY, name TEXT, name_key TEXT UNIQUE, description TEXT DEFAULT '', created TEXT);
"""

FINDING_STATUSES = ("open", "triaged", "in_progress", "mitigated", "resolved", "accepted_risk", "false_positive")
MAX_ARTIFACT_BYTES = 200 * 1024 * 1024


class Workspace:
    def __init__(self, directory: str | Path):
        self.dir = Path(directory).expanduser().resolve()      # absolute: stored file paths must not depend on the current directory
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "artifacts").mkdir(exist_ok=True)
        (self.dir / "staging").mkdir(exist_ok=True)
        self._lock = threading.RLock()
        self.rev = 0                 # bumped on every write: the UI's live pages refresh when it changes (pushed over SSE)
        self.db = sqlite3.connect(str(self.dir / "workspace.db"), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        # WAL: readers never block the writer and the writer never blocks readers - the concurrency the hub is
        # built on (several tabs / users GET while a scan ingests). busy_timeout: a second writer waits instead of
        # failing; the RLock already serialises our own threads, so in practice it never trips.
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=10000")
        self.db.execute("PRAGMA synchronous=NORMAL")
        with self._lock:
            self.db.executescript(SCHEMA)
            # migration (idempotent, version-marked): asset groups. Existing assets keep group_id
            # NULL = the built-in "Ungrouped" group; existing runs keep group_ids '' = Ungrouped.
            # Nothing is lost and behaviour is unchanged until a group is created.
            cols = {r["name"] for r in self.db.execute("PRAGMA table_info(assets)")}
            if "group_id" not in cols:
                self.db.execute("ALTER TABLE assets ADD COLUMN group_id TEXT")
            rcols = {r["name"] for r in self.db.execute("PRAGMA table_info(runs)")}
            if "group_ids" not in rcols:
                self.db.execute("ALTER TABLE runs ADD COLUMN group_ids TEXT DEFAULT ''")
            self.db.execute("CREATE INDEX IF NOT EXISTS ix_assets_group ON assets(group_id)")
            self.db.execute("INSERT OR REPLACE INTO settings(k, v) VALUES('schema_asset_groups', '1')")
        self.seed_taxonomy()

    # -- low level ---------------------------------------------------------------------------------------------------
    def q(self, sql: str, args=()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def one(self, sql: str, args=()) -> dict | None:
        r = self.q(sql, args)
        return r[0] if r else None

    def x(self, sql: str, args=()):
        with self._lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            self.rev += 1
            return cur

    @contextlib.contextmanager
    def tx(self):
        with self._lock:
            try:
                yield self.db
                self.db.commit()
                self.rev += 1                 # every committed write bumps the revision: live pages refresh (SSE)
            except BaseException:
                self.db.rollback()
                raise

    def close(self):
        with self._lock:
            self.db.close()

    # -- settings ----------------------------------------------------------------------------------------------------
    def get_setting(self, k, default=None):
        r = self.one("SELECT v FROM settings WHERE k=?", (k,))
        return json.loads(r["v"]) if r else default

    def set_setting(self, k, v):
        self.x("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(v)))

    # -- taxonomy (data, not code) ----------------------------------------------------------------------------------
    def seed_taxonomy(self):
        seed = json.loads((Path(__file__).parent / "taxonomy.json").read_text())
        with self.tx() as db:
            for t in seed["types"]:
                db.execute("INSERT OR IGNORE INTO asset_types(id,label,grp,parent,attrs_json,builtin,created) VALUES(?,?,?,?,?,1,?)",
                           (t["id"], t["label"], t["group"], t["parent"], json.dumps(t["attrs"]), now_iso()))

    def list_types(self) -> list[dict]:
        out = []
        counts = {r["type"]: r["n"] for r in self.q("SELECT type, COUNT(*) n FROM assets WHERE archived=0 GROUP BY type")}
        for r in self.q("SELECT * FROM asset_types ORDER BY grp, label"):
            out.append({"id": r["id"], "label": r["label"], "group": r["grp"], "parent": r["parent"], "attrs": json.loads(r["attrs_json"] or "[]"),
                        "builtin": bool(r["builtin"]), "assets": counts.get(r["id"], 0)})
        return out

    def get_type(self, tid: str) -> dict | None:
        r = self.one("SELECT * FROM asset_types WHERE id=?", (tid,))
        return None if not r else {"id": r["id"], "label": r["label"], "group": r["grp"], "parent": r["parent"], "attrs": json.loads(r["attrs_json"] or "[]"), "builtin": bool(r["builtin"])}

    def add_type(self, tid: str, label: str = "", group: str = "custom", parent: str | None = None, attrs: list | None = None) -> dict:
        import re
        tid = re.sub(r"[^a-z0-9_]+", "_", tid.strip().lower()).strip("_")
        if not tid:
            raise ValueError("type id required")
        if parent and not self.get_type(parent):
            raise ValueError(f"unknown parent type {parent}")
        norm = []
        for a in attrs or []:
            a = {"name": a} if isinstance(a, str) else a
            nm = re.sub(r"[^a-z0-9_]+", "_", str(a.get("name", "")).lower()).strip("_")
            if nm:
                norm.append({"name": nm, "label": a.get("label") or nm.replace("_", " ")})
        ex = self.get_type(tid)
        with self.tx() as db:
            if ex:       # extending an existing type only ever ADDS attributes; builtin identity never changes
                have = {a["name"] for a in ex["attrs"]}
                merged = ex["attrs"] + [a for a in norm if a["name"] not in have]
                db.execute("UPDATE asset_types SET attrs_json=?, label=COALESCE(NULLIF(?, ''), label) WHERE id=?", (json.dumps(merged), "" if ex["builtin"] else label, tid))
            else:
                db.execute("INSERT INTO asset_types(id,label,grp,parent,attrs_json,builtin,created) VALUES(?,?,?,?,?,0,?)",
                           (tid, label or tid.replace("_", " ").title(), group or "custom", parent, json.dumps(norm), now_iso()))
        return self.get_type(tid)

    def ensure_type(self, tid: str, attrs: list | None = None) -> str:
        """Unknown types encountered in input become new types automatically (with the attribute names seen) - no redesign needed."""
        if not self.get_type(tid):
            self.add_type(tid, attrs=list(attrs or []))
        return tid

    # -- artifacts (original evidence is preserved, content-addressed) -------------------------------------------------
    def store_artifact(self, filename: str, data: bytes, source_id: str | None = None) -> dict:
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ValueError(f"file exceeds {MAX_ARTIFACT_BYTES // (1024 * 1024)} MB limit")
        import re
        sha = hashlib.sha256(data).hexdigest()
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(filename or "upload").name)[:120] or "upload"
        aid = "art-" + sha[:16]
        path = self.dir / "artifacts" / f"{sha[:16]}-{safe}"
        if not path.exists():
            path.write_bytes(data)
        if not self.one("SELECT 1 FROM artifacts WHERE id=?", (aid,)):
            self.x("INSERT INTO artifacts(id,source_id,filename,sha256,size,path,uploaded) VALUES(?,?,?,?,?,?,?)", (aid, source_id, filename, sha, len(data), str(path), now_iso()))
        return self.one("SELECT * FROM artifacts WHERE id=?", (aid,))

    # -- events ---------------------------------------------------------------------------------------------------------
    def event(self, entity: str, entity_id: str, kind: str, actor: str = "system", field: str = "", old="", new="", note: str = ""):
        self.x("INSERT INTO events(entity,entity_id,ts,actor,kind,field,old,new,note) VALUES(?,?,?,?,?,?,?,?,?)",
               (entity, entity_id, now_iso(), actor, kind, field, "" if old is None else str(old), "" if new is None else str(new), note))

    def events(self, entity: str, entity_id: str) -> list[dict]:
        return self.q("SELECT ts, actor, kind, field, old, new, note FROM events WHERE entity=? AND entity_id=? ORDER BY id", (entity, entity_id))

    # -- run blobs ---------------------------------------------------------------------------------------------------------
    @staticmethod
    def pack(obj) -> bytes:
        return gzip.compress(json.dumps(obj, default=str).encode())

    @staticmethod
    def unpack(blob: bytes):
        return json.loads(gzip.decompress(blob).decode())
