"""SQLite run history (stdlib only). Keeps the full RunResult (gzip JSON) plus queryable asset/finding/coverage tables.

History questions it answers: how did a finding/asset evolve across runs, what is the migration-progress trend, which assets were last assessed when.
Writes are append-only per run; nothing is ever updated in place, so history cannot be silently rewritten.
"""
from __future__ import annotations

import gzip
import json
import sqlite3
from pathlib import Path

from .model import dumps
from .reports import core, diff
from .run import RunResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(run_id TEXT PRIMARY KEY, started TEXT, finished TEXT, scope_name TEXT, tool_version TEXT, kb_version TEXT, assets INTEGER, findings INTEGER, blob BLOB);
CREATE TABLE IF NOT EXISTS assets(run_id TEXT, asset_id TEXT, type TEXT, name TEXT, status TEXT, exposure TEXT, parent_id TEXT, PRIMARY KEY(run_id, asset_id));
CREATE TABLE IF NOT EXISTS findings(run_id TEXT, finding_id TEXT, asset_id TEXT, algorithm TEXT, purpose TEXT, pqc_state TEXT, usage_state TEXT, classical_risk TEXT, quantum_risk TEXT, hndl TEXT,
  readiness TEXT, evidence_quality TEXT, confidence TEXT, priority TEXT, track TEXT, location TEXT, title TEXT, PRIMARY KEY(run_id, finding_id));
CREATE TABLE IF NOT EXISTS coverage(run_id TEXT, asset_id TEXT, method TEXT, result TEXT, reason TEXT, plane TEXT, ts TEXT);
CREATE INDEX IF NOT EXISTS ix_f_alg ON findings(algorithm); CREATE INDEX IF NOT EXISTS ix_f_asset ON findings(asset_id); CREATE INDEX IF NOT EXISTS ix_c_asset ON coverage(run_id, asset_id);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        self.db = sqlite3.connect(self.path)
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def save_run(self, run: RunResult) -> None:
        if self.db.execute("SELECT 1 FROM runs WHERE run_id=?", (run.run_id,)).fetchone():
            raise ValueError(f"run {run.run_id} already stored (history is append-only)")
        rows = core.inventory_rows(run)
        with self.db:
            self.db.execute("INSERT INTO runs VALUES(?,?,?,?,?,?,?,?,?)", (run.run_id, run.started, run.finished, run.scope_name, run.tool_version, run.kb_version, len(run.assets), len(run.findings),
                                                                         gzip.compress(dumps(run.to_dict()).encode())))
            self.db.executemany("INSERT INTO assets VALUES(?,?,?,?,?,?,?)", [(run.run_id, aid, a.type, a.name, (run.statuses.get(aid) or {}).get("status", "unknown"), a.exposure, a.parent_id) for aid, a in run.assets.items()])
            self.db.executemany("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [(run.run_id, r["finding_id"], r["asset_id"], r["algorithm"], r["purpose"], r["pqc_state"], r["usage_state"], r["classical_risk"],
                                                                                                 r["quantum_risk"], r["hndl"], r["migration_readiness"], r["evidence_quality"], r["confidence"], r["priority"], r["track"], r["location"], r["title"]) for r in rows])
            self.db.executemany("INSERT INTO coverage VALUES(?,?,?,?,?,?,?)", [(run.run_id, c["asset_id"], c["method"], c["result"], c.get("reason", ""), c.get("plane", ""), c.get("timestamp", "")) for c in run.coverage])

    def runs(self) -> list[dict]:
        cur = self.db.execute("SELECT run_id, started, finished, scope_name, tool_version, kb_version, assets, findings FROM runs ORDER BY started, rowid")
        return [dict(zip(("run_id", "started", "finished", "scope_name", "tool_version", "kb_version", "assets", "findings"), r)) for r in cur]

    def resolve(self, ref: str) -> str:
        rs = self.runs()
        if not rs:
            raise KeyError("store is empty")
        if ref in ("latest", "last"):
            return rs[-1]["run_id"]
        if ref == "previous":
            return rs[-2]["run_id"]
        m = [r["run_id"] for r in rs if r["run_id"].startswith(ref)]
        if len(m) != 1:
            raise KeyError(f"run reference '{ref}' matches {len(m)} runs")
        return m[0]

    def load(self, ref: str = "latest") -> RunResult:
        rid = self.resolve(ref)
        blob = self.db.execute("SELECT blob FROM runs WHERE run_id=?", (rid,)).fetchone()[0]
        return RunResult.from_dict(json.loads(gzip.decompress(blob)))

    def finding_history(self, finding_id: str) -> list[dict]:
        cur = self.db.execute("SELECT r.started, f.run_id, f.priority, f.readiness, f.usage_state, f.quantum_risk, f.hndl FROM findings f JOIN runs r USING(run_id) WHERE f.finding_id=? ORDER BY r.started, r.rowid", (finding_id,))
        return [dict(zip(("started", "run_id", "priority", "readiness", "usage_state", "quantum_risk", "hndl"), r)) for r in cur]

    def asset_history(self, name_like: str) -> list[dict]:
        cur = self.db.execute("SELECT r.started, a.run_id, a.type, a.name, a.status FROM assets a JOIN runs r USING(run_id) WHERE a.name LIKE ? ORDER BY r.started, r.rowid", (f"%{name_like}%",))
        return [dict(zip(("started", "run_id", "type", "name", "status"), r)) for r in cur]

    def trend(self) -> list[dict]:
        return [diff.metrics(self.load(r["run_id"])) for r in self.runs()]

    def compare(self, a: str = "previous", b: str = "latest") -> dict:
        return diff.diff_runs(self.load(a), self.load(b))
