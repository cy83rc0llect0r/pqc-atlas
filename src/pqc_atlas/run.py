"""RunResult: the single serialisable artefact every report/export/diff consumes.

Because reports operate on a RunResult (not on live collectors), results from
distributed workers, offline/air-gapped agents and historical runs are handled
identically: `merge_runs` unions shards into one central inventory.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import TOOL_NAME, __version__
from .kb import KB_VERSION
from .model import Asset, Evidence, Finding, Rating, best_evidence_kind, now_iso, stable_id


@dataclass
class RunResult:
    run_id: str
    started: str
    finished: str = ""
    tool_version: str = f"{TOOL_NAME}/{__version__}"
    kb_version: str = KB_VERSION
    scope_name: str = ""
    scope: dict = field(default_factory=dict)           # sanitised scope summary (no secrets)
    assets: dict = field(default_factory=dict)          # id -> Asset
    findings: dict = field(default_factory=dict)        # id -> Finding
    coverage: list = field(default_factory=list)        # list[CoverageRecord dict]
    statuses: dict = field(default_factory=dict)        # asset id -> {"status":..., "detail":...}
    blind_spots: list = field(default_factory=list)
    audit: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id, "started": self.started, "finished": self.finished,
            "tool_version": self.tool_version, "kb_version": self.kb_version, "scope_name": self.scope_name,
            "scope": self.scope, "assets": {k: v.to_dict() for k, v in self.assets.items()},
            "findings": {k: v.to_dict() for k, v in self.findings.items()},
            "coverage": self.coverage, "statuses": self.statuses, "blind_spots": self.blind_spots,
            "audit": self.audit, "notes": self.notes,
        }

    @staticmethod
    def from_dict(d: dict) -> "RunResult":
        r = RunResult(run_id=d["run_id"], started=d["started"], finished=d.get("finished", ""),
                      tool_version=d.get("tool_version", ""), kb_version=d.get("kb_version", ""),
                      scope_name=d.get("scope_name", ""), scope=d.get("scope", {}))
        r.assets = {k: Asset(**v) for k, v in d.get("assets", {}).items()}
        r.findings = {k: finding_from_dict(v) for k, v in d.get("findings", {}).items()}
        r.coverage = d.get("coverage", [])
        r.statuses = d.get("statuses", {})
        r.blind_spots = d.get("blind_spots", [])
        r.audit = d.get("audit", {})
        r.notes = d.get("notes", [])
        return r


def finding_from_dict(d: dict) -> Finding:
    d = dict(d)
    for k in ("classical_risk", "quantum_risk", "hndl", "exposure", "migration_readiness"):
        d[k] = Rating(**d[k])
    d["evidence"] = [Evidence(**e) for e in d.get("evidence", [])]
    return Finding(**d)


def merge_runs(runs: list[RunResult], name: str = "merged") -> RunResult:
    """Union several shard/worker results into one inventory (no duplication; evidence merged)."""
    from .pipeline import finalize_findings  # local import to avoid cycle
    out = RunResult(run_id=stable_id(name, *(r.run_id for r in runs), prefix="run-"), started=min(r.started for r in runs),
                    finished=now_iso(), scope_name=name)
    out.notes.append("merged from runs: " + ", ".join(r.run_id for r in runs))
    for r in runs:
        for aid, a in r.assets.items():
            if aid in out.assets:
                ex = out.assets[aid]
                ex.discovered_by = sorted(set(ex.discovered_by) | set(a.discovered_by))
                ex.context.update({k: v for k, v in a.context.items() if k not in ex.context})
            else:
                out.assets[aid] = a
        for fid, f in r.findings.items():
            if fid in out.findings:
                ex = out.findings[fid]
                seen = {(e.method, e.location, e.timestamp) for e in ex.evidence}
                ex.evidence += [e for e in f.evidence if (e.method, e.location, e.timestamp) not in seen]
            else:
                out.findings[fid] = f
        out.coverage += r.coverage
        out.blind_spots = r.blind_spots or out.blind_spots
        out.notes += r.notes
    return out


def update_run(base: RunResult, new: RunResult, name: str | None = None) -> RunResult:
    """Incremental update: assets present in `new` REPLACE their previous versions (findings, coverage, status); all other assets are carried
    over unchanged and marked with the run they were last assessed in. Findings of a re-assessed asset that are no longer observed disappear."""
    from .model import Asset
    out = RunResult(run_id=stable_id(name or new.scope_name, base.run_id, new.run_id, prefix="run-"), started=new.started, finished=new.finished, scope_name=name or base.scope_name,
                    scope=new.scope or base.scope, blind_spots=new.blind_spots or base.blind_spots)
    out.notes = [f"incremental update: baseline {base.run_id} + rescan {new.run_id} ({len(new.assets)} assets re-assessed)"] + new.notes
    replaced = set(new.assets)
    for aid, a in base.assets.items():
        if aid in replaced:
            continue
        a2 = Asset(**{**a.__dict__})
        a2.context = {**a.context, "carried_over_from_run": base.run_id}
        out.assets[aid] = a2
        out.statuses[aid] = base.statuses.get(aid, {})
    out.assets.update(new.assets)
    out.statuses.update(new.statuses)
    out.findings = {fid: f for fid, f in base.findings.items() if f.asset_id not in replaced} | dict(new.findings)
    out.coverage = [c for c in base.coverage if c["asset_id"] not in replaced] + list(new.coverage)
    return out
