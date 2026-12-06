"""Uploaded artifacts (single configuration files, certificate/key files, appliance exports). The asset is the FILE: what it states is
'configured' and nothing observes the running system, so such assets are reported partially assessed by construction."""
from __future__ import annotations

from pathlib import Path

from ..model import make_asset
from . import appliance as APP
from . import certs as C
from . import config as CFG
from .base import Ctx


def collect(ctx: Ctx):
    for t in ctx.scope.targets.get("artifacts", []):
        path, name, kind = Path(t["path"]), t.get("name") or Path(t["path"]).name, t.get("kind", "")
        rel = t.get("rel") or path.name
        if not ctx.scope.in_shard(f"artifact:{name}"):
            continue
        if not path.exists():
            a = ctx.add_asset(make_asset("config_file", name, None, kind=kind, original_file=t.get("original", path.name)), "artifact.parse")
            ctx.cov.record(a.id, "artifact.parse", "inaccessible", f"stored artifact {path.name} is missing", plane="artifact")
            continue
        if kind == "fortios":
            APP.scan_fortios(ctx, name, path, t.get("original", path.name))
            continue
        a = ctx.add_asset(make_asset("config_file", name, None, kind=kind, original_file=t.get("original", path.name)), "artifact.parse")
        try:
            if kind == "pem":
                ok = C.scan_file(ctx, a, path, rel, "artifact.parse")
            elif kind in {k for _, k in CFG.CONFIG_PATTERNS} or CFG.config_kind(rel):
                ok = CFG.parse_config(ctx, a, path, rel, kind or CFG.config_kind(rel))
            else:
                ok = False
        except Exception as e:  # noqa: BLE001
            ctx.cov.record(a.id, "artifact.parse", "failed", f"{type(e).__name__}: {e}", plane="artifact")
            continue
        ctx.cov.record(a.id, "artifact.parse", "success" if ok else "failed", "parsed" if ok else "file type not parseable by any collector", plane="artifact")
        ctx.cov.record(a.id, "runtime.observation", "not_attempted", "an uploaded file states what is configured; the running system was not observed (probe it with an authorised active scan)", plane="artifact")
