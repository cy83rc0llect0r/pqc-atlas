import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import envgen  # noqa: E402
from pqc_atlas.engine import run_scan  # noqa: E402
from pqc_atlas.scope import scope_from_dict  # noqa: E402


@pytest.fixture(scope="session")
def env(tmp_path_factory):
    return envgen.build_all(tmp_path_factory.mktemp("env"))


def run_with(tmp_path, targets: dict, auth: dict | None = None, collectors=None, context=None, run_extra=None, required=None):
    d = {"run": {"name": "test", "workers": 2, "timeout_seconds": 5, **(run_extra or {})}, "authorization": auth or {}, "targets": targets}
    if context:
        d["context"] = context
    if required:
        d["required"] = {"categories": required}
    scope = scope_from_dict(d, base=tmp_path)
    return run_scan(scope, audit_path=str(tmp_path / "audit.jsonl"), collectors=collectors)


def findings(run, **kw):
    out = []
    for f in run.findings.values():
        ok = True
        for k, v in kw.items():
            if k == "asset":
                ok &= run.assets[f.asset_id].name == v
            elif k == "asset_type":
                ok &= run.assets[f.asset_id].type == v
            elif k == "title_has":
                ok &= v.lower() in f.title.lower()
            elif k == "readiness":
                ok &= f.migration_readiness.level == v
            elif k == "tier":
                ok &= (f.priority or {}).get("tier") == v
            else:
                ok &= getattr(f, k) == v
        if ok:
            out.append(f)
    return out


def status_of(run, name, type_=None):
    for a in run.assets.values():
        if a.name == name and (type_ is None or a.type == type_):
            return run.statuses[a.id]["status"]
    raise KeyError(name)


@pytest.fixture
def tls_servers(env):
    import contextlib
    c = env["certs"]
    with contextlib.ExitStack() as st:
        yield {k: st.enter_context(envgen.tls_server(k, c["rsa2048"], c["rsa2048_key"])) for k in ("classical", "hybrid", "legacy12")}
