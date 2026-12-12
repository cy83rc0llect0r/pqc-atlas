"""pqc_atlas command line. Read-only by design: no sub-command changes any scanned system."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import TOOL_NAME, __version__
from .audit import AuditLog
from .kb import KB_VERSION
from .run import RunResult, merge_runs, update_run


def _load(p: str) -> RunResult:
    return RunResult.from_dict(json.loads(Path(p).read_text()))


def _write_reports(run: RunResult, out: Path, formats: list[str], classification: str = "Confidential"):
    from .reports import core, exports, render
    out.mkdir(parents=True, exist_ok=True)
    bundle = core.build_all(run)
    written = []

    def w(name, text):
        (out / name).write_text(text)
        written.append(name)
    if "json" in formats:
        w("run.json", exports.to_json(run))
        for k in ("summary", "readiness", "risk", "coverage", "roadmap"):
            w(f"{k}.json", json.dumps(bundle[k], indent=1, default=str))
        w("k8s_clusters.json", json.dumps(bundle["coverage"]["kubernetes_clusters"], indent=1, default=str))
    if "md" in formats:
        w("report.md", render.markdown(run, bundle, classification=classification))
        w("summary.md", render.summary_markdown(run, bundle, classification=classification))
    if "html" in formats:
        w("report.html", render.html_report(run, bundle, classification=classification))
    for k in ("inventory.csv", "coverage.csv", "sarif", "cbom", "siem", "cmdb"):
        if k in formats or "all" in formats:
            fn, f = exports.FORMATS[k]
            w(fn, f(run))
    return written


def cmd_scan(a):
    from .engine import run_scan
    from .scope import ScopeError, load_scope
    try:
        scope = load_scope(a.scope)
    except (ScopeError, OSError, ValueError) as e:
        print(f"scope error: {e}", file=sys.stderr)
        return 2
    if a.shard:
        i, n = a.shard.split("/")
        scope.shard = (int(i), int(n))
    if getattr(a, "cdn_ranges", None):
        # reference data for attribution only: provider-tagged files of published CIDRs/IPs (never expanded into targets)
        from .cdnranges import snapshots_from_text
        snaps: dict[str, dict] = {}
        for path in a.cdn_ranges:
            try:
                text = Path(path).read_text("utf-8", "replace")
            except OSError as e:
                print(f"could not read {path}: {e}", file=sys.stderr)
                return 2
            try:
                for prov, snap in snapshots_from_text(text, source="file").items():
                    snaps[prov] = snap
            except ValueError as e:
                print(f"cdn-ranges error in {path}: {e}", file=sys.stderr)
                return 2
        scope.cdn_ranges = list(snaps.values())
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    run = run_scan(scope, audit_path=str(out / "audit.jsonl"), collectors=a.only.split(",") if a.only else None)
    if a.baseline:
        run = update_run(_load(a.baseline), run)
    (out / "run.json").write_text(json.dumps(run.to_dict(), default=str))
    files = _write_reports(run, out, a.formats.split(","), classification=getattr(a, "classification", None) or "Confidential")
    if a.store:
        from .store import Store
        s = Store(a.store)
        s.save_run(run)
        s.close()
    from .reports import core
    S = core.summary(run)
    print(f"run {run.run_id}: {S['assets']} assets, {S['findings']} findings, coverage {S['coverage_totals']}, readiness {S['readiness_summary']}")
    print(f"reports written to {out}: {', '.join(files)}")
    return 0


def cmd_report(a):
    run = _load(a.run)
    files = _write_reports(run, Path(a.out), a.formats.split(","), classification=getattr(a, "classification", None) or "Confidential")
    print("wrote", ", ".join(files))
    return 0


def cmd_export(a):
    from .reports import exports
    run = _load(a.run)
    fn, f = exports.FORMATS[a.format]
    text = f(run)
    if a.out:
        Path(a.out).write_text(text)
    else:
        sys.stdout.write(text)
    return 0


def cmd_query(a):
    from .reports import core
    run = _load(a.run)
    rows = core.filter_rows(core.inventory_rows(run), text=a.text, **{k: v for k, v in (kv.split("=", 1) for kv in a.filter or [])})
    if a.json:
        print(json.dumps(rows, indent=1, default=str))
    else:
        for r in rows[: a.limit]:
            print(f"[{r['priority']}] {r['asset_name']} | {r['algorithm']} ({r['purpose']}) | usage={r['usage_state']} | {r['migration_readiness']} | {r['evidence_quality']}/{r['confidence']} | {r['location']}")
        print(f"-- {len(rows)} findings")
    return 0


def cmd_diff(a):
    from .reports import diff
    d = diff.diff_runs(_load(a.old), _load(a.new))
    print(json.dumps(d, indent=1, default=str) if a.json else diff.markdown(d))
    return 0


def cmd_merge(a):
    runs = [_load(p) for p in a.runs]
    out = merge_runs(runs, a.name)
    Path(a.out).write_text(json.dumps(out.to_dict(), default=str))
    print(f"merged {len(runs)} runs -> {a.out}: {len(out.assets)} assets, {len(out.findings)} findings")
    return 0


def cmd_history(a):
    from .store import Store
    s = Store(a.store)
    if a.finding:
        print(json.dumps(s.finding_history(a.finding), indent=1))
    elif a.asset:
        print(json.dumps(s.asset_history(a.asset), indent=1))
    elif a.compare:
        from .reports import diff
        print(diff.markdown(s.compare("previous", "latest")))
    else:
        print(json.dumps({"runs": s.runs(), "trend": s.trend()}, indent=1, default=str))
    return 0


def cmd_kb(a):
    from .kb import data as D
    print(json.dumps({"kb_version": KB_VERSION, "algorithms": D.ALGORITHMS, "libraries": D.LIBRARIES}, indent=1, default=str))
    return 0


def cmd_audit(a):
    ok, msg = AuditLog.verify(a.path)
    print(("OK: " if ok else "FAILED: ") + msg)
    return 0 if ok else 1


def cmd_serve(a):
    import os
    from .hub.server import serve
    pw = os.environ.get(a.passphrase_env) if a.passphrase_env else None
    if a.passphrase_env and not pw:
        print(f"environment variable {a.passphrase_env} is empty or unset", file=sys.stderr)
        return 2
    multi = a.multi_user or os.environ.get("PQC_ATLAS_MULTI_USER", "") in ("1", "true", "yes")
    return serve(a.data, a.host, a.port, pw, open_browser=a.open, multi_user=multi)


def cmd_mcp(a):
    """MCP server over stdio against a local workspace (newline-delimited JSON-RPC on stdin/stdout)."""
    import os
    from .hub.db import Workspace
    from .hub.mcp import serve_stdio
    from .hub.server import App
    from .hub.vault import Vault
    pw = os.environ.get(a.passphrase_env) if a.passphrase_env else None
    ws = Workspace(Path(a.data))
    app = App(ws, Vault(ws, pw), "")
    serve_stdio(app, sys.stdin, sys.stdout)
    return 0


def cmd_group(a):
    """Asset groups in a hub workspace: create/list/rename/delete/assign/report. The group name
    'Ungrouped' is the built-in group (assets with no group); it cannot be renamed or deleted."""
    from .hub.db import Workspace
    from .hub import groups as G
    ws = Workspace(a.data)
    try:
        if a.gcmd == "create":
            print(json.dumps(G.create_group(ws, a.name, a.description), default=str, indent=1))
        elif a.gcmd == "list":
            for g in G.list_groups(ws):
                print(f"{g['id']:20s} {g['name']:40s} {g['asset_count']:5d} asset(s)  {'assessed' if g['assessed'] else 'never assessed'}")
        elif a.gcmd == "rename":
            print(json.dumps(G.rename_group(ws, G.resolve_group(ws, a.group)["id"], a.new_name, a.description), default=str, indent=1))
        elif a.gcmd == "delete":
            print(json.dumps(G.delete_group(ws, G.resolve_group(ws, a.group)["id"]), default=str, indent=1))
        elif a.gcmd == "assign":
            ids = []
            for spec in a.assets:
                if spec.startswith("filter:"):
                    ids += [r["id"] for r in ws.q("SELECT id FROM assets WHERE archived=0 AND name LIKE ?", (f"%{spec[7:]}%",))]
                elif os.path.isfile(spec):
                    ids += [ln.strip() for ln in Path(spec).read_text().splitlines() if ln.strip()]
                else:
                    ids.append(spec)
            n = G.assign_assets(ws, ids, a.group)
            print(f"moved {n} asset(s) to group '{a.group}'")
        elif a.gcmd == "report":
            info = G.generate_group_report(ws, G.resolve_group(ws, a.group)["id"])
            print(json.dumps(info, default=str, indent=1))
    except G.GroupError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog=TOOL_NAME, description="Post-quantum cryptography discovery & readiness assessment (read-only).")
    p.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__} (KB {KB_VERSION})")
    sp = p.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("scan", help="run discovery per a scope file")
    s.add_argument("--scope", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--formats", default="json,md,html,all")
    s.add_argument("--classification", default="Confidential", help="report classification label (default: Confidential)")
    s.add_argument("--shard", help="i/n: this worker handles shard i of n (merge afterwards)")
    s.add_argument("--only", help="comma list of collectors: host,network,kubernetes,images,repositories,storage,cloud,sbom")
    s.add_argument("--baseline", help="previous run.json: incremental update (re-assessed assets replace old ones)")
    s.add_argument("--store", help="SQLite history database to append this run to")
    s.add_argument("--cdn-ranges", action="append", metavar="FILE",
                   help="published CDN IP ranges for attribution (repeatable; provider-tagged lines like 'cloudflare: 203.0.113.0/24' or a 'provider: name' section header). Reference data only, never scanned")
    s.set_defaults(fn=cmd_scan)
    r = sp.add_parser("report", help="(re)generate reports from a run.json")
    r.add_argument("--run", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--formats", default="json,md,html,all")
    r.add_argument("--classification", default="Confidential", help="report classification label (default: Confidential)")
    r.set_defaults(fn=cmd_report)
    e = sp.add_parser("export")
    e.add_argument("--run", required=True)
    e.add_argument("--format", choices=["json", "inventory.csv", "coverage.csv", "sarif", "cbom", "siem", "cmdb"], required=True)
    e.add_argument("--out")
    e.set_defaults(fn=cmd_export)
    q = sp.add_parser("query", help="search the inventory")
    q.add_argument("--run", required=True)
    q.add_argument("--text")
    q.add_argument("--filter", action="append", help="field=value[,value] (e.g. priority=P1,P2 usage_state=observed_in_use)")
    q.add_argument("--limit", type=int, default=50)
    q.add_argument("--json", action="store_true")
    q.set_defaults(fn=cmd_query)
    d = sp.add_parser("diff")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=cmd_diff)
    m = sp.add_parser("merge", help="union sharded/distributed runs")
    m.add_argument("runs", nargs="+")
    m.add_argument("--out", required=True)
    m.add_argument("--name", default="merged")
    m.set_defaults(fn=cmd_merge)
    h = sp.add_parser("history")
    h.add_argument("--store", required=True)
    h.add_argument("--finding")
    h.add_argument("--asset")
    h.add_argument("--compare", action="store_true", help="compare the two most recent runs")
    h.set_defaults(fn=cmd_history)
    sv = sp.add_parser("serve", help="start the local web workspace (assets, findings, connectors, migration)")
    sv.add_argument("--data", default="./pqc-atlas-data", help="workspace directory (database, evidence, encrypted credential vault)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--passphrase-env", metavar="VAR", help="derive the credential-vault key from the passphrase in this environment variable (key never stored on disk)")
    sv.add_argument("--multi-user", action="store_true", help="user accounts with login (one sealed workspace per user); default off = single-user local mode with the printed URL token. Env: PQC_ATLAS_MULTI_USER=1")
    sv.add_argument("--open", action="store_true", help="open the browser")
    sv.set_defaults(fn=cmd_serve)
    mc = sp.add_parser("mcp", help="MCP server on stdio (tools: assess_asset, get_assessment_status, get_assessment_result); the HTTP form is POST /mcp on the hub")
    mc.add_argument("--data", default="./pqc-atlas-data", help="workspace directory (as used by 'serve')")
    mc.add_argument("--passphrase-env", metavar="VAR", help="environment variable holding the vault passphrase, if the workspace uses one")
    mc.set_defaults(fn=cmd_mcp)
    sp.add_parser("kb", help="print the knowledge base").set_defaults(fn=cmd_kb)
    g = sp.add_parser("group", help="manage asset groups in a hub workspace (--data)")
    g.add_argument("--data", required=True, help="workspace directory (as used by 'serve')")
    sub = g.add_subparsers(dest="gcmd", required=True)
    gc = sub.add_parser("create"); gc.add_argument("name"); gc.add_argument("--description", default="")
    gl = sub.add_parser("list")
    gr = sub.add_parser("rename"); gr.add_argument("group"); gr.add_argument("new_name"); gr.add_argument("--description", default=None)
    gd = sub.add_parser("delete"); gd.add_argument("group")
    ga = sub.add_parser("assign"); ga.add_argument("group"); ga.add_argument("assets", nargs="+",
                            help="asset ids, or a file with one id/name per line, or 'filter:<query>'")
    gt = sub.add_parser("report"); gt.add_argument("group")
    for _s in (gc, gl, gr, gd, ga, gt):
        _s.set_defaults(fn=cmd_group)
    au = sp.add_parser("audit-verify", help="verify the hash chain of an audit log")
    au.add_argument("path")
    au.set_defaults(fn=cmd_audit)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
