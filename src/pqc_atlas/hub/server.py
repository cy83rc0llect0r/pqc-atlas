"""Local web server + JSON API for the workspace. Stdlib only. Single-user, read-only toward every assessed system.

Security model (see docs/PLATFORM.md): binds 127.0.0.1 by default; every request needs the per-start token (cookie, set once from the URL printed at startup);
the Host header must be loopback (DNS-rebinding defence); state-changing requests must carry a same-origin Origin header (CSRF defence) and JSON/octet content;
responses carry a strict CSP; secrets are write-only (the API never returns a stored credential); errors never include tracebacks or request secrets."""
from __future__ import annotations

import csv
import hmac
import io
import json
import mimetypes
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ..collectors import netprobe
from .. import __version__
from ..engine import run_scan
from ..reports import core, diff, exports, render
from ..scope import ScopeError, scope_from_dict
from . import connectors as CN
from . import groups as G
from . import ingest as I
from . import jobs as J
from . import llm as LLM
from . import printable as PRINT
from . import service as S
from .db import FINDING_STATUSES, Workspace
from .vault import Vault, VaultError

STATIC = Path(__file__).parent / "static"
MAX_JSON = 2_000_000
MAX_UPLOAD = 200 * 1024 * 1024
LOOPBACK = {"127.0.0.1", "localhost", "[::1]"}


def _truthy(name: str) -> bool:
    import os
    return os.environ.get(name, "").lower() in ("1", "true", "yes")


def _session_cookie(sid: str, clear: bool = False) -> str:
    """The login cookie. Secure is set when the deployer says the hub is served over TLS
    (PQC_ATLAS_COOKIE_SECURE=1, e.g. behind an Ingress that terminates TLS); never otherwise, so plain
    http://localhost keeps working."""
    c = f"cs_session={'' if clear else sid}; HttpOnly; SameSite=Strict; Path=/"
    c += "; Max-Age=0" if clear else "; Max-Age=604800"
    if _truthy("PQC_ATLAS_COOKIE_SECURE"):
        c += "; Secure"
    return c


class ApiError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code, self.msg = code, msg


def _csv(rows: list[list]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    for r in rows:
        w.writerow([exports._csv_safe(c) for c in r])
    return out.getvalue()


class Ctx:
    """One user's whole hub state: their workspace, vault, jobs and connector locks. In multi-user mode every
    request is served from the authenticated user's Ctx, and each Ctx points at its own directory - so one
    user's database, uploaded evidence, vault key and runs are physically separate files from every other
    user's. There is no shared query between users; that is the isolation guarantee."""
    __slots__ = ("ws", "vault", "jobs", "connector_runs")

    def __init__(self, ws: Workspace, vault: Vault):
        self.ws, self.vault = ws, vault
        self.jobs = J.Jobs(ws, vault)
        self.connector_runs = {}


class App:
    def __init__(self, ws: Workspace, vault: Vault, token: str, accounts=None, user_root=None, passphrase: str | None = None):
        self.token = token                                   # local mode: the printed URL token
        self.accounts = accounts                             # multi-user mode: None means single-user local mode
        self.user_root = Path(user_root) if user_root else None
        self.passphrase = passphrase
        self.bootstrap_token = None                          # multi-user mode: one-time admin setup, cleared after use
        self._local = threading.local()                      # per-thread Ctx binding (each request thread serves one user)
        self._ctxs: dict = {}
        self._ctx_lock = threading.Lock()                    # two requests of one user must never build two workspaces/job tables
        ctx = Ctx(ws, vault)
        S.rollup(ws)                                        # tidy results stored by earlier versions
        self._ctxs["local"] = ctx
        self._default = ctx
        ctx.jobs.bind_thread = lambda c=ctx: self.bind(c)

    # -- per-request context ------------------------------------------------------------------------------
    def bind(self, ctx: Ctx):
        self._local.ctx = ctx

    @property
    def ctx(self) -> Ctx:
        bound = getattr(self._local, "ctx", None)
        if bound is not None:
            return bound
        if self.accounts is not None:
            # Multi-user: there is NO default workspace to fall back to. A code path that reaches a workspace
            # without an authenticated user bound to the thread fails closed instead of reading someone's data.
            raise ApiError(401, "login required")
        return self._default

    def ctx_for(self, uid: str) -> Ctx:
        """The authenticated user's Ctx, built once and cached. In multi-user mode each user's workspace is
        its own directory under the data root; nothing is ever shared between users."""
        ctx = self._ctxs.get(uid)
        if ctx is not None:
            return ctx
        with self._ctx_lock:
            ctx = self._ctxs.get(uid)
            if ctx is None:
                ws = Workspace(self.user_root / uid)
                vault = Vault(ws, self.passphrase)
                ctx = Ctx(ws, vault)
                ctx.jobs.bind_thread = lambda c=ctx: self.bind(c)     # background jobs run on their own threads: without this their app.ws is the DEFAULT workspace, not this user's
                S.rollup(ws)
                self._ctxs[uid] = ctx
            return ctx

    # legacy attribute surface: handlers keep using app.ws / app.vault / app.jobs; each request thread sees
    # only the Ctx bound for the user it is serving (default = the single local-mode workspace)
    @property
    def ws(self) -> Workspace:
        return self.ctx.ws

    @property
    def vault(self) -> Vault:
        return self.ctx.vault

    @property
    def jobs(self) -> J.Jobs:
        return self.ctx.jobs

    def connector_lock(self, key: str) -> threading.Lock:
        runs = self.ctx.connector_runs
        if key not in runs:
            runs[key] = threading.Lock()
        return runs[key]

    # -------------------------------------------------------------------------------------------------- routes
    def get(self, path: str, qs: dict):
        q = lambda k, d="": (qs.get(k) or [d])[0]  # noqa: E731
        ws = self.ws
        if path == "/api/auth/state":                    # pre-login: which mode is this hub in?
            return self.auth_state()
        if path == "/api/auth/tokens":
            return self.auth_tokens((getattr(self._local, "user", None) or {}).get("id", "") if self.accounts else "", "GET", None, None)
        if path == "/api/auth/sessions":
            if self.accounts is None:
                raise ApiError(400, "sessions exist only in multi-user mode")
            return {"sessions": self.accounts.list_sessions((getattr(self._local, "user", None) or {}).get("id", ""))}
        if path == "/api/admin/users":
            return self.admin_users("GET", None, None)
        if path == "/api/admin/audit":
            return self.admin_audit()
        if path == "/api/capabilities":
            try:
                import paramiko  # noqa: F401
                ssh = True
            except ImportError:
                ssh = False
            return {"ssh": ssh}
        if path == "/api/changes":
            return {"changes": S.recent_changes(ws)}
        if path == "/api/jobs/history":
            return {"jobs": ws.get_setting("job_history", [])[::-1]}
        if path == "/api/llm":
            return {"config": LLM.config(ws), "providers": LLM.PROVIDERS, "reports": LLM.reports(ws)}
        if path == "/api/settings":
            return {"inaccessible_is_failure": ws.get_setting("inaccessible_is_failure", True), "hndl_horizon_years": ws.get_setting("hndl_horizon_years", 10),
                    "scan_parallel": ws.get_setting("scan_parallel", 3), "scan_retries": ws.get_setting("scan_retries", 3),
                    "report_classification": ws.get_setting("report_classification", "Confidential")}
        if path == "/api/summary":
            return S.dashboard(ws) | {"version": __version__, "vault_mode": self.vault.mode}
        if path == "/api/assets":
            return S.list_assets(ws, q("q"), q("type"), q("coverage"), q("exposure"), q("owner"), q("team"), q("cdn"), int(q("limit", "500")), int(q("offset", "0")), q("children") == "1", q("group"))
        if path == "/api/groups":
            gs = G.list_groups(ws)
            for g in gs:
                g["report"] = G.report_files(ws, g["id"])
            return {"groups": gs}
        m = re.fullmatch(r"/api/groups/([\w.:-]+)", path)
        if m:
            try:
                g = G.get_group(ws, m[1])
                run = G.latest_run_for_group(ws, m[1])
                return {"group": g, "last_run": run, "assessed": bool(run)}
            except G.GroupError as e:
                raise ApiError(404, str(e)) from None
        m = re.fullmatch(r"/api/groups/([\w.:-]+)/report/archive", path)
        if m:
            # all report formats for the group as ONE zip (stakeholders get a single file)
            import io as _io
            import zipfile as _zf
            try:
                g = G.get_group(self.ws, m[1])
                d = G.reports_dir(self.ws, m[1])
            except G.GroupError as e:
                raise ApiError(404, str(e)) from None
            names = [f["name"] for f in G.report_files(self.ws, m[1])["files"]]
            if not names:                                    # downloading never generates (that is slow, and runs as a background job)
                raise ApiError(404, "no report yet for this group: generate it first")
            buf = _io.BytesIO()
            with _zf.ZipFile(buf, "w", _zf.ZIP_DEFLATED) as z:
                for fname in names:
                    z.write(d / fname, arcname=f"{g['name']}/{fname}")
            return "application/zip", buf.getvalue()
        m = re.fullmatch(r"/api/groups/([\w.:-]+)/report/([\w.\-]+)", path)
        if m:
            # serve the generated file from the group's folder (no regeneration on download);
            # the Reports page generates/refreshes via the POST /report endpoint
            try:
                d = G.reports_dir(self.ws, m[1])
            except G.GroupError as e:
                raise ApiError(404, str(e)) from None
            f = d / m[2]
            if m[2].startswith(".") or not f.is_file():
                raise ApiError(404, "no report yet for this group: open Reports, pick the group and generate it first")
            return mimetypes.guess_type(f.name)[0] or "application/octet-stream", f.read_bytes()
        m = re.fullmatch(r"/api/assets/([\w.:-]+)", path)
        if m:
            try:
                return S.asset_detail(ws, m[1])
            except KeyError:
                raise ApiError(404, "unknown asset") from None
        if path == "/api/types":
            return {"types": ws.list_types()}
        if path == "/api/findings/causes":
            try:
                return S.root_cause_view(ws, q("group"))
            except G.GroupError as e:
                raise ApiError(404, str(e)) from None
        if path == "/api/findings":
            return S.list_findings(ws, q("q"), q("status"), q("priority"), q("track"), q("asset"), q("owner"), q("team"), q("confidence"), q("usage_state"),
                                  int(q("limit", "500")), int(q("offset", "0")), q("closed") == "1", page_by_group=True,
                                  include_observations=q("observations", "1") != "0", hide_cdn_fronted=q("nocdn") == "1", actionability=q("actionability"), group=q("group"))
        m = re.fullmatch(r"/api/findings/([\w.:-]+)", path)
        if m:
            try:
                return S.finding_detail(ws, m[1])
            except KeyError:
                raise ApiError(404, "unknown finding") from None
        if path == "/api/coverage":
            return S.coverage_view(ws, int(q("offset", "0")), max(1, min(int(q("limit", "10")), 100)), q("group"))
        if path == "/api/migration":
            return S.migration_view(ws, q("group"))
        if path == "/api/sources":
            return {"sources": ws.q("SELECT id,kind,name,created,last_run,last_status,last_detail FROM sources ORDER BY created DESC"), "runs": ws.q("SELECT id,source_id,kind,label,started,summary_json FROM runs ORDER BY started DESC LIMIT 100")}
        if path == "/api/connectors":
            return {"connectors": [c.describe() for c in CN.REGISTRY.values()], "credentials": self.vault.list(), "vault_mode": self.vault.mode}
        if path == "/api/cdn-ranges":
            return S.cdn_range_view(ws)
        if path == "/api/credentials":
            return {"credentials": self.vault.list(), "vault_mode": self.vault.mode}
        m = re.fullmatch(r"/api/proposals/([\w-]+)", path)
        if m:
            try:
                return I.get_proposal(ws, m[1])
            except KeyError:
                raise ApiError(404, "unknown proposal") from None
        if path == "/api/proposals":
            return {"pending": [json.loads(r["proposal_json"]) for r in ws.q("SELECT proposal_json FROM proposals WHERE status='pending' ORDER BY created DESC LIMIT 50")]}
        if path == "/api/jobs":
            return {"jobs": self.jobs.recent()}
        m = re.fullmatch(r"/api/jobs/([\w-]+)", path)
        if m:
            j = self.jobs.get(m[1])
            if not j:
                old = next((x for x in ws.get_setting("job_history", []) if x["id"] == m[1]), None)
                if not old:
                    raise ApiError(404, "unknown job")
                return {**old, "title": "Assessment", "prompt": None, "report": old.get("report")}
            return j.view()
        if path == "/api/owners":
            return {"owners": [r["v"] for r in ws.q("SELECT DISTINCT owner v FROM findings WHERE owner!='' UNION SELECT DISTINCT owner FROM assets WHERE owner!=''")],
                    "teams": [r["v"] for r in ws.q("SELECT DISTINCT team v FROM findings WHERE team!='' UNION SELECT DISTINCT team FROM assets WHERE team!=''")]}
        m = re.fullmatch(r"/api/export/([\w.-]+)", path)
        if m:
            return self.export(m[1])
        raise ApiError(404, "not found")

    def export(self, name: str):
        run = S.current_run(self.ws, include_closed=False)
        if name == "report.pdf":
            return ("application/pdf", self._report_pdf())
        if name == "findings.csv":
            rows = [["finding_id", "asset", "asset_type", "priority", "track", "status", "owner", "team", "algorithm", "usage_state", "evidence_quality", "confidence", "title", "location", "first_seen", "last_seen", "limitations"]]
            for f in S.list_findings(self.ws, include_closed=True, limit=2000)["items"]:
                rows.append([f["id"], f["asset_name"], f["asset_type"], f.get("priority"), f.get("track"), f["status"], f.get("owner", ""), f.get("team", ""), f.get("algorithm"), f.get("usage_state"),
                             f.get("evidence_quality"), f.get("confidence"), f.get("title"), f.get("location"), f.get("first_seen"), f.get("last_seen"), "; ".join(f.get("limitations") or [])])
            return ("text/csv", _csv(rows))
        if name == "report.html":
            return ("text/html", PRINT.html_report(self.ws))
        table = {"inventory.csv": ("text/csv", exports.inventory_csv), "coverage.csv": ("text/csv", exports.coverage_csv), "cmdb.csv": ("text/csv", exports.cmdb_csv),
                 "state.json": ("application/json", exports.to_json), "sarif.json": ("application/json", exports.sarif), "cbom.json": ("application/json", exports.cbom),
                 "siem.jsonl": ("application/x-ndjson", exports.siem_jsonl), "report.html": ("text/html", render.html_report), "report.md": ("text/markdown", render.markdown),
                 "summary.md": ("text/markdown", render.summary_markdown),
                 "roadmap.json": ("application/json", lambda r: json.dumps(core.roadmap(r), indent=1, default=str))}
        if name not in table:
            raise ApiError(404, "unknown export")
        ct, fn = table[name]
        return (ct, fn(run))

    def _report_pdf(self) -> bytes:
        """PDF export of the printable report, rendered by a headless Chromium/Chrome found on this
        machine (no Python PDF dependency). The report's @media print stylesheet drives the layout:
        clean summary, page-break-friendly sections, no interactive controls. When no browser binary
        exists the caller gets a clear error pointing at the browser's own Print -> Save as PDF."""
        import shutil
        import subprocess
        import tempfile
        binary = next((shutil.which(b) for b in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "headless_shell") if shutil.which(b)), None)
        if not binary:
            raise ApiError(501, "PDF export needs a Chromium/Chrome binary on the server. "
                                 "Open the printable report and use your browser's Print -> Save as PDF instead.")
        html = PRINT.html_report(self.ws)
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "report.html"
            out = Path(td) / "report.pdf"
            src.write_text(html)
            base = [binary, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                    f"--print-to-pdf={out}", "--virtual-time-budget=5000"]
            for extra in (["--no-pdf-header-footer"], []):        # newer Chrome knows the flag; older ones reject it
                try:
                    subprocess.run(base + extra + [src.as_uri()], capture_output=True, timeout=60, check=True)
                    if out.is_file() and out.read_bytes().startswith(b"%PDF"):
                        return out.read_bytes()
                except (subprocess.SubprocessError, OSError):
                    continue
        raise ApiError(500, "the browser binary could not produce the PDF; use Print -> Save as PDF on the printable report")

    # -- authentication (multi-user mode) -----------------------------------------------------------------
    AUTH_PUBLIC = {"state": True, "login": True, "bootstrap": True}     # reachable without a session

    def auth_state(self) -> dict:
        if self.accounts is None:
            return {"mode": "local"}
        return {"mode": "multi", "needs_bootstrap": not self.accounts.has_users,
                "user": getattr(self._local, "user", None)}

    def auth_bootstrap(self, setup: str, username: str, password: str) -> dict:
        """One-time: the URL printed at startup (in multi-user mode) opens the create-admin page once."""
        if self.accounts is None or self.accounts.has_users:
            raise ApiError(400, "this hub already has an administrator")
        if not self.bootstrap_token or not hmac.compare_digest((setup or "").encode(), self.bootstrap_token.encode()):
            raise ApiError(403, "wrong or expired setup link: restart the hub to get a new one")
        user = self.accounts.create_user(username, password, is_admin=True)
        self.bootstrap_token = None                          # single use; the printed link dies here
        sid = self.accounts.open_session(user["id"])
        self.ctx_for(user["id"])                             # create the admin's workspace directory now
        return {"user": user, "sid": sid}

    def auth_login(self, username: str, password: str) -> dict:
        from .accounts import LoginLocked
        if self.accounts is None:
            raise ApiError(400, "this hub is in single-user mode: open the URL printed at startup")
        ip = getattr(self._local, "ip", "")
        try:
            user = self.accounts.verify_login(username, password, ip)
        except LoginLocked as e:
            self.accounts.audit(str(username)[:60], "login.locked", ip=ip)
            raise ApiError(429, str(e)) from None
        if not user:
            self.accounts.audit(str(username)[:60], "login.failed", ip=ip)
            raise ApiError(401, "wrong username or password")
        self.accounts.audit(user["username"], "login.ok", ip=ip)
        return {"user": user, "sid": self.accounts.open_session(user["id"])}

    # -- user administration (multi-user mode, administrators only) -------------------------------------------
    def _admin(self) -> dict:
        if self.accounts is None:
            raise ApiError(400, "user administration exists only in multi-user mode")
        u = getattr(self._local, "user", None) or {}
        if not u.get("is_admin"):
            raise ApiError(403, "administrator rights required")
        return u

    def admin_users(self, method: str, uid: str | None, body: dict | None) -> dict:
        from .accounts import LastAdmin
        me = self._admin()
        ip = getattr(self._local, "ip", "")
        body = body or {}
        try:
            if method == "GET":
                return {"users": self.accounts.list_users(), "me": me["id"]}
            if method == "POST":
                u = self.accounts.create_user(str(body.get("username") or ""), str(body.get("password") or ""), bool(body.get("is_admin")))
                self.accounts.audit(me["username"], "user.create", u["username"], ip, "admin" if u["is_admin"] else "user")
                return {"user": u}
            # PATCH
            target = self.accounts.get_user(uid or "")
            if not target:
                raise ApiError(404, "unknown user")
            if "password" in body:
                self.accounts.set_password(target["id"], str(body["password"]))
                self.accounts.audit(me["username"], "user.password_reset", target["username"], ip)
            if "is_admin" in body or "disabled" in body:
                if target["id"] == me["id"] and body.get("disabled"):
                    raise ApiError(400, "you cannot disable your own account")
                target = self.accounts.update_user(target["id"], is_admin=body.get("is_admin"), disabled=body.get("disabled"))
                self.accounts.audit(me["username"], "user.update", target["username"], ip,
                                    f"admin={bool(target['is_admin'])} disabled={bool(target['disabled'])}")
            return {"user": self.accounts.get_user(target["id"])}
        except LastAdmin as e:
            raise ApiError(409, str(e)) from None
        except KeyError:
            raise ApiError(404, "unknown user") from None
        except ValueError as e:
            raise ApiError(400, str(e)) from None

    def admin_audit(self) -> dict:
        self._admin()
        return {"events": self.accounts.list_audit(300)}

    def auth_password(self, body: dict, sid: str) -> dict:
        if self.accounts is None:
            raise ApiError(400, "passwords exist only in multi-user mode")
        u = getattr(self._local, "user", None) or {}
        try:
            self.accounts.change_own_password(u.get("id", ""), str(body.get("old") or ""), str(body.get("new") or ""), keep_session=sid or "")
        except ValueError as e:
            raise ApiError(400, str(e)) from None
        self.accounts.audit(u.get("username", ""), "password.change", ip=getattr(self._local, "ip", ""))
        return {"ok": True}

    def auth_tokens(self, uid: str, method: str, body: dict | None, tid: str | None) -> dict:
        if self.accounts is None:
            raise ApiError(400, "API tokens exist only in multi-user mode")
        if method == "GET":
            return {"tokens": self.accounts.list_tokens(uid)}
        if method == "POST":
            return {"token": self.accounts.issue_token(uid, str((body or {}).get("label") or ""))}
        if self.accounts.delete_token(uid, tid or ""):
            return {"ok": True}
        raise ApiError(404, "unknown token")

    def post(self, path: str, body: dict | None, raw: bytes | None, headers):
        body = body or {}
        # the pre-login routes run before any user (and so any workspace) is bound to the thread
        if path == "/api/auth/login":
            r = self.auth_login(str(body.get("username") or ""), str(body.get("password") or ""))
            return {"user": r["user"], "sid": r["sid"], "set_cookie": _session_cookie(r["sid"])}
        if path == "/api/auth/bootstrap":
            r = self.auth_bootstrap(str(body.get("setup") or ""), str(body.get("username") or ""), str(body.get("password") or ""))
            return {"user": r["user"], "sid": r["sid"], "set_cookie": _session_cookie(r["sid"])}
        if path == "/api/auth/logout":
            return {"ok": True}
        ws = self.ws
        if path == "/api/auth/password":
            return self.auth_password(body, getattr(self._local, "sid", ""))
        if path == "/api/admin/users":
            return self.admin_users("POST", None, body)
        if path == "/api/auth/tokens":
            return self.auth_tokens((getattr(self._local, "user", None) or {}).get("id", "") if self.accounts else "", "POST", body, None)
        if path == "/api/upload":
            fn = re.sub(r"[\r\n\x00/\\]", "_", headers.get("X-Filename", "upload"))[:200] or "upload"
            if not raw:
                raise ApiError(400, "empty upload")
            return I.propose(ws, fn, raw)
        body = body or {}
        m = re.fullmatch(r"/api/proposals/([\w-]+)/confirm", path)
        if m:
            # the import can run the whole engine over the upload (an archive import can take a while):
            # it runs as a background job; the proposal card in the UI updates when it lands
            pid, choice, wtype = m[1], body.get("choice"), body.get("type") or None
            try:
                p = I.get_proposal(ws, pid)          # fail fast on unknown proposal / bad shape, before the job
                if not p.get("chosen") and not choice:
                    raise ValueError("a choice is required: the file could not be classified automatically")
            except KeyError:
                raise ApiError(404, "unknown proposal") from None
            except ValueError as e:
                raise ApiError(400, str(e)) from None

            def do_import(job, st):
                st["detail"] = "Importing and analysing the upload"
                res = I.execute(ws, pid, choice, wtype)
                tg = (res.get("result") or {}).get("cdn_targets")
                if isinstance(tg, list) and tg:
                    j2 = self.jobs.start_cdn_adopt()
                    if j2:
                        res["job_id"] = j2.id
                        res["note"] = f"Found {len(tg)} host(s) behind the CDN that are not assets yet: open the run to decide."
                st["detail"] = "Imported"
                return res

            j = self.jobs.start_bg("Import the upload", do_import, "Import and analyse")
            return {"job_id": j.id, "proposal_id": pid}
        if path == "/api/groups":
            try:
                return G.create_group(ws, body.get("name", ""), body.get("description", ""))
            except G.GroupError as e:
                raise ApiError(400, str(e)) from None
        if path == "/api/groups/assign":
            try:
                n = G.assign_assets(ws, body.get("asset_ids") or [], body.get("group"))
                return {"moved": n}
            except G.GroupError as e:
                raise ApiError(400, str(e)) from None
        m = re.fullmatch(r"/api/groups/([\w.:-]+)/report", path)
        if m:
            # report generation is slow (all formats): a background job with live progress
            gid = m[1]
            def gen(job, st):
                st["detail"] = "Rendering every report format for the group"
                return G.generate_group_report(self.ws, gid)
            j = self.jobs.start_bg("Generate group report", gen, "Generate")
            return {"job_id": j.id}
        if path == "/api/assets":
            try:
                r = I.add_manual(ws, body.get("name", ""), body.get("type", ""), body.get("attrs") or {}, body.get("owner", ""), body.get("team", ""), body.get("criticality", ""), body.get("exposure", ""))
                if body.get("group"):
                    try:
                        G.assign_assets(ws, [r["id"]] if isinstance(r, dict) and r.get("id") else [], body.get("group"))
                    except G.GroupError:
                        pass          # an invalid group never blocks asset creation
                return r
            except ValueError as e:
                raise ApiError(400, str(e)) from None
        m = re.fullmatch(r"/api/assets/([\w.:-]+)/add-dns-only", path)
        if m:
            if not ws.one("SELECT 1 FROM assets WHERE id=? AND core_type='cdn_zone'", (m[1],)):
                raise ApiError(404, "unknown CDN zone")
            # the zone page button: a run asks for ports, then whether to scan now (with the usual authorisation)
            j = self.jobs.start_cdn_adopt(zone_id=m[1], confirmed=True)
            if not j:
                return {"added": 0, "job_id": None}
            return {"added": len(S.cdn_pending_dns_only(ws, m[1])), "job_id": j.id}
        if path == "/api/assets/bulk-delete":
            ids = [i for i in (body.get("ids") or []) if isinstance(i, str)]
            if not ids:
                raise ApiError(400, "no assets selected")
            # a delete of many assets (each with children, findings, coverage) takes time: it runs as a job
            # with per-asset progress, and the Assets table (live) empties as it goes
            def do_delete(job, st):
                st["detail"] = f"Deleting {len(ids)} asset(s) with their children, findings and coverage"
                # per-asset progress: the run page (and the top bar) shows how far the delete is
                def prog(done, total):
                    job.progress = {"done": done, "total": total, "unit": "assets"}
                    st["detail"] = f"{done} of {total} deleted"
                deleted = S.delete_assets(self.ws, ids, progress=prog)
                st["detail"] = f"Deleted {deleted} asset(s)"
                return {"ok": True, "deleted": deleted}
            j = self.jobs.start_bg(f"Delete {len(ids)} asset(s)", do_delete, "Delete the assets")
            return {"job_id": j.id}
        if path == "/api/assets/bulk-text":
            items = I.items_from_hostlist(body.get("text", ""))
            if not items:
                raise ApiError(400, "no hosts, domains, IPs or URLs recognised")
            src = "src-manual"                                       # a run of any size, so live progress is always visible
            if not ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
                ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "manual", "Manual entry", S.now_iso()))
            grp = body.get("group") or ""
            lookup = None
            if body.get("subdomains"):
                from . import subdomains as SD
                import ipaddress

                def _is_ip(x: str) -> bool:
                    try:
                        ipaddress.ip_address(x)
                        return True
                    except ValueError:
                        return False
                doms = sorted({SD.clean_domain(str(i.get("name", ""))) for i in items} - {""})
                lookup = {"domains": [d for d in doms if not _is_ip(d)], "ports": str(body.get("ports") or "").replace(" ", ""), "find": SD.find}
            return {"job_id": self.jobs.start_bulk_add(items, grp, lookup).id, "recognised": len(items)}
        if path == "/api/subdomains":
            # crt.sh lookup, up to its 30s timeout: runs in a background job, never in the request thread
            from . import subdomains as SD
            domain = str(body.get("domain", ""))

            def lookup(job, st):
                st["detail"] = f"Looking up {domain} in public certificate logs"
                try:
                    names = SD.find(domain)
                except CN.ConnectorError as e:
                    job.note(f"lookup failed: {e}")
                    names = []
                return {"names": names}

            j = self.jobs.start_bg(f"Subdomain lookup: {domain}", lookup, "Look up subdomains")
            return {"job_id": j.id}
        if path == "/api/types":
            try:
                return ws.add_type(body.get("id", ""), body.get("label", ""), body.get("group", "custom"), body.get("parent") or None, body.get("attrs") or [])
            except ValueError as e:
                raise ApiError(400, str(e)) from None
        if path == "/api/findings/bulk":
            if body.get("status") and body["status"] not in FINDING_STATUSES:
                raise ApiError(400, "invalid status")
            fids = list(body.get("ids") or [])
            kw = dict(status=body.get("status"), owner=body.get("owner"), team=body.get("team"), note=body.get("note"))
            if not fids:
                return {"updated": 0}
            # updating a large selection walks every finding: a job, so the request returns immediately
            def do_update(job, st):
                st["detail"] = f"Updating {len(fids)} finding(s)"
                return {"updated": S.bulk_update(ws, fids, **kw)}
            j = self.jobs.start_bg(f"Update {len(fids)} finding(s)", do_update, "Apply the bulk update")
            return {"job_id": j.id}
        if path == "/api/credentials":
            kind = body.get("kind", "")
            if kind not in CN.REGISTRY:
                raise ApiError(400, "unknown connector kind")
            try:
                cid = self.vault.put(kind, body.get("label", ""), body.get("fields") or {})
            except VaultError as e:
                raise ApiError(400, str(e)) from None
            return {"id": cid, "credentials": self.vault.list()}
        m = re.fullmatch(r"/api/cdn-ranges/([\w-]+)/restore", path)
        if m:
            off = S._cdn_ranges_off(self.ws)
            S._set_cdn_ranges_off(self.ws, off - {S.norm_provider(m[1])})     # back to the bundled default / stored list
            return {"ok": True, "provider": S.norm_provider(m[1])}
        m = re.fullmatch(r"/api/llm/retry", path)
        if m:
            # explicit user action: re-run the report writer (a slow LLM call - up to its 120s timeout - never
            # in the request thread; the run page and Reports update live when it lands)
            def retry_report(job, st):
                st["detail"] = "Writing the plain-language report over the whole workspace"
                return {"ok": True, "report": LLM.generate(self.ws, self.vault, None, "all assets")}
            j = self.jobs.start_bg("Rewrite the plain-language report", retry_report, "Write the report")
            return {"job_id": j.id}
        m = re.fullmatch(r"/api/connectors/([\w-]+)/run", path)
        if m:
            return self.run_connector(m[1], body)
        if path == "/api/cdn-ranges/fetch":
            # the ONLY place a provider's published list is downloaded: an explicit user action, never automatic.
            # The download runs in a background job (a slow provider list must never block other requests).
            from ..cdnranges import fetch_ranges, merge_snapshots, norm_provider, preset_urls, snapshots_from_text
            from ..model import now_iso
            prov = str(body.get("provider") or "").strip()
            urls = [str(u).strip() for u in body.get("urls") or []] or ([str(body.get("url")).strip()] if body.get("url") else preset_urls(prov))
            if not prov or not urls:
                raise ApiError(400, "a provider is required, and a URL when the provider has no preset")

            def do_fetch(job, st):
                st["detail"] = f"Downloading {len(urls)} range list(s) for {prov}"
                snaps = []
                try:
                    for u in urls:
                        text = fetch_ranges(u)
                        for p, snap in snapshots_from_text(text, source="url", url=u, fetched_at=now_iso(), provider=prov).items():
                            if p == norm_provider(prov):
                                snaps.append(snap)
                except ValueError as e:
                    raise ValueError(f"range fetch failed; the previous snapshot was kept: {e}") from None
                if not snaps:
                    raise ValueError(f"no valid ranges found for '{prov}'; the previous snapshot was kept")
                snap = snaps[0]
                for s in snaps[1:]:
                    snap = merge_snapshots(snap, s)
                snap["provider"], snap["source"] = norm_provider(prov), "url"
                S.save_cdn_range(self.ws, snap, "url")
                st["detail"] = f"Stored {snap.get('valid')} range(s) for {prov}"
                return {"ok": True, "snapshot": snap}

            j = self.jobs.start_bg(f"Fetch CDN ranges: {prov}", do_fetch, "Download the range list")
            return {"job_id": j.id}
        if path == "/api/cdn-ranges/paste":
            from ..cdnranges import snapshot_from_text
            from ..model import now_iso
            prov = str(body.get("provider") or "").strip() or "custom"
            try:
                snap, invalid = snapshot_from_text(prov, str(body.get("text") or ""), source="manual", fetched_at=now_iso())
            except ValueError as e:
                raise ApiError(400, str(e)) from None
            S.save_cdn_range(self.ws, snap, "manual")
            return {"ok": True, "snapshot": snap, "invalid_lines": invalid[:20], "invalid_count": len(invalid)}
        if path == "/api/scan":
            return self.active_scan(body)
        if path == "/api/jobs":
            try:
                return self.jobs.start(body).view()
            except ValueError as e:
                raise ApiError(400, str(e)) from None
        m = re.fullmatch(r"/api/jobs/([\w-]+)/(answer|cancel)", path)
        if m:
            j = self.jobs.get(m[1])
            if not j:
                raise ApiError(404, "unknown job")
            if m[2] == "cancel":
                j.cancel()
                return j.view()
            if not j.answer(body.get("prompt_id", ""), body):
                raise ApiError(409, "that question is no longer open")
            return {"ok": True}
        if path == "/api/llm/test":
            def test_llm(job, st):
                st["detail"] = "Sending one request to the configured provider"
                return LLM.test(ws, self.vault)
            j = self.jobs.start_bg("Test the report writer", test_llm, "Test connection")
            return {"job_id": j.id}
        if path == "/api/llm/report":
            def gen_report(job, st):
                st["detail"] = "Writing the plain-language report"
                return LLM.generate(ws, self.vault)
            j = self.jobs.start_bg("Write the plain-language report", gen_report, "Write the report")
            return {"job_id": j.id}
        if path == "/api/settings":
            for k in ("hndl_horizon_years",):
                if k in body:
                    ws.set_setting(k, int(body[k]))
            if "report_classification" in body:
                label = str(body["report_classification"]).strip()[:40] or "Confidential"
                ws.set_setting("report_classification", label)
            if "inaccessible_is_failure" in body:
                ws.set_setting("inaccessible_is_failure", bool(body["inaccessible_is_failure"]))
                S.reapply_inaccessible_policy(ws)     # stored endpoints and host statuses are re-derived now, not at the next ingest
            if "scan_parallel" in body:               # 1 = no parallel scanning; 10 is the hard ceiling
                ws.set_setting("scan_parallel", max(1, min(int(body["scan_parallel"]), 10)))
            if "scan_retries" in body:
                ws.set_setting("scan_retries", max(1, min(int(body["scan_retries"]), 5)))
            return {"ok": True}
        raise ApiError(404, "not found")

    def put_llm(self, body: dict):
        c = {**LLM.DEFAULT, **(self.ws.get_setting("llm", {}) or {})}
        for k in ("enabled", "auto"):
            if k in body:
                c[k] = bool(body[k])
        if str(body.get("max_tokens") or "").isdigit():
            c["max_tokens"] = max(500, min(int(body["max_tokens"]), 64000))
        for k in ("provider", "model", "base_url"):
            if isinstance(body.get(k), str):
                c[k] = body[k].strip()
        if c["provider"] not in LLM.PROVIDERS:
            raise ApiError(400, "unknown provider")
        if c["base_url"] and not (c["base_url"].startswith("https://") or c["base_url"].startswith("http://127.0.0.1") or c["base_url"].startswith("http://localhost")):
            raise ApiError(400, "the endpoint must use https")
        self.ws.set_setting("llm", c)
        row = self.ws.one("SELECT id FROM credentials WHERE kind='llm' ORDER BY updated DESC LIMIT 1")
        try:
            if body.get("delete_key") and row:
                self.vault.delete(row["id"])
            elif body.get("api_key"):
                self.vault.put("llm", "Report writer key", {"api_key": body["api_key"]}, cred_id=row["id"] if row else None)
        except VaultError as e:
            raise ApiError(400, str(e)) from None
        return {"config": LLM.config(self.ws)}

    def patch(self, path: str, body: dict):
        ws = self.ws
        m = re.fullmatch(r"/api/admin/users/([\w-]+)", path)
        if m:
            return self.admin_users("PATCH", m[1], body)
        m = re.fullmatch(r"/api/groups/([\w.:-]+)", path)
        if m:
            try:
                return G.rename_group(ws, m[1], body.get("name", ""), body.get("description"))
            except G.GroupError as e:
                raise ApiError(400, str(e)) from None
        m = re.fullmatch(r"/api/findings/([\w.:-]+)", path)
        if m:
            if body.get("status") and body["status"] not in FINDING_STATUSES:
                raise ApiError(400, "invalid status")
            try:
                return S.update_finding(ws, m[1], body.get("status"), body.get("owner"), body.get("team"), body.get("note"))
            except KeyError:
                raise ApiError(404, "unknown finding") from None
        m = re.fullmatch(r"/api/assets/([\w.:-]+)", path)
        if m:
            aid = m[1]
            if not ws.one("SELECT 1 FROM assets WHERE id=?", (aid,)):
                raise ApiError(404, "unknown asset")
            for col in ("owner", "team", "criticality", "exposure"):
                if col in body:
                    old = ws.one(f"SELECT {col} v FROM assets WHERE id=?", (aid,))["v"]
                    ws.x(f"UPDATE assets SET {col}=? WHERE id=?", (str(body[col])[:200], aid))
                    ws.event("asset", aid, "field_changed", "user", col, old, body[col])
            if "tags" in body:
                ws.x("UPDATE assets SET tags_json=? WHERE id=?", (json.dumps([str(t)[:40] for t in body["tags"]][:30]), aid))
            if body.get("type"):
                S.reclassify(ws, aid, body["type"])
            for name, f in (body.get("fields") or {}).items():
                S.set_field(ws, aid, name, f.get("value"), f.get("state", "confirmed"))
            return S.asset_detail(ws, aid)
        raise ApiError(404, "not found")

    def put(self, path: str, body: dict):
        if path == "/api/llm":
            return self.put_llm(body)
        m = re.fullmatch(r"/api/credentials/([\w-]+)", path)
        if m:
            try:
                self.vault.put("", body.get("label", ""), body.get("fields") or {}, cred_id=m[1])
            except VaultError as e:
                raise ApiError(400, str(e)) from None
            return {"credentials": self.vault.list()}
        raise ApiError(404, "not found")

    def delete(self, path: str):
        m = re.fullmatch(r"/api/groups/([\w.:-]+)", path)
        if m:
            try:
                return G.delete_group(self.ws, m[1])
            except G.GroupError as e:
                raise ApiError(400, str(e)) from None
        m = re.fullmatch(r"/api/auth/tokens/([\w-]+)", path)
        if m:
            if self.accounts is None:
                raise ApiError(400, "API tokens exist only in multi-user mode")
            if not self.accounts.delete_token((getattr(self._local, "user", None) or {}).get("id", ""), m[1]):
                raise ApiError(404, "unknown token")
            return {"ok": True}
        m = re.fullmatch(r"/api/cdn-ranges/([\w-]+)(?:/(url|manual|bundled))?", path)
        if m:
            return S.delete_cdn_range(self.ws, m[1], m[2] or "")
        m = re.fullmatch(r"/api/credentials/([\w-]+)", path)
        if m:
            if not self.vault.delete(m[1]):
                raise ApiError(404, "unknown credential")
            return {"credentials": self.vault.list()}
        m = re.fullmatch(r"/api/assets/([\w.:-]+)", path)
        if m:
            return {"ok": True, "deleted": S.delete_assets(self.ws, [m[1]])}
        raise ApiError(404, "not found")

    # ------------------------------------------------------------------------------------------------ actions
    def run_connector(self, kind: str, body: dict):
        c = CN.REGISTRY.get(kind)
        if not c:
            raise ApiError(404, "unknown connector")
        if not c.live:
            raise ApiError(400, f"{c.label} has no live connector: {c.import_hint or 'import an export instead'}")
        cfg = {k: v for k, v in (body.get("config") or {}).items() if isinstance(v, str)}
        cid = body.get("credential_id")
        try:
            if cid:
                cfg.update(self.vault.get_secret(cid))
            elif body.get("secrets"):
                cfg.update({k: str(v) for k, v in body["secrets"].items()})
                if body.get("save_credential"):
                    cid = self.vault.put(kind, body.get("label", c.label), body["secrets"])
        except VaultError as e:
            raise ApiError(400, str(e)) from None
        src = f"src-conn-{kind}"
        if not self.ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
            self.ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "connector", c.label, S.now_iso()))

        def do_fetch(job, st):
            # one run per stored connection at a time (the only serialization kept: a provider API must not be
            # hit twice concurrently with the same key); different connections run in parallel
            with self.connector_lock(cid or f"adhoc:{kind}"):
                st["status"] = "running"
                st["detail"] = f"Fetching {c.label} over read-only API requests"
                try:
                    data = c.fetch(cfg)
                except CN.ConnectorError as e:
                    self.ws.x("UPDATE sources SET last_run=?, last_status='failed', last_detail=? WHERE id=?", (S.now_iso(), str(e)[:300], src))
                    raise
                finally:
                    cfg.clear()
                blob = json.dumps(data, indent=1).encode()
                p = I.propose(self.ws, f"{kind}-{time.strftime('%Y%m%d-%H%M%S')}.json", blob)
                res = I.execute(self.ws, p["id"], "cdn_native")
                n = len(data.get("zones", []))
                self.ws.x("UPDATE sources SET last_run=?, last_status='ok', last_detail=? WHERE id=?", (S.now_iso(), f"{n} zone(s), {data.get('requests', '?')} read-only API request(s)", src))
                out = {"zones": n, "api_requests": data.get("requests"), "result": res["result"], "credential_id": cid}
                tg = (res.get("result") or {}).get("cdn_targets")
                if isinstance(tg, list) and tg:
                    j2 = self.jobs.start_cdn_adopt()
                    if j2:
                        out["job_id"] = j2.id
                        out["note"] = f"Found {len(tg)} host(s) behind the CDN that are not assets yet: open the run to decide."
                return out

        j = self.jobs.start_bg(f"Refresh {c.label}", do_fetch, f"Fetch from {c.label}")
        return {"job_id": j.id}

    def active_scan(self, b: dict):
        if not b.get("confirm_authorized"):
            raise ApiError(400, "active scanning requires you to confirm you are authorised to test these targets")
        by = (b.get("authorized_by") or "").strip()
        if not by:
            raise ApiError(400, "authorized_by (ticket / approver) is required: it is written to the audit log")
        hosts = [h.strip() for h in b.get("hosts") or [] if h.strip()]
        cidrs = [c.strip() for c in b.get("cidrs") or [] if c.strip()]
        ports = [int(p) for p in b.get("ports") or [443]]
        if not hosts and not cidrs:
            raise ApiError(400, "no targets")
        tg = []
        if cidrs:
            tg += [{"cidr": c, "ports": ports, "protocol": b.get("protocol", "auto")} for c in cidrs]
        if hosts:
            tg.append({"hosts": hosts, "ports": ports, "protocol": b.get("protocol", "auto")})
        try:
            sc = scope_from_dict({"run": {"name": "ui-active-scan", "workers": 8, "timeout_seconds": 5, "retries": 1, "rate_limit_per_second": min(int(b.get("rate", 10)), 50)},
                                  "authorization": {"active_scan": True, "authorized_by": by, "allowed_networks": cidrs, "allowed_hosts": hosts, "allowed_ports": ports, "excluded_hosts": b.get("excluded") or []},
                                  "targets": {"network": tg}}, Path(self.ws.dir))
        except ScopeError as e:
            raise ApiError(400, str(e)) from None
        # the scan runs in a background job with per-target progress (it can be minutes for a large set)
        def do_scan(job, st):
            def on_target(host, port):
                st["detail"] = f"{host}:{port} probed"
            sc.progress = on_target
            run = run_scan(sc, str(Path(self.ws.dir) / "audit.jsonl"))
            src = "src-active-scan"
            if not self.ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
                self.ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "scan", "Authorised active scan", S.now_iso()))
            return S.ingest_run(self.ws, run, src, "scan", f"active scan ({by})")
        j = self.jobs.start_bg(f"Authorised active scan ({by})", do_scan, "Probe the targets")
        return {"job_id": j.id}


def make_handler(app: App, port_getter):
    class H(BaseHTTPRequestHandler):
        server_version = "pqc_atlas"
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        # ---- security gates
        def _host_ok(self) -> bool:
            """DNS-rebinding defence: the Host header must be loopback (default) or one the deployer explicitly
            allow-listed via PQC_ATLAS_ALLOWED_HOSTS (comma-separated, for running behind an Ingress/Service).
            A wildcard is never accepted - the hosts must be named."""
            import os
            h = (self.headers.get("Host") or "").rsplit(":", 1)[0] if not (self.headers.get("Host") or "").startswith("[") else "[::1]"
            if h in LOOPBACK:
                return True
            allowed = {x.strip().lower() for x in os.environ.get("PQC_ATLAS_ALLOWED_HOSTS", "").split(",") if x.strip() and "*" not in x}
            return h.lower() in allowed

        def _bearer(self) -> str:
            """Authorization: Bearer <token> (the future MCP and API clients) or the X-Token header."""
            a = self.headers.get("Authorization") or ""
            if a.lower().startswith("bearer "):
                return a[7:].strip()
            return self.headers.get("X-Token", "")

        def _resolve_user(self):
            """-> (user dict, session id, set_cookie) or (None, None, None). Local mode: the printed URL token.
            Multi-user mode: the login session cookie, or a personal API token (Bearer/X-Token header)."""
            c = SimpleCookie(self.headers.get("Cookie") or "")
            if app.accounts is None:                                     # local mode: exactly as before
                tok = c["cs_token"].value if "cs_token" in c else self._bearer()
                if tok and hmac.compare_digest(tok.encode(), app.token.encode()):
                    return {"id": "local", "username": "local", "is_admin": True}, None, None
                return None, None, None
            sid = c["cs_session"].value if "cs_session" in c else ""
            if sid:
                u = app.accounts.session_user(sid)
                if u:
                    return u, sid, None
            tok = self._bearer()
            if tok:
                u = app.accounts.token_user(tok)
                if u:
                    return u, None, None
            return None, None, None

        def _authed(self) -> bool:
            return self._resolve_user()[0] is not None

        def _origin_ok(self) -> bool:
            """CSRF defence for state-changing requests. The Origin must be THIS site: same host:port as the
            Host header the request arrived on (which _host_ok already restricted to loopback or the hosts the
            deployer named), so it works behind an Ingress under a real hostname and still refuses a foreign
            page. Local mode additionally keeps the loopback+port rule."""
            o = self.headers.get("Origin")
            if o is None:
                return self.headers.get("Sec-Fetch-Site", "same-origin") in ("same-origin", "none")
            u = urlparse(o)
            host = (self.headers.get("Host") or "").lower()
            if u.netloc.lower() == host and self._host_ok():
                return True
            return u.hostname in ("127.0.0.1", "localhost", "::1") and (u.port or 80) == port_getter()

        def _send(self, code: int, body: bytes, ctype="application/json", extra: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith(("text/", "application/json")) else ""))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
            if _truthy("PQC_ATLAS_COOKIE_SECURE"):
                self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, obj, extra=None):
            self._send(code, json.dumps(obj, default=str).encode(), "application/json", extra)

        def _sse(self):
            """One Server-Sent-Events stream per open tab: the full state of the recent jobs plus the workspace
            revision, pushed the moment anything changes (batch progress, prompts, status, ingested results).
            Full snapshots (no deltas), so a dropped frame can never lie. `rev` bumps on every write; the live pages
            (Assets, Findings, Coverage, ...) refresh their data in place when it moves."""
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.wfile.write(b"retry: 3000\n\n")                              # reconnect delay for the browser after a dropped stream
            self.wfile.flush()
            last, beat = None, 0
            try:
                checks = 0
                while True:
                    checks += 1
                    if checks % 20 == 0 and self._resolve_user()[0] is None:      # signed out, disabled or token revoked: end the stream
                        return
                    snap = json.dumps({"jobs": app.jobs.recent(), "rev": app.ws.rev}, default=str)
                    if snap != last:
                        self.wfile.write(f"data: {snap}\n\n".encode())      # EventSource delivers this as one message
                        self.wfile.flush()
                        last, beat = snap, 0
                    else:
                        beat += 1
                        if beat >= 10:                                       # ~5s heartbeat: proxies must not time us out
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                            beat = 0
                    time.sleep(0.25)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass                                                        # the tab closed or the server is stopping

        def _handle(self, method: str):
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            # keep-alive: one thread serves SEVERAL requests (possibly of different users behind a proxy), so no
            # per-user binding may survive into the next request
            app._local.ctx = None
            app._local.user = None
            app._local.sid = ""
            app._local.ip = self.client_address[0]
            try:
                if not self._host_ok():
                    return self._json(403, {"error": "bad Host header"})
                path = u.path
                # k8s liveness/readiness probes carry no credentials: answer with a data-free ok. This is
                # deliberately before the auth gate, and says nothing about users, assets or findings.
                if path == "/api/health":
                    return self._json(200, {"ok": True, "mode": "multi" if app.accounts is not None else "local"})
                if path == "/api/ready":
                    # readiness: the data directory answers a query. Data-free, no credentials.
                    try:
                        (app.accounts.list_audit(1) if app.accounts is not None else app.ws.q("SELECT 1"))
                    except Exception:  # noqa: BLE001
                        return self._json(503, {"ok": False})
                    return self._json(200, {"ok": True})
                if path == "/mcp":
                    return self._mcp(method)
                # local mode, FIRST visit: exchange the URL token for a cookie, then drop it from the URL.
                # This must run before static serving - the printed URL is "/" with ?token=..., which is a static path.
                if "token" in qs and method == "GET" and app.accounts is None:
                    if hmac.compare_digest(qs["token"][0].encode(), app.token.encode()):
                        return self._send(302, b"", "text/plain", {"Location": "/", "Set-Cookie": f"cs_token={app.token}; HttpOnly; SameSite=Strict; Path=/"})
                    return self._json(403, {"error": "bad token"})
                # static assets (login page code, styles) carry no data and must load before login
                if method == "GET" and not path.startswith("/api/"):
                    user, sid, _ = self._resolve_user()
                    if app.accounts is not None and user:
                        app.bind(app.ctx_for(user["id"]))
                        app._local.user = user
                    return self._static(path)
                if app.accounts is not None and method == "GET" and path == "/api/auth/state":
                    app._local.user = user_pre = self._resolve_user()[0]
                    return self._json(200, app.auth_state())             # pre-login: which mode / setup needed
                user, sid, _ = self._resolve_user()
                pre_login = (app.accounts is not None and method in ("POST", "PUT", "PATCH", "DELETE")
                             and path in ("/api/auth/login", "/api/auth/bootstrap", "/api/auth/logout"))
                if not user and not pre_login:
                    return self._json(401, {"error": "login required"})
                app._local.ip = self.client_address[0]
                app._local.sid = sid or ""
                if user:                                                # bind this request thread to the user's own ctx
                    app.bind(app.ctx_for(user["id"]))
                    app._local.user = user
                if path == "/api/auth/logout" and method == "POST":     # revoke the session server-side, clear the cookie
                    if sid and app.accounts is not None:
                        app.accounts.close_session(sid)
                    if sid and app.accounts is not None:
                        app.accounts.audit((user or {}).get("username", ""), "logout", ip=self.client_address[0])
                    return self._json(200, {"ok": True}, {"Set-Cookie": _session_cookie("", clear=True)} if app.accounts is not None else None)
                if method == "GET" and path == "/api/events":            # live job updates without polling
                    return self._sse()
                if method != "GET" and not self._origin_ok():
                    return self._json(403, {"error": "cross-origin request refused"})
                n = int(self.headers.get("Content-Length") or 0)
                body = raw = None
                if method in ("POST", "PUT", "PATCH"):
                    ct = (self.headers.get("Content-Type") or "").split(";")[0].strip()
                    if path == "/api/upload":
                        if n > MAX_UPLOAD:
                            return self._json(413, {"error": "file too large"})
                        raw = self.rfile.read(n)
                    else:
                        if ct != "application/json":
                            return self._json(415, {"error": "JSON required"})
                        if n > MAX_JSON:
                            return self._json(413, {"error": "body too large"})
                        try:
                            body = json.loads(self.rfile.read(n) or b"{}")
                        except json.JSONDecodeError:
                            return self._json(400, {"error": "invalid JSON"})
                if method == "GET":
                    r = app.get(path, qs)
                    if isinstance(r, tuple):
                        fn = path.rsplit("/", 1)[-1]
                        body = r[1] if isinstance(r[1], bytes) else r[1].encode()   # exports return str OR bytes (e.g. the rendered PDF)
                        return self._send(200, body, r[0], {"Content-Disposition": f'attachment; filename="{fn}"'} if "report.html" not in fn else {})
                    return self._json(200, r)
                # no global lock: writes serialise at the SQLite transaction level (WAL). Slow work runs in
                # background jobs, so a request thread only ever does short DB work while holding nothing.
                r = {"POST": lambda: app.post(path, body, raw, self.headers), "PUT": lambda: app.put(path, body), "PATCH": lambda: app.patch(path, body), "DELETE": lambda: app.delete(path)}[method]()
                cookie = (r or {}).pop("set_cookie", None) if isinstance(r, dict) else None
                return self._json(200, r, {"Set-Cookie": cookie} if cookie else None)
            except ApiError as e:
                return self._json(e.code, {"error": e.msg})
            except Exception as e:  # noqa: BLE001  never leak a traceback or request content
                return self._json(500, {"error": f"internal error ({type(e).__name__})"})

        def _mcp(self, method: str):
            """MCP over HTTP (JSON-RPC in a POST body, JSON back). Only an API key in the Authorization header opens
            it - never a browser cookie - so a web page can never drive it. The request thread is bound to the key
            owner's own workspace, exactly like the web API."""
            from . import mcp as M
            if method != "POST":
                return self._send(405, b'{"error":"POST JSON-RPC to /mcp"}', "application/json", {"Allow": "POST"})
            tok = self._bearer()
            user = None
            if tok:
                if app.accounts is None:
                    if hmac.compare_digest(tok.encode(), app.token.encode()):
                        user = {"id": "local", "username": "local", "is_admin": True}
                else:
                    user = app.accounts.token_user(tok)
            if not user:
                return self._send(401, b'{"error":"API key required: Authorization: Bearer <key>"}', "application/json", {"WWW-Authenticate": 'Bearer realm="pqc-atlas"'})
            if self.headers.get("Origin") is not None and not self._origin_ok():
                return self._json(403, {"error": "cross-origin request refused"})
            if app.accounts is not None:
                app.bind(app.ctx_for(user["id"]))
            app._local.user = user
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_JSON:
                return self._json(413, {"error": "body too large"})
            try:
                msg = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                return self._json(400, M._err(None, -32700, "parse error"))
            ip = self.client_address[0]
            audit = (lambda actor, act, tgt, det: app.accounts.audit(user["username"], act, tgt, ip, det)) if app.accounts is not None else None
            tools = M.McpTools(app, user["username"], audit)
            out = [r for r in (M.handle(m, tools) for m in msg) if r] if isinstance(msg, list) else M.handle(msg, tools)
            if not out:
                return self._send(202, b"", "application/json")
            return self._json(200, out)

        def _static(self, path: str):
            rel = "index.html" if path in ("/", "") else path.lstrip("/")
            p = (STATIC / rel).resolve()
            if STATIC.resolve() not in p.parents or not p.is_file():
                return self._json(404, {"error": "not found"})
            self._send(200, p.read_bytes(), mimetypes.guess_type(p.name)[0] or "application/octet-stream")

        do_GET = lambda s: s._handle("GET")  # noqa: E731
        do_POST = lambda s: s._handle("POST")  # noqa: E731
        do_PUT = lambda s: s._handle("PUT")  # noqa: E731
        do_PATCH = lambda s: s._handle("PATCH")  # noqa: E731
        do_DELETE = lambda s: s._handle("DELETE")  # noqa: E731
    return H


def _seed_admin_from_env(app: "App") -> str:
    """Unattended first start (Kubernetes): PQC_ATLAS_ADMIN_USER plus PQC_ATLAS_ADMIN_PASSWORD (or
    PQC_ATLAS_ADMIN_PASSWORD_FILE, a mounted Secret) create the first administrator once, only while the hub
    has no users. The password is never printed or logged. -> the username created, else ''."""
    import os
    user = os.environ.get("PQC_ATLAS_ADMIN_USER", "").strip()
    pw = os.environ.get("PQC_ATLAS_ADMIN_PASSWORD", "")
    pwf = os.environ.get("PQC_ATLAS_ADMIN_PASSWORD_FILE", "")
    if pwf and not pw:
        try:
            pw = Path(pwf).read_text().strip()
        except OSError:
            return ""
    if not user or not pw or app.accounts.has_users:
        return ""
    u = app.accounts.create_user(user, pw, is_admin=True)
    app.ctx_for(u["id"])
    app.accounts.audit("system", "user.create", u["username"], "", "first administrator from environment")
    app.bootstrap_token = None
    return u["username"]


def serve(data_dir: str, host: str = "127.0.0.1", port: int = 8765, passphrase: str | None = None, token: str | None = None, open_browser: bool = False, multi_user: bool = False):
    J.BLOCK_PRIVATE_TARGETS = bool(multi_user) and not _truthy("PQC_ATLAS_ALLOW_PRIVATE_TARGETS")
    from .accounts import Accounts
    root = Path(data_dir)
    accounts, user_root, bootstrap = None, None, None
    if multi_user:
        root.mkdir(parents=True, exist_ok=True)
        accounts = Accounts(root / "accounts.db")
        user_root = root / "users"
        user_root.mkdir(exist_ok=True)
        placeholder = root / ".bootstrap-workspace"        # replaced by the real per-user workspace at login
        ws = Workspace(placeholder)
        vault = Vault(ws, passphrase)
        app = App(ws, vault, token or secrets.token_urlsafe(24), accounts=accounts, user_root=user_root, passphrase=passphrase)
        app.bootstrap_token = secrets.token_urlsafe(24)
        seeded = _seed_admin_from_env(app)
        url = f"http://{host}:{port}/?setup={app.bootstrap_token}"
        if seeded:
            print(f"pqc_atlas hub (multi-user): {root}\nUsers: {user_root} (one sealed workspace per user)\n"
                  f"Administrator '{seeded}' created from the environment; log in at /#/login. Ctrl-C to stop.", flush=True)
        elif accounts.has_users:
            print(f"pqc_atlas hub (multi-user): {root}\nUsers: {user_root} (one sealed workspace per user)\nLogin is at /#/login. Ctrl-C to stop.", flush=True)
        else:
            print(f"pqc_atlas hub (multi-user): {root}\nUsers: {user_root} (one sealed workspace per user)\n"
                  f"Create the first administrator: {url}\nThis link works once, then login is at /#/login. Ctrl-C to stop.", flush=True)
        if host not in ("127.0.0.1", "localhost", "::1"):
            print("WARNING: bound to a non-loopback address. Put it behind TLS (there is no built-in TLS).", flush=True)
        if open_browser:
            import webbrowser
            webbrowser.open(url)
        return _serve_loop(app, host, port)
    ws = Workspace(data_dir)
    ws.seed_taxonomy()
    vault = Vault(ws, passphrase)
    app = App(ws, vault, token or secrets.token_urlsafe(24))
    url = f"http://{host}:{port}/?token={app.token}"
    print(f"pqc_atlas workspace: {ws.dir}\nOpen: {url}\nCredential vault: {vault.mode}. Ctrl-C to stop.", flush=True)
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: bound to a non-loopback address. There is no login beyond the URL token and no TLS: put it behind an authenticated reverse proxy.", flush=True)
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    return _serve_loop(app, host, port)


def _serve_loop(app: App, host: str, port: int) -> int:
    srv = ThreadingHTTPServer((host, port), None)
    srv.RequestHandlerClass = make_handler(app, lambda: srv.server_address[1])

    def _stop(signum, frame):
        # k8s sends SIGTERM on pod shutdown: stop accepting, cancel running jobs so their history is
        # recorded honestly, then let the loop exit. In-flight scans are lost (they are threads); finished
        # results are already committed to the database.
        netprobe.SHUTDOWN.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    import signal
    netprobe.SHUTDOWN.clear()
    signal.signal(signal.SIGTERM, _stop)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        netprobe.SHUTDOWN.set()                  # Ctrl-C takes this path too
        for j in list(app.jobs.values()) if hasattr(app, "jobs") else []:
            try:
                j.cancel()
            except Exception:  # noqa: BLE001
                pass
        for j in [j for ctx in app._ctxs.values() for j in ctx.jobs.jobs.values()]:
            try:
                j.cancel()
            except Exception:  # noqa: BLE001
                pass
        for ctx in app._ctxs.values():
            try:
                ctx.ws.close()
            except Exception:  # noqa: BLE001
                pass
        srv.server_close()
    if app.accounts is not None:
        app.accounts.close()
    else:
        app.ws.close()
    return 0
