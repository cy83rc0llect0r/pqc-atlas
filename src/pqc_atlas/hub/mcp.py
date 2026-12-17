"""Model Context Protocol (MCP) server for PQC Atlas.

Two transports, one tool set:
  * HTTP    POST /mcp on the hub, authenticated with a personal API key sent as  Authorization: Bearer <key>
            (create keys in the web UI after login: Settings > Account). Plain JSON responses (no streaming), so
            `npx mcp-remote https://host/mcp --header "Authorization: Bearer <key>"` works.
  * stdio   `pqc-atlas mcp --data <dir>`: newline-delimited JSON-RPC on stdin/stdout, against a local workspace.

Tools (deliberately small, one asset at a time - no bulk):
  * assess_asset            add ONE host and assess it right now (TLS/SSH handshakes only, read-only)
  * get_assessment_status   progress of a run started by assess_asset
  * get_assessment_result   the findings summary plus a ZIP of every report format for that asset

Every asset assessed through MCP lives in its own group ("mcp-<host>"), so the group report IS that asset's report
and nothing else; other assets of the same user are never mixed in. No tool can read another user's data: the
workspace is whatever the authenticated key belongs to.
"""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from . import groups as G
from . import ingest as I
from . import service as SV
from . import jobs as J
from .jobs import _split_host

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_INFO = {"name": "pqc-atlas", "version": "1.1.0"}
MAX_WAIT = 100

TOOLS = [
    {
        "name": "assess_asset",
        "description": ("Add ONE host (or IP) and assess its post-quantum cryptography posture right now. Sends TLS/SSH handshakes only: "
                        "no logins, no application data. You must state who authorised the test. Returns when the run finishes or after "
                        "wait_seconds, whichever comes first; then use get_assessment_status / get_assessment_result."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "One hostname or IP, optionally with a port, e.g. app.example.com or app.example.com:8443. No lists, ranges or wildcards."},
                "ports": {"type": "string", "description": "Optional ports to probe, e.g. 443 or 443,8443. Default 443 (or the port in target)."},
                "authorized_by": {"type": "string", "description": "Ticket id or approver name; written to the audit log."},
                "confirm_authorized": {"type": "boolean", "description": "Must be true: you are authorised to test this target."},
                "wait_seconds": {"type": "integer", "minimum": 0, "maximum": MAX_WAIT, "description": "How long to wait for the result before returning a job id (default 45)."},
            },
            "required": ["target", "authorized_by", "confirm_authorized"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_assessment_status",
        "description": "Status and progress of a run started by assess_asset (running, done, failed, cancelled).",
        "inputSchema": {"type": "object", "properties": {"job_id": {"type": "string"}}, "required": ["job_id"], "additionalProperties": False},
    },
    {
        "name": "get_assessment_result",
        "description": ("The assessment result for one asset previously assessed with assess_asset: a short findings summary plus a ZIP with every report "
                        "format (HTML, Markdown, summary, CSV inventory and coverage, SARIF, CycloneDX CBOM, SIEM events, CMDB CSV, run JSON, and a PDF when the "
                        "server has a browser for it). The ZIP is returned as an embedded resource (base64)."),
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string", "description": "The same host you passed to assess_asset."}},
                        "required": ["target"], "additionalProperties": False},
    },
]


class ToolError(Exception):
    """A failure the caller can act on (shown to the model as an error result, never a stack trace)."""


def _slug(host: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]+", "-", host).strip("-")[:60] or "asset"


def parse_single_target(target: str, ports_arg: str = "") -> tuple[str, list[int]]:
    t = str(target or "").strip()
    if not t or len(t) > 255 or re.search(r"[\s,;]", t.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]):
        raise ToolError("target must be ONE hostname or IP (no lists)")
    if "://" not in t and "/" in t:
        raise ToolError("target must be ONE hostname or IP; ranges (CIDR) are not accepted")
    host, ports = _split_host(t)
    host = host.strip().lower()
    if not host or "*" in host or "/" in host or re.search(r"[\s,;]", host):
        raise ToolError("target must be ONE hostname or IP (no wildcards, ranges or lists)")
    if not re.fullmatch(r"[a-z0-9._:\-\[\]]+", host):
        raise ToolError("target contains characters that are not valid in a hostname")
    extra = []
    for p in re.split(r"[,\s]+", str(ports_arg or "").strip()):
        if p:
            if not p.isdigit() or not 1 <= int(p) <= 65535:
                raise ToolError(f"invalid port '{p}'")
            extra.append(int(p))
    allp = sorted(set(ports) | set(extra)) or [443]
    if len(allp) > 8:
        raise ToolError("at most 8 ports per asset")
    return host, allp


def _group_name(host: str) -> str:
    return "mcp-" + _slug(host)


class McpTools:
    """The tool implementations. `app` supplies the workspace and job table of the CURRENT user (the hub binds the
    request thread to the authenticated user's own context before calling in)."""

    def __init__(self, app, actor: str = "mcp", audit=None):
        self.app, self.actor, self._audit = app, actor, audit

    # -- helpers ------------------------------------------------------------------------------------------
    @property
    def ws(self):
        return self.app.ws

    def _log(self, action: str, target: str, detail: str = ""):
        if self._audit:
            try:
                self._audit(self.actor, action, target, detail)
            except Exception:  # noqa: BLE001  auditing never breaks the tool
                pass

    def _group(self, host: str) -> dict | None:
        try:
            return G.resolve_group(self.ws, _group_name(host))
        except G.GroupError:
            return None

    # -- tools --------------------------------------------------------------------------------------------
    def assess_asset(self, a: dict) -> dict:
        by = str(a.get("authorized_by") or "").strip()
        if not by or a.get("confirm_authorized") is not True:
            raise ToolError("authorisation required: set authorized_by (ticket or approver) and confirm_authorized=true")
        host, ports = parse_single_target(a.get("target"), a.get("ports") or "")
        if J.BLOCK_PRIVATE_TARGETS:
            try:
                J.refuse_private_targets([host], [])
            except ValueError as e:
                raise ToolError(str(e)) from None
        wait = a.get("wait_seconds", 45)
        wait = 45 if wait is None else max(0, min(int(wait), MAX_WAIT))
        gname = _group_name(host)
        g = self._group(host)
        if g and any(j.status in ("running", "waiting_input") and g["id"] in (getattr(j, "req_groups", None) or []) for j in self.app.jobs.jobs.values()):
            raise ToolError(f"an assessment of {host} is already running; use get_assessment_status")
        try:
            r = I.add_manual(self.ws, host, "", {"ports": ",".join(map(str, ports))}, "", "", "", "")
        except ValueError as e:
            raise ToolError(str(e)) from None
        if g is None:
            g = G.create_group(self.ws, gname, "Created by the MCP assess_asset tool: one asset, one report.")
        cur = self.ws.one("SELECT group_id FROM assets WHERE id=?", (r["id"],))
        if cur and cur["group_id"] and cur["group_id"] != g["id"]:
            raise ToolError(f"{host} already belongs to another group in this workspace; assess it from the web UI, or remove it from that group first")
        G.assign_assets(self.ws, [r["id"]], g["id"])
        try:
            job = self.app.jobs.start({"groups": [g["id"]], "ports": ports, "rate": 5,
                                       "auth": {"authorized_by": by, "confirm_authorized": True}})
        except ValueError as e:
            raise ToolError(str(e)) from None
        self._log("mcp.assess", host, f"ports {','.join(map(str, ports))}; authorised by {by[:80]}")
        end = time.monotonic() + wait
        while job.status in ("running", "waiting_input") and time.monotonic() < end:
            if job.status == "waiting_input":          # nothing may wait for a person here
                job.cancel()
                raise ToolError("the run asked for input that an API client cannot give; it was cancelled")
            time.sleep(0.25)
        out = self._job_view(job)
        out.update({"target": host, "ports": ports, "group": g["name"]})
        if job.status == "done":
            out["next"] = "call get_assessment_result with this target"
        elif job.status in ("running",):
            out["next"] = "still running: call get_assessment_status with job_id, then get_assessment_result"
        return out

    def _job_view(self, job) -> dict:
        v = job.view()
        steps = [{"step": s["label"], "status": s["status"], "detail": s["detail"]} for s in v["steps"]]
        d = {"job_id": v["id"], "status": v["status"], "steps": steps}
        if v.get("progress"):
            d["progress"] = v["progress"]
        return d

    def get_assessment_status(self, a: dict) -> dict:
        jid = str(a.get("job_id") or "")
        j = self.app.jobs.get(jid)
        if j:
            return self._job_view(j)
        for h in self.ws.get_setting("job_history", []):            # finished runs and runs interrupted by a restart
            if h.get("id") == jid:
                return {"job_id": jid, "status": h.get("status"), "steps": [{"step": s.get("label"), "status": s.get("status"), "detail": s.get("detail")} for s in h.get("steps", [])]}
        raise ToolError("unknown job_id")

    def get_assessment_result(self, a: dict) -> tuple[dict, bytes, str]:
        host, _ = parse_single_target(a.get("target"))
        g = self._group(host)
        if g is None or G.latest_run_for_group(self.ws, g["id"]) is None:
            raise ToolError(f"{host} has not been assessed yet: call assess_asset first")
        if any(j.status in ("running", "waiting_input") and g["id"] in (getattr(j, "req_groups", None) or []) for j in self.app.jobs.jobs.values()):
            raise ToolError(f"the assessment of {host} is still running: poll get_assessment_status")
        info = G.generate_group_report(self.ws, g["id"])
        d = G.reports_dir(self.ws, g["id"])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for f in info["files"]:
                z.write(d / f, arcname=f"{g['name']}/{f}")
        view = SV.root_cause_view(self.ws, g["id"])
        meta = G.latest_run_for_group(self.ws, g["id"]) or {}
        summary = {
            "target": host, "assessed_at": meta.get("finished") or meta.get("started"),
            "findings_by_priority": view.get("tiers", {}), "coverage": view.get("coverage", {}),
            "top_findings": [{"id": c.get("id"), "tier": c.get("tier"), "title": c.get("title")} for c in view.get("cards", [])[:10]],
            "files": info["files"],
            "note": "No findings does not mean secure: check coverage. A result states what was observed, nothing more.",
        }
        return summary, buf.getvalue(), f"pqc-atlas-{_slug(host)}.zip"


# ---------------------------------------------------------------------------------------------- JSON-RPC
def _ok(i, result):
    return {"jsonrpc": "2.0", "id": i, "result": result}


def _err(i, code, msg):
    return {"jsonrpc": "2.0", "id": i, "error": {"code": code, "message": msg}}


def _text(obj, error=False):
    return {"content": [{"type": "text", "text": obj if isinstance(obj, str) else json.dumps(obj, indent=2, default=str)}], "isError": error}


def handle(msg, tools: McpTools):
    """One JSON-RPC message -> response dict, or None for notifications (and responses to us)."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _err(None, -32600, "invalid request")
    i, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if method is None:                                   # a response from the client: nothing to do
        return None
    if i is None and str(method).startswith("notifications/"):
        return None
    if method == "initialize":
        want = str(params.get("protocolVersion") or "")
        return _ok(i, {"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0], "capabilities": {"tools": {"listChanged": False}},
                       "serverInfo": SERVER_INFO,
                       "instructions": "Assess ONE host at a time with assess_asset (read-only handshakes; you must state who authorised it), then fetch the findings and a ZIP of all report formats with get_assessment_result."})
    if method == "ping":
        return _ok(i, {})
    if method == "tools/list":
        return _ok(i, {"tools": TOOLS})
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in {t["name"] for t in TOOLS}:
            return _err(i, -32602, f"unknown tool '{name}'")
        if not isinstance(args, dict):
            return _err(i, -32602, "arguments must be an object")
        try:
            r = getattr(tools, name)(args)
            if name == "get_assessment_result":
                summary, blob, fname = r
                return _ok(i, {"content": [
                    {"type": "text", "text": json.dumps(summary, indent=2, default=str)},
                    {"type": "resource", "resource": {"uri": f"pqc-atlas://reports/{fname}", "mimeType": "application/zip", "blob": base64.b64encode(blob).decode()}}],
                    "isError": False})
            return _ok(i, _text(r))
        except ToolError as e:
            return _ok(i, _text(str(e), True))
        except G.GroupError as e:
            return _ok(i, _text(str(e), True))
        except Exception as e:  # noqa: BLE001  never leak internals to the client
            return _ok(i, _text(f"internal error ({type(e).__name__})", True))
    return _err(i, -32601, f"method not found: {method}")


def serve_stdio(app, stdin, stdout) -> None:
    """Newline-delimited JSON-RPC, one message per line (the MCP stdio transport). Logs go to stderr, never stdout."""
    tools = McpTools(app, "mcp-stdio")
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            out = _err(None, -32700, "parse error")
        else:
            out = [r for r in (handle(m, tools) for m in msg) if r] if isinstance(msg, list) else handle(msg, tools)
        if out:
            stdout.write(json.dumps(out, default=str) + "\n")
            stdout.flush()
