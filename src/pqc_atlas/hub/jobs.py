"""Assessment jobs: a background run that works through steps (authorised network probes, connector refreshes, origin probes, live Kubernetes) and can
PAUSE to ask the user for something it needs - an API key, an authorisation to probe addresses it just discovered, or a decision about hosts found
behind a CDN. The answer is stored (credentials go to the encrypted vault), the step is retried, and the run continues. Declining marks the step
skipped and the asset stays a reported gap. Prompts carry field specs only, never values; job logs never contain secrets."""
from __future__ import annotations

import ipaddress
import json
import re
import secrets
import shutil
import threading
import time
from pathlib import Path

from ..collectors import netprobe
from ..audit import AuditLog
from ..engine import run_scan
from ..model import now_iso
from ..scope import ScopeError, scope_from_dict
from . import classify as K
from . import connectors as CN
from . import ingest as I
from . import service as S
from . import sshinspect as SSH
from .vault import Vault, VaultError

COV_WORDS = {"assessed": "fully assessed", "partially_assessed": "partly assessed", "not_assessed": "not assessed", "inaccessible": "not reachable", "assessment_failed": "failed", "unknown": "unknown", "excluded": "excluded"}


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def summary_line(r: dict) -> str:
    """'2 assets, 32 findings. 1 fully assessed, 1 not reachable.' instead of a raw dictionary."""
    cov = ", ".join(f"{n} {COV_WORDS.get(k, k.replace('_', ' '))}" for k, n in sorted((r.get("coverage") or {}).items(), key=lambda kv: -kv[1]))
    return f"{plural(r.get('assets', 0), 'asset')}, {plural(r.get('findings', 0), 'finding')}." + (f" {cov[0].upper() + cov[1:]}." if cov else "")


SCANNABLE = S.SCANNABLE_TYPES
PROMPT_TIMEOUT = 24 * 3600
SCAN_BATCH_HOSTS = 200        # hosts per ingested scan batch: on a huge assessment, results land after each batch, not after the whole run
DECLARE_BATCH = 500           # pasted assets per ingested batch of a bulk add
PARALLEL_BATCHES = 3          # batches scanned at once; each gets rate/PARALLEL so the CONFIRMED request rate is never exceeded
THROTTLE_BACKOFFS = (5, 10, 15)   # seconds to wait before the next wave when the targets look rate-limited (5s, 10s, 15s)


def _batches(groups: list, size: int | None = None):
    """Yield scan-group batches of at most `size` hosts. A host's own ports and SNI names always stay together, so a
    batch is exactly equivalent to a smaller scan of the same targets."""
    size = size or SCAN_BATCH_HOSTS
    flat = [{"host": h, "ports": g["ports"], "sni": (g.get("sni") or {}).get(h) or []} for g in groups for h in g["hosts"]]
    for i in range(0, len(flat), size):
        by_ports: dict = {}
        for x in flat[i:i + size]:
            by_ports.setdefault(tuple(x["ports"]), []).append(x)
        yield [{"hosts": [x["host"] for x in xs], "ports": list(ps), "sni": {x["host"]: x["sni"] for x in xs if x["sni"]}} for ps, xs in by_ports.items()]


def _split_host(n: str) -> tuple[str, list[int]]:
    """An asset name -> (host, [explicit ports]). Understands 'origin:' prefixes, 'scheme://', paths, 'host:port',
    'host:443,8443' and '[IPv6]:port'; a bare IPv6 address stays whole."""
    n = n.strip()
    if n.lower().startswith("origin:"):
        n = n[7:]
    if "://" in n:
        n = n.split("://", 1)[1]
    n = n.split("/", 1)[0]
    b = re.fullmatch(r"\[([0-9a-f:]+)\](?::(\d{1,5}))?", n, re.I)
    if b:
        return b[1], [int(b[2])] if b[2] else []
    if n.count(":") == 1:
        h, p = n.split(":", 1)
        if re.fullmatch(r"\d{1,5}(?:,\d{1,5})*", p):
            return h, [int(x) for x in p.split(",")]
    return n, []


def scan_targets(items: list[dict], default_ports: list | None = None) -> dict:
    """assets -> {hosts, cidrs, ports, groups, sni}. groups = [{hosts, ports, sni}] so each host is probed on its own
    ports and never re-added per port; sni maps a host to the hostnames that share it (each is sent as SNI, because
    without the right SNI a server may serve a default certificate). A host with ports of its own is probed on exactly
    those (an explicit port is never widened with 443). A host with none uses default_ports (what the user typed in the
    dialog), else 443. Wildcards are never expanded (they only authorise)."""
    hosts, cidrs, ports, per, sni = [], [], set(), {}, {}
    for a in items:
        n = (a.get("name") or "").strip()
        own = K.parse_ports(a.get("ports") or "")
        if a.get("type") == "ip_range":
            cidrs.append(n)
            ports.update(own)
            continue
        host, explicit = _split_host(n)
        own = sorted(set(own) | set(explicit))
        if host and not host.startswith("*."):
            hosts.append(host)
            per.setdefault(host, set()).update(own)
            ports.update(own)
            aliases = [x.strip() for x in re.split(r"[,\s]+", str(a.get("aliases") or "")) if x.strip()]
            if aliases:
                try:
                    ipaddress.ip_address(host.strip("[]"))
                    names = aliases                        # an IP has no name of its own: the aliases are the SNI names
                except ValueError:
                    names = [host] + aliases              # a hostname asset is itself the first SNI name
                lst = sni.setdefault(host, [])
                for nm in names:
                    if nm not in lst:
                        lst.append(nm)
    groups: dict = {}
    for h, ps in per.items():
        groups.setdefault(tuple(sorted(ps or set(default_ports or [443]))), []).append(h)
    gs = []
    for k, v in sorted(groups.items()):
        g = {"hosts": sorted(v), "ports": list(k)}
        s = {h: sni[h] for h in sorted(v) if h in sni}
        if s:
            g["sni"] = s
        gs.append(g)
    return {"hosts": sorted(set(hosts)), "cidrs": sorted(set(cidrs)), "ports": sorted(ports), "groups": gs}


def _private_targets(hosts: list, cidrs: list) -> list[str]:
    """Private addresses among the scan targets (they are normal targets here: through a VPN they route like public ones)."""
    out = []
    for h in hosts:
        try:
            ip = ipaddress.ip_address(str(h).strip("[]"))
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                out.append(str(h))
        except ValueError:
            continue
    for c in cidrs:
        try:
            net = ipaddress.ip_network(str(c), strict=False)
            if net.is_private:
                out.append(str(c))
        except ValueError:
            continue
    return out


# A hub that serves several users must not let one of them probe the machines it runs on or the cluster around it
# (loopback, link-local such as cloud metadata addresses, private ranges). serve() turns this on in multi-user mode;
# the operator can allow private targets with PQC_ATLAS_ALLOW_PRIVATE_TARGETS=1 (for example when the hub sits in the
# network that should be assessed). Single-user local mode is unaffected.
BLOCK_PRIVATE_TARGETS = False


def _non_public(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified


def refuse_private_targets(hosts: list, cidrs: list) -> None:
    """Raise ValueError naming the first target that is, or resolves to, a non-public address."""
    import socket
    for c in cidrs:
        try:
            net = ipaddress.ip_network(str(c), strict=False)
        except ValueError:
            continue
        if net.is_private or net.is_loopback or net.is_link_local or net.is_reserved:
            raise ValueError(f"{c} is a private or internal range: this hub does not probe those (the operator can allow it)")
    for h in hosts:
        name = str(h).strip("[]")
        addrs = [name]
        try:
            ipaddress.ip_address(name)
        except ValueError:
            try:
                addrs = [i[4][0] for i in socket.getaddrinfo(name, None)]
            except OSError:
                addrs = []                                  # does not resolve: the probe will report it as unreachable
        for a in addrs:
            if _non_public(a):
                raise ValueError(f"{h} is, or resolves to, a private or internal address: this hub does not probe those (the operator can allow it)")


def active_scan(ws, authorized_by: str, hosts: list, cidrs: list, ports: list, rate: int = 10, excluded: list | None = None, label: str = "", groups: list | None = None, on_target=None, group: dict | None = None) -> dict:
    if BLOCK_PRIVATE_TARGETS:
        refuse_private_targets(hosts + [h for g in (groups or []) for h in g["hosts"]], cidrs)
    tg = []
    proto = "auto"
    tg += [{"cidr": c, "ports": ports, "protocol": proto} for c in cidrs]
    if groups:
        tg += [{"hosts": g["hosts"], "ports": g["ports"], "protocol": proto, **({"sni": g["sni"]} if g.get("sni") else {})} for g in groups]
        ports = sorted({*ports, *(p for g in groups for p in g["ports"])})
    elif hosts:
        tg.append({"hosts": hosts, "ports": ports, "protocol": proto})
    priv = _private_targets(hosts, cidrs)
    if priv:                                             # the user confirmed private targets: that confirmation belongs in the audit log
        AuditLog(Path(ws.dir) / "audit.jsonl").log("private_targets_confirmed", targets=priv[:50], authorized_by=authorized_by,
                                                  note="private addresses were offered and explicitly confirmed by the user; probing them needs a route from this machine (for example over a VPN)")
    snaps = S.cdn_ranges_for_scan(ws)                     # stored CDN range snapshots: reference data for attribution, never scan targets
    sc = scope_from_dict({"run": {"name": "active-scan", "workers": 8, "timeout_seconds": 5, "retries": 1, "rate_limit_per_second": max(1, min(int(rate), 50))},
                          "authorization": {"active_scan": True, "authorized_by": authorized_by, "allowed_networks": cidrs, "allowed_hosts": hosts, "allowed_ports": ports, "excluded_hosts": excluded or []},
                          "targets": {"network": tg}, **({"cdn_ranges": snaps} if snaps else {})}, Path(ws.dir))
    sc.progress = on_target                              # per-endpoint live progress (called from the probe, also on failure)
    run = run_scan(sc, str(Path(ws.dir) / "audit.jsonl"))
    if netprobe.SHUTDOWN.is_set():                       # cut short: storing it would report unprobed targets as observed
        raise Cancelled()
    if group:
        # per-group run: the scope records the group snapshot and the EXACT asset ids this run
        # covers, so reports render from the snapshot and can state membership changes honestly
        from . import groups as G
        run.scope["groups"] = [{"id": group["id"], "name": group["name"]}]
        run.scope["group_asset_ids"] = G.group_asset_ids(ws, group["id"])
        run.scope_name = f"group:{group['name']}"
    src = "src-active-scan"
    if not ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
        ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "scan", "Authorised active scan", now_iso()))
    return S.ingest_run(ws, run, src, "scan", label or f"active scan ({authorized_by})")


class Cancelled(Exception):
    pass


class Job:
    def __init__(self, title: str):
        self.id = "job-" + secrets.token_hex(5)
        self.title, self.status, self.steps, self.log = title, "running", [], []
        self.prompt = None
        self.report = None
        self.progress = None          # {"done": n, "total": m, "unit": "targets|assets", "findings": k} while a long step runs
        self.created, self.finished = now_iso(), None
        self._ev, self._answer, self._cancel = threading.Event(), None, False

    def view(self) -> dict:
        return {"id": self.id, "title": self.title, "status": self.status, "steps": self.steps, "prompt": self.prompt, "log": self.log[-40:],
                "created": self.created, "finished": self.finished, "report": self.report, "progress": self.progress, "result": getattr(self, "result", None)}

    def note(self, msg: str):
        self.log.append(f"{time.strftime('%H:%M:%S')} {msg}")

    def step(self, label: str) -> dict:
        if self._cancel:
            raise Cancelled()
        s = {"label": label, "status": "pending", "detail": ""}
        self.steps.append(s)
        return s

    def throw_if_cancelled(self):
        """Long loops call this between units of work (scan batches, add batches) so a big run stops between them,
        not only between steps; partial results ingested so far are kept."""
        if self._cancel:
            raise Cancelled()

    def ask(self, prompt: dict):
        """Block until the user answers. Returns the answer dict, or None when skipped."""
        prompt["id"] = "p-" + secrets.token_hex(4)
        self.prompt, self._answer = prompt, None
        self._ev.clear()
        self.status = "waiting_input"
        got = self._ev.wait(PROMPT_TIMEOUT)
        if self._cancel:
            raise Cancelled()
        self.prompt = None
        self.status = "running"
        if not got or not self._answer or self._answer.get("skip"):
            return None
        return self._answer

    def answer(self, prompt_id: str, ans: dict) -> bool:
        if not self.prompt or self.prompt["id"] != prompt_id:
            return False
        self._answer = ans
        self.status = "running"
        self._ev.set()
        return True

    def cancel(self):
        self._cancel = True
        self._ev.set()


class _Registry(dict):
    """The live job table. Registering a job also records it as 'in flight' in the workspace, so a hub restart
    (a pod rescheduled, a deploy) can say honestly that the run was interrupted instead of silently forgetting it."""

    def __init__(self, owner):
        super().__init__()
        self._owner = owner

    def __setitem__(self, key, job):
        super().__setitem__(key, job)
        self._owner._inflight_add(job)


class Jobs:
    def __init__(self, ws, vault: Vault):
        self.ws, self.vault = ws, vault
        self._inflight_lock = threading.Lock()
        self.jobs = _Registry(self)
        self.bind_thread = None        # set by the server: makes a worker thread resolve app.ws/app.vault to THIS user's context
        self._recover_interrupted()

    def _inflight_add(self, job):
        try:
            with self._inflight_lock:
                cur = [x for x in self.ws.get_setting("job_inflight", []) if x.get("id") != job.id]
                cur.append({"id": job.id, "title": job.title, "created": job.created})
                self.ws.set_setting("job_inflight", cur[-50:])
        except Exception:  # noqa: BLE001  bookkeeping must never break a run
            pass

    def _inflight_done(self, job_id: str):
        try:
            with self._inflight_lock:
                self.ws.set_setting("job_inflight", [x for x in self.ws.get_setting("job_inflight", []) if x.get("id") != job_id])
        except Exception:  # noqa: BLE001
            pass

    def _recover_interrupted(self):
        """Runs that were in flight when the hub stopped are recorded as interrupted (visible under Activity), never lost.
        Their results up to the last committed batch are already in the workspace."""
        try:
            left = list(self.ws.get_setting("job_inflight", []))
            if not left:
                return
            h = list(self.ws.get_setting("job_history", []))
            for x in left:
                h.append({"id": x["id"], "status": "interrupted", "created": x.get("created"), "finished": now_iso(),
                          "steps": [{"label": x.get("title") or "Run", "status": "failed", "detail": "The hub restarted while this run was in progress. Results already ingested are kept; start the run again to finish it."}],
                          "log": [], "report": None})
            self.ws.set_setting("job_history", h[-60:])
            self.ws.set_setting("job_inflight", [])
        except Exception:  # noqa: BLE001
            pass

    def get(self, jid: str) -> Job | None:
        return self.jobs.get(jid)

    def recent(self) -> list[dict]:
        """Every active run (however many, however old) plus the newest finished ones: an active run can never fall
        off the list because newer short runs pushed it out."""
        every = sorted(self.jobs.values(), key=lambda j: j.created, reverse=True)
        active = [j for j in every if j.status in ("running", "waiting_input")]
        done = [j for j in every if j.status not in ("running", "waiting_input")][:15]
        return [j.view() for j in sorted(active + done, key=lambda j: j.created, reverse=True)]

    def _remember(self, job: Job):
        """Keep a short, secret-free record of finished runs so a failure can still be found after leaving the page or restarting."""
        try:
            h = list(self.ws.get_setting("job_history", []))
            h.append({"id": job.id, "status": job.status, "created": job.created, "finished": job.finished, "steps": job.steps, "log": job.log[-30:], "report": job.report})
            self.ws.set_setting("job_history", h[-60:])
            self._inflight_done(job.id)
            fin = [j for j in self.jobs.values() if j.status not in ("running", "waiting_input")]
            for old in sorted(fin, key=lambda j: j.created)[:-100]:           # finished runs stay in memory only for the newest 100 (history keeps the rest)
                self.jobs.pop(old.id, None)
        except Exception:  # noqa: BLE001
            pass

    def start(self, req: dict) -> Job:
        # group-scoped assessment: the user ticks groups (never a default); each group runs as its
        # own per-group run (own run id/timing/results) started from this one action, with per-group
        # progress. Only the selected groups' assets are probed; other groups' assets are untouched.
        group_names = req.get("groups") or []
        if group_names:
            return self._start_groups(req, group_names)
        ids = req.get("asset_ids") or []
        items = [S.asset_detail_min(self.ws, i) for i in ids] if ids else []
        net = [a for a in items if a and a["type"] in SCANNABLE]
        # when every selected asset belongs to ONE group, the run is stamped with that group, so
        # the Groups page and per-group reports see it (the user's select-a-group's-assets workflow)
        sel_group = None
        if net:
            gids = {r["group_id"] for r in self.ws.q(
                f"SELECT group_id FROM assets WHERE id IN ({','.join('?' * len(net))})", [a["id"] for a in net])}
            if len(gids) == 1 and next(iter(gids)):
                from . import groups as _G
                try:
                    sel_group = _G.get_group(self.ws, next(iter(gids)))
                except _G.GroupError:
                    sel_group = None
        conns = [(c, None) for c in (req.get("connectors") or []) if c in CN.REGISTRY]
        for cid in req.get("credential_ids") or []:                       # a specific stored connection (e.g. one of several clusters)
            r = self.ws.one("SELECT kind FROM credentials WHERE id=?", (cid,))
            if r and r["kind"] in CN.REGISTRY:
                conns.append((r["kind"], cid))
        if not net and not conns:
            raise ValueError("Nothing to assess: select assets that can be probed, or choose a connection to refresh")
        job = Job("Assessment")
        self.jobs[job.id] = job
        threading.Thread(target=self._run, args=(job, req, net, conns, sel_group), daemon=True).start()
        return job

    def _start_groups(self, req: dict, group_names: list) -> Job:
        """One job, one step per group; each step probes ONLY that group's assets and ingests its
        own run stamped with the group (scope snapshot + group ids). A failed group does not cancel
        the others. A second assessment of a group that is already running is rejected."""
        from . import groups as G
        resolved = []
        for name in group_names:
            g = G.resolve_group(self.ws, str(name))
            running = [j for j in self.jobs.values() if j.status == "running" and g["id"] in (j.req_groups or [])]
            if running:
                raise ValueError(f"an assessment of group '{g['name']}' is already running; wait for it to finish or cancel it")
            resolved.append(g)
        if not resolved:
            raise ValueError("no groups selected: tick at least one group (including 'Ungrouped')")
        job = Job("Group assessment")
        job.req_groups = [g["id"] for g in resolved]
        self.jobs[job.id] = job
        threading.Thread(target=self._run_groups, args=(job, req, resolved), daemon=True).start()
        return job

    def _run_groups(self, job: Job, req: dict, groups: list):
        from . import groups as G
        try:
            for g in groups:
                st = job.step(f"Assess group '{g['name']}' ({g['asset_count']} asset(s))")
                try:
                    ids = G.group_asset_ids(self.ws, g["id"])
                    items = [S.asset_detail_min(self.ws, i) for i in ids]
                    net = [a for a in items if a and a["type"] in SCANNABLE]
                    if not net:
                        st["status"], st["detail"] = "skipped", "this group has no probeable assets"
                        continue
                    self._group_scan(job, st, req, g, net)
                    st["status"], st["detail"] = "done", f"{len(net)} asset(s) assessed"
                except Cancelled:
                    raise
                except Exception as e:  # noqa: BLE001  one failed group never cancels the others
                    st["status"], st["detail"] = "failed", str(e)[:400]
            job.status = "done"
            job.note("Finished. Anything marked skipped or failed remains a gap in Coverage.")
        except Cancelled:
            job.status = "cancelled"
            for st in job.steps:
                if st["status"] in ("pending", "running"):
                    st["status"], st["detail"] = "cancelled", st["detail"] or "Stopped by you"
        except Exception as e:  # noqa: BLE001
            job.status = "failed"
            job.note(f"Unexpected error: {type(e).__name__}")
        finally:
            job.finished = now_iso()
            job.prompt = None
            job.progress = None
            self._remember(job)

    def _group_scan(self, job: Job, st: dict, req: dict, g: dict, net: list):
        """Probe ONLY this group's assets and ingest a per-group run stamped with the group scope
        (group id+name snapshot and the exact asset ids covered)."""
        from . import groups as G
        st["status"] = "running"
        t = scan_targets(net, [int(p) for p in (req.get("ports") or [])])
        by = self._authorize(job, f"This sends TLS/SSH handshakes to the {g['name']} group's targets (no logins, no application data).",
                             req.get("auth") or {k: req.get(k) for k in ("authorized_by", "confirm_authorized")}, t)
        if not by:
            st["status"], st["detail"] = "skipped", "Not authorised: this group stays not assessed"
            return
        cidr_ports = sorted(set(t["ports"])) or ([443] if t["cidrs"] else [])
        # reuse the batch machinery with a group-stamping ingest hook
        self._scan_batches(job, st, by, t["groups"], t["cidrs"], cidr_ports, int(req.get("rate") or 10), req.get("excluded"),
                            f"group {g['name']}", group=g)

    def start_bulk_add(self, items: list, group: str = "", lookup: dict | None = None) -> Job:
        """A pasted list (of any size) becomes a background run: assets land in batches with live progress, instead of
        one long request with nothing updating - even for a handful of hosts the progress is visible."""
        job = Job(f"Add {plural(len(items), 'asset')}")
        self.jobs[job.id] = job
        threading.Thread(target=self._bulk_add, args=(job, items, group, lookup), daemon=True).start()
        return job

    def start_bg(self, title: str, fn, label: str = "") -> Job:
        """Generic background run for slow work (network lookups, downloads, report writing): the HTTP request
        returns immediately with the job id, and the run appears in the top bar with live status. `fn(job)` may
        use job.step()/job.progress; its return value is stored on the job as `job.result` for the caller's
        follow-up (the UI reads it from the run page or via /api/jobs when finished)."""
        job = Job(title)
        job.result = None
        self.jobs[job.id] = job

        def runner():
            if self.bind_thread:
                self.bind_thread()
            try:
                st = job.step(label or title)
                st["status"] = "running"
                job.result = fn(job, st)
                st["status"] = "done"
                if not st["detail"]:
                    st["detail"] = "Done"
                job.status = "done"
                job.note("Finished.")
            except Cancelled:
                job.status = "cancelled"
                for s in job.steps:
                    if s["status"] in ("pending", "running"):
                        s["status"], s["detail"] = "cancelled", s["detail"] or "Stopped by you"
            except Exception as e:  # noqa: BLE001
                job.status = "failed"
                job.note(f"Unexpected error: {type(e).__name__}")
                for s in job.steps:
                    if s["status"] in ("pending", "running"):
                        s["status"], s["detail"] = "failed", f"failed: {e}"
            finally:
                job.progress = None
                job.finished = now_iso()
                job.prompt = None
                self._remember(job)

        threading.Thread(target=runner, daemon=True).start()
        return job

    def _bulk_add(self, job: Job, items: list, group: str = "", lookup: dict | None = None):
        st = None
        try:
            if lookup:                               # subdomain expansion runs HERE, on the server: closing the tab or leaving the page cannot lose it
                ls = job.step("Look up subdomains")
                ls["status"] = "running"
                found: list = []
                for d in lookup["domains"]:
                    job.throw_if_cancelled()
                    ls["detail"] = f"Looking up {d} in public certificate logs"
                    try:
                        names = lookup["find"](d)
                    except Exception as e:  # noqa: BLE001  a failed lookup never blocks adding the names that were typed
                        job.note(f"lookup failed for {d}: {e}")
                        names = []
                    job.note(f"{d}: {len(names)} subdomain{'' if len(names) == 1 else 's'} found")
                    found.extend(names)
                ports = lookup.get("ports") or ""
                text = "\n".join(f"{n}:{ports}" if ports and not re.search(r":\d", n) else n for n in sorted(set(found)))
                have = {i.get("name") for i in items}
                items = items + [i for i in I.items_from_hostlist(text) if i.get("name") not in have]
                ls["status"], ls["detail"] = "done", f"{plural(len(set(found)), 'subdomain')} found"
            st = job.step(f"Add {plural(len(items), 'asset')}")
            st["status"] = "running"
            src = "src-manual"
            if not self.ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
                self.ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "manual", "Manual entry", now_iso()))
            total, new, known = len(items), 0, 0
            size = max(1, min(DECLARE_BATCH, -(-total // 20)))         # ~20 progress steps however big the list is
            from . import groups as _G
            if group:                                # a group typed in the Add form that does not exist yet is created, not silently ignored
                try:
                    _G.resolve_group(self.ws, group)
                except _G.GroupError:
                    try:
                        _G.create_group(self.ws, group)
                        job.note(f"group '{group}' created")
                    except _G.GroupError as e:
                        job.note(f"group not created: {e}")
            for i in range(0, total, size):
                job.throw_if_cancelled()
                r = I._declare(self.ws, items[i:i + size], src, "pasted list")
                new += r["declared"]
                if group:
                    try:
                        _G.assign_assets(self.ws, r["ids"], group)
                    except _G.GroupError as e:
                        job.note(f"group not applied: {e}")
                known += r["already_known"]
                done = min(i + size, total)
                job.progress = {"done": done, "total": total, "unit": "assets"}
                st["detail"] = f"{done} of {total} added ({new} new, {known} already known)"
            job.progress = None
            st["status"], st["detail"] = "done", f"{plural(new, 'asset')} added ({known} already known)"
            job.status = "done"
            job.note("Finished. Added assets stay not assessed until you assess them.")
        except Cancelled:
            job.status = "cancelled"
            for s in job.steps:
                if s["status"] in ("pending", "running"):
                    s["status"], s["detail"] = "cancelled", s["detail"] or "Stopped by you"
        except Exception as e:  # noqa: BLE001
            job.status = "failed"
            job.note(f"Unexpected error: {type(e).__name__}")
        finally:
            job.progress = None
            job.finished = now_iso()
            job.prompt = None
            self._remember(job)

    # ---------------------------------------------------------------------------------------------- steps
    def _run(self, job: Job, req: dict, net: list, conns: list, sel_group: dict | None = None):
        try:
            if net:
                self._network(job, net, req, sel_group)
                if req.get("ssh"):
                    self._ssh(job, net, req)
            for kind, cid in conns:
                self._connector(job, kind, cid)
            if req.get("llm_report"):                                  # chosen per run in the Assess dialog
                from . import llm as LLM
                st = job.step("Write the plain-language report")
                try:
                    st["status"] = "running"
                    names = [a["name"] for a in net]
                    scope = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "") if names else "all assets"
                    job.report = LLM.generate(self.ws, self.vault, [a["id"] for a in net] or None, scope)
                    st["status"], st["detail"] = "done", "Shown below and kept under Reports"
                except Exception as e:  # noqa: BLE001
                    st["status"], st["detail"] = "failed", str(e)[:400]
            job.status = "done"
            job.note("Finished. Anything marked skipped or failed remains a gap in Coverage.")
        except Cancelled:
            job.status = "cancelled"
            for s in job.steps:                                  # nothing may stay "pending" or "running" after a cancel
                if s["status"] in ("pending", "running"):
                    s["status"], s["detail"] = "cancelled", s["detail"] or "Stopped by you"
        except Exception as e:  # noqa: BLE001
            job.status = "failed"
            job.note(f"Unexpected error: {type(e).__name__}")
        finally:
            job.finished = now_iso()
            job.prompt = None
            job.progress = None
            self._remember(job)

    def _authorize(self, job: Job, why: str, req_auth: dict | None, targets: dict) -> str | None:
        if req_auth and req_auth.get("authorized_by") and req_auth.get("confirm_authorized"):
            return req_auth["authorized_by"].strip()
        listing = ", ".join((targets["hosts"] + targets["cidrs"])[:12]) + (" ..." if len(targets["hosts"]) + len(targets["cidrs"]) > 12 else "")
        a = job.ask({"type": "authorize", "title": "Authorisation needed", "why": why, "targets": listing,
                     "fields": [{"name": "authorized_by", "label": "Authorisation reference", "secret": False, "required": True, "help": "Ticket ID or approver name. It is written to the audit log."}],
                     "confirm_label": "I confirm I am authorised to test these targets", "can_skip": True})
        if not a or not a.get("confirm") or not (a.get("values") or {}).get("authorized_by", "").strip():
            return None
        return a["values"]["authorized_by"].strip()

    def _network(self, job: Job, net: list, req: dict, group: dict | None = None):
        st = job.step(f"Probe {plural(len(net), 'asset')} over the network")
        extra = [int(p) for p in (req.get("ports") or [])]
        t = scan_targets(net, extra)
        if not t["hosts"] and not t["cidrs"]:
            st["status"], st["detail"] = "skipped", "Selected assets have no probeable address (wildcards are never expanded)"
            return
        by = self._authorize(job, "This sends TLS/SSH handshakes to the targets below (no logins, no application data).", req.get("auth") or {k: req.get(k) for k in ("authorized_by", "confirm_authorized")}, t)
        if not by:
            st["status"], st["detail"] = "skipped", "Not authorised: these assets stay not assessed"
            return
        cidr_ports = sorted(set(t["ports"]) | set(extra)) or ([443] if t["cidrs"] else [])
        self._scan_batches(job, st, by, t["groups"], t["cidrs"], cidr_ports, int(req.get("rate") or 10), req.get("excluded"), "assessment", group=group)

    def _scan_batches(self, job: Job, st: dict, by: str, groups: list, cidrs: list, cidr_ports: list, rate: int, excluded, label: str, group: dict | None = None):
        """Run the authorised scan in batches and ingest each batch as it finishes, so findings and coverage update
        after every batch, and Cancel stops between batches keeping what was already ingested. The batch size adapts
        so even a 2-target scan shows per-target progress, while a 90000-target run stays bounded. Each batch's
        allow-list contains only that batch's targets: never wider than what was authorised.

        LIVE progress: the probe calls back after EVERY endpoint (reached or not), so job.progress moves per target
        (1, 2, 3, ...) instead of per batch - the SSE stream then pushes each move within a fraction of a second.

        Batches run in parallel (Settings: 'batches at once', max 10) because with a 5s connect timeout the wall clock
        is latency-bound, not rate-bound. Each parallel run gets rate/parallel requests per second, so the CONFIRMED
        aggregate rate is never exceeded: parallelism overlaps the waiting, it does not go faster per request. When
        the targets are reachable the run is rate-bound instead (each target needs ~20-30 handshakes), and threads
        cannot help - raising the authorised rate (Assess dialog) is what speeds that up.
        A raw TLS probe cannot read '429', but a rate-limited target shows up as most of a batch unreachable: after
        that, wait 5/10/15s before the next wave (Settings: retries), and if it keeps happening fall back to one batch
        at a time - slower, but it stops hammering a target that is asking us to slow down."""
        from concurrent.futures import ThreadPoolExecutor, as_completed

        # the progress unit is the endpoint (host x port); a range counts as one unit (its size is known only inside the probe)
        total = sum(len(g["hosts"]) * len(g["ports"]) for g in groups) + len(cidrs)
        unit_groups = list(_batches(groups, max(1, min(SCAN_BATCH_HOSTS, -(-total // 20))))) if groups else []
        plock = threading.Lock()
        pstate = {"done": 0, "findings": 0}

        def bump(findings_delta=0):
            with plock:
                pstate["done"] += 1
                if findings_delta:
                    pstate["findings"] += findings_delta
                d, f = pstate["done"], pstate["findings"]
            job.progress = {"done": d, "total": total, "unit": "targets", "findings": f}
            st["detail"] = f"{d} of {total} targets probed ({d * 100 // max(1, total)}%), {f} finding(s) so far"

        def on_target(host, port):
            bump()                                          # called by the probe as each endpoint completes

        st["status"] = "running"
        if len(unit_groups) <= 1 and len(cidrs) <= 1:                  # one batch total: one run, one ingest (as before)
            try:
                r = active_scan(self.ws, by, [h for g in groups for h in g["hosts"]], cidrs, cidr_ports or [443], rate, excluded, label, groups, on_target=on_target, group=group)
                st["status"], st["detail"] = "done", summary_line(r)
            except (ScopeError, ValueError) as e:
                st["status"], st["detail"] = "failed", str(e)
            finally:
                job.progress = None
            return

        parallel = max(1, min(int(self.ws.get_setting("scan_parallel", PARALLEL_BATCHES) or PARALLEL_BATCHES), 10, len(unit_groups) + len(cidrs)))
        retries = max(1, min(int(self.ws.get_setting("scan_retries", 3) or 3), 5))
        backoffs = list(THROTTLE_BACKOFFS)
        rate_each = max(1, rate // parallel)                          # aggregate stays at (or under) the confirmed rate
        errors = 0
        err_first = ""
        throttled = 0

        def one_batch(gs):
            return active_scan(self.ws, by, [h for g in gs for h in g["hosts"]], [], [], rate_each, excluded, label, gs, on_target=on_target, group=group)

        def one_cidr(c):
            return active_scan(self.ws, by, [], [c], cidr_ports or [443], rate_each, excluded, label, group=group)

        units = [(one_batch, gs, sum(len(g["hosts"]) * len(g["ports"]) for g in gs), False) for gs in unit_groups] + [(one_cidr, c, 1, True) for c in cidrs]
        confirmed = 0                                              # units accounted for by COMPLETED batches (a range = 1)
        i = 0
        while i < len(units):
            job.throw_if_cancelled()
            wave = units[i:i + parallel]
            i += len(wave)
            ex = ThreadPoolExecutor(max_workers=len(wave))
            wave_bad = 0
            try:
                futs = {ex.submit(fn, arg): (size, is_cidr) for fn, arg, size, is_cidr in wave}
                for f in as_completed(futs):
                    n, is_cidr = futs[f]
                    confirmed += n
                    try:
                        r = f.result()
                        nf = r.get("findings", 0)
                        with plock:
                            pstate["findings"] += nf
                            pstate["done"] = max(pstate["done"], confirmed)   # callbacks may lag; a completed batch is truth
                            d, f_now = pstate["done"], pstate["findings"]
                        job.progress = {"done": d, "total": total, "unit": "targets", "findings": f_now}
                        st["detail"] = f"{d} of {total} targets probed ({d * 100 // max(1, total)}%), {f_now} finding(s) so far"
                        unreachable = sum((r.get("coverage") or {}).get(k, 0) for k in ("inaccessible", "assessment_failed"))
                        if n and unreachable * 2 >= n:
                            wave_bad += 1
                    except (ScopeError, ValueError) as e:              # one bad batch does not sink the rest
                        errors += 1
                        err_first = err_first or str(e)
                        job.note(f"a batch of {n} target(s) failed: {e}")
            finally:
                ex.shutdown(wait=True)
            if wave_bad:                                              # looks rate-limited: back off before the next wave
                throttled += 1
                if throttled >= retries:
                    if parallel > 1:
                        parallel, rate_each = 1, rate                # one batch at a time, and the full confirmed rate for it
                        job.note("the targets look rate-limited: continuing one batch at a time")
                    throttled = 0
                wait = backoffs[min(throttled - 1, len(backoffs) - 1)]
                job.note(f"a wave came back mostly unreachable: waiting {wait}s before the next one")
                end = time.time() + wait
                while time.time() < end:                              # cancellable sleep: 1s slices, so Cancel is honoured during it
                    job.throw_if_cancelled()
                    time.sleep(min(1, max(0.05, end - time.time())))
            else:
                throttled = 0
        job.progress = None
        with plock:
            f = pstate["findings"]
        st["status"] = "done"
        st["detail"] = f"{plural(confirmed, 'target')} probed, {plural(f, 'finding')}" + (f"; {errors} batch(es) failed ({err_first})" if errors else "")
        if errors == len(units):
            st["status"] = "failed"

    def _ssh(self, job: Job, net: list, req: dict):
        hosts = [a for a in net if a["type"] != "ip_range" and not a["name"].startswith("*.")]
        if not hosts:
            return
        try:
            import paramiko  # noqa: F401
        except ImportError:                                  # say so before asking anyone for a password
            st = job.step("Inspect over SSH (read-only)")
            st["status"], st["detail"] = "failed", "Not run, and no login was asked for. This needs the paramiko library: pip install paramiko (or pip install pqc_atlas[ssh]), then restart."
            return
        by = (req.get("authorized_by") or "").strip() or "assessment"
        reuse = None
        known = dict(self.ws.get_setting("ssh_hostkeys", {}))
        for a in hosts:
            name = a["name"].removeprefix("origin:").split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0] if a["name"].count(":") == 1 else a["name"]
            st = job.step(f"Inspect {name} over SSH (read-only)")
            vals = reuse
            if not vals:
                ans = job.ask({"type": "credentials", "connector": "ssh", "title": f"SSH login for {name}",
                               "why": "Reads a fixed list of configuration files over SFTP. Nothing is run or changed on the server, and private keys and password files are never read. Use a read-only account.",
                               "fields": [{"name": "username", "label": "Username", "secret": False, "required": True, "default": "", "options": [], "help": ""},
                                          {"name": "password", "label": "Password", "secret": True, "required": False, "default": "", "options": [], "help": "Or use a private key below"},
                                          {"name": "key_pem", "label": "Private key", "secret": True, "multiline": True, "required": False, "default": "", "options": [], "help": "Paste the whole key, including the BEGIN and END lines. Used in memory only."},
                                          {"name": "key_passphrase", "label": "Key passphrase", "secret": True, "required": False, "default": "", "options": [], "help": "Only if the key has one"},
                                          {"name": "port", "label": "SSH port", "secret": False, "required": False, "default": "22", "options": [], "help": ""},
                                          {"name": "reuse", "label": "Use the same login for the remaining hosts", "secret": False, "required": False, "default": "no", "options": ["no", "yes"], "help": ""}],
                               "can_skip": True, "no_store": True})
                if not ans:
                    st["status"], st["detail"] = "skipped", "No login provided: this host keeps only what it advertises"
                    continue
                vals = {k: v for k, v in (ans.get("values") or {}).items()}
                if (vals.get("reuse") or "no") == "yes":
                    reuse = vals
            port = int(vals.get("port") or 22) if str(vals.get("port") or "22").isdigit() else 22
            st["status"] = "running"
            tr = None
            try:
                try:
                    tr, fs, fp = SSH.connect(name, port, vals.get("username", ""), vals.get("password", ""), vals.get("key_pem", ""), vals.get("key_passphrase", ""), trusted_fingerprint=known.get(f"{name}:{port}", ""))
                except SSH.HostKeyUnknown as hk:
                    ok = job.ask({"type": "authorize", "title": f"Confirm the SSH host key of {name}", "why": f"The server presented key {hk.fingerprint}. Compare it with the fingerprint you expect, so the login is not sent to an impostor.",
                                  "targets": name, "fields": [], "confirm_label": "This fingerprint is correct", "can_skip": True})
                    if not ok or not ok.get("confirm"):
                        st["status"], st["detail"] = "skipped", "Host key not confirmed: nothing was sent"
                        continue
                    known[f"{name}:{port}"] = hk.fingerprint
                    self.ws.set_setting("ssh_hostkeys", known)
                    tr, fs, fp = SSH.connect(name, port, vals.get("username", ""), vals.get("password", ""), vals.get("key_pem", ""), vals.get("key_passphrase", ""), trusted_fingerprint=known[f"{name}:{port}"])
                dest = Path(self.ws.dir) / "staging" / f"ssh-{secrets.token_hex(4)}"
                res = SSH.inspect(fs, dest)
                src = "src-ssh"
                if not self.ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
                    self.ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "connector", "SSH inspection (read-only)", now_iso()))
                r = I._scan(self.ws, f"ssh:{name}", {"hosts": [{"name": name, "path": str(dest), "mode": "offline"}]}, src, "scan", f"ssh {name}")
                shutil.rmtree(dest, ignore_errors=True)
                st["status"], st["detail"] = "done", f"Read {plural(len(res['read']), 'configuration file')} ({res['not_present_or_unreadable']} not present). {plural(r['findings'], 'finding')}. Running processes and the live system were not observed, so this stays partly assessed."
            except SSH.SSHError as e:
                st["status"], st["detail"] = "failed", str(e)
            finally:
                if tr:
                    tr.close()
                vals = None

    def _stored(self, kind: str) -> str | None:
        r = self.ws.one("SELECT id FROM credentials WHERE kind=? ORDER BY updated DESC LIMIT 1", (kind,))
        return r["id"] if r else None

    def _connector(self, job: Job, kind: str, cid: str | None = None):
        c = CN.REGISTRY[kind]
        lab = self.ws.one("SELECT label FROM credentials WHERE id=?", (cid,)) if cid else None
        st = job.step(f"Refresh {lab['label'] if lab else c.label}")
        if not c.live:
            st["status"], st["detail"] = "skipped", "Import only: " + (c.import_hint or "upload an export")
            return
        cid, err, rejected = cid or (None if kind == "kubernetes" else self._stored(kind)), "", None
        for attempt in range(4):
            if not cid:
                a = job.ask({"type": "credentials", "connector": kind, "title": f"{c.label} access needed", "error": err,
                             "why": ("The key was rejected. " if err else "No key is stored yet. ") + "Provide read-only credentials; they are stored encrypted and you can replace or delete them later.",
                             "fields": [f.__dict__ for f in c.fields], "can_skip": True})
                if not a:
                    st["status"], st["detail"] = "skipped", "No credentials provided: this source stays a gap"
                    return
                vals = {k: v for k, v in (a.get("values") or {}).items() if v}
                for f in c.fields:                                   # fields left blank take their default
                    if f.default and not vals.get(f.name):
                        vals[f.name] = f.default
                try:
                    if a.get("save", True):
                        cid = self.vault.put(kind, vals.get("name") or c.label, vals, cred_id=rejected)   # replace the rejected key instead of piling up
                    else:
                        cid = None
                except VaultError as e:
                    err = str(e)
                    continue
                cfg = vals
            else:
                try:
                    cfg = self.vault.get_secret(cid)
                except VaultError as e:
                    st["status"], st["detail"] = "failed", str(e)
                    return
            st["status"] = "running"
            try:
                data = c.fetch(dict(cfg))
            except CN.ConnectorError as e:
                err = str(e)
                job.note(f"{c.label}: {err}")
                if e.auth:
                    rejected, cid = cid or rejected, None            # ask for a (new) credential and retry
                    continue
                st["status"], st["detail"] = "failed", err
                return
            except Exception as e:                                   # an unexpected reply shape must show up as a readable failure
                err = f"unexpected reply from {c.label}: {type(e).__name__}: {e}"
                job.note(err)
                st["status"], st["detail"] = "failed", err
                return
            finally:
                cfg = None
            try:
                self._ingest_connector(job, st, kind, data)
            except Cancelled:
                raise
            except Exception as e:                                   # the fetch worked but the import did not: say what, never just 'failed'
                st["status"], st["detail"] = "failed", f"Fetched, but importing failed: {e}"
                job.note(st["detail"])
            return
        st["status"], st["detail"] = "failed", "Credentials were rejected repeatedly: " + err

    def _ingest_connector(self, job: Job, st: dict, kind: str, data: dict):
        if data.get("format") == "pqc-atlas-k8s/1":
            src = "src-conn-kubernetes"
            if not self.ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
                self.ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "connector", "Kubernetes / OpenShift", now_iso()))
            r = I.ingest_k8s(self.ws, data, src)
            ok = sum(1 for v in data["resources"].values() if v.get("status") == "ok")
            st["status"], st["detail"] = "done", f"{summary_line(r)} Read {ok} of {len(data['resources'])} kinds of cluster object; the rest were not allowed or not served."
            if not data.get("tls_verified"):
                job.note("API server certificate was not verified (as you chose).")
            return
        src = f"src-conn-{kind}"
        if not self.ws.one("SELECT 1 FROM sources WHERE id=?", (src,)):
            self.ws.x("INSERT INTO sources(id,kind,name,created) VALUES(?,?,?,?)", (src, "connector", CN.REGISTRY[kind].label, now_iso()))
        p = I.propose(self.ws, f"{kind}-{time.strftime('%Y%m%d-%H%M%S')}.json", json.dumps(data, indent=1).encode())
        res = I.execute(self.ws, p["id"], p["chosen"])
        n = len(data.get("zones", data.get("exports", [])))
        gaps = len(data.get("unavailable", [])) + sum(len(z.get("unavailable", [])) for z in data.get("zones", []))
        detail = f"{n} item(s) via {data.get('requests', '?')} read-only request(s)" + (f"; {gaps} part(s) unavailable (see Coverage)" if gaps else "")
        self.ws.x("UPDATE sources SET last_run=?, last_status='ok', last_detail=? WHERE id=?", (now_iso(), detail, src))
        st["status"], st["detail"] = "done", detail
        # CDN: hosts were discovered behind the CDN -> offer to add them as assets (and scan them, authorised)
        if data.get("format") == "pqc-atlas-cdn/1":
            cands = (res.get("result") or {}).get("cdn_targets") or []
            if cands:
                self._adopt_discovered(job, cands)

    # --------------------------------------------------------------- hosts discovered behind a CDN (DNS-only private/public, origins)
    def start_cdn_adopt(self, zone_id: str | None = None, confirmed: bool = False) -> Job | None:
        """A small background run that asks about hosts found behind a CDN zone: after a fetch/import (all pending
        hosts, declined ones left out) or from the zone page button (that zone's DNS-only hosts, already confirmed).
        Returns None when there is nothing to offer (everything is already an asset or was declined)."""
        cands = S.cdn_pending_dns_only(self.ws, zone_id) if zone_id else S.cdn_candidate_hosts(self.ws)
        if not cands:
            return None
        job = Job("CDN: hosts found behind the zone")
        self.jobs[job.id] = job
        threading.Thread(target=self._adopt_job, args=(job, cands, confirmed), daemon=True).start()
        return job

    def _adopt_job(self, job: Job, cands: list, confirmed: bool = False):
        try:
            self._adopt_discovered(job, cands, confirmed=confirmed)
            job.status = "done"
            job.note("Finished.")
        except Cancelled:
            job.status = "cancelled"
            for s in job.steps:
                if s["status"] in ("pending", "running"):
                    s["status"], s["detail"] = "cancelled", s["detail"] or "Stopped by you"
        except Exception as e:  # noqa: BLE001
            job.status = "failed"
            job.note(f"Unexpected error: {type(e).__name__}")
        finally:
            job.finished = now_iso()
            job.prompt = None
            job.progress = None
            self._remember(job)

    def _adopt_discovered(self, job: Job, targets: list, confirmed: bool = False):
        """Ask once for all hosts found behind the CDN that are not assets yet (deduplicated by address, private and
        public counted), then create one asset per address with the chosen ports and the shared hostnames as aliases.
        confirmed=True skips the first question (the user already chose to add them, from the zone page)."""
        st = job.step(f"Add {plural(len(targets), 'discovered host')} as assets")
        if not confirmed:
            priv = sum(1 for t in targets if t.get("kind") == "private")
            pub = sum(1 for t in targets if t.get("kind") == "public")
            byname = len(targets) - priv - pub
            bits = ", ".join([f"{priv} private", f"{pub} public"] + ([f"{byname} by name"] if byname else []))
            a = job.ask({"type": "choice", "title": f"Add {plural(len(targets), 'host')} as assets?",
                         "why": f"I found {plural(len(targets), 'host')} that {'are' if len(targets) > 1 else 'is'} not behind the CDN ({bits}). "
                                "Private addresses are normal scan targets as long as this machine can route to them (for example over a VPN).",
                         "hosts": [{"address": t["address"], "kind": t["kind"], "hostnames": t["hostnames"], "origin": t["origin"], "zone": t["zone"]} for t in targets],
                         "options": [{"id": "add", "label": "Add them"}, {"id": "no", "label": "Not now"}]})
            if not a or a.get("choice") != "add":
                cur = set(self.ws.get_setting("cdn_declined_hosts", [])) | {t["address"] for t in targets}
                self.ws.set_setting("cdn_declined_hosts", sorted(cur))          # remember, so the next refresh does not ask again
                st["status"], st["detail"] = "skipped", "Not added: they stay listed as gaps on the zone page, where you can add them later"
                return
        ports = str(self.ws.get_setting("cdn_scan_ports", "") or "").strip()
        if not ports:                                                       # remembered from the last time: not asked again
            a2 = job.ask({"type": "cdn_ports", "title": "Which ports should I scan on them?",
                           "why": "One port list for all of them (you can change it later on each asset). Leave it at 443 if you are not sure.",
                           "fields": [{"name": "ports", "label": "Ports", "secret": False, "required": True, "default": "443", "options": [], "help": "Comma separated, for example 443, 8000"}],
                           "can_skip": False})
            ports = ((a2 or {}).get("values") or {}).get("ports", "") if a2 else ""
            ports = ",".join(str(p) for p in K.parse_ports(ports)) or "443"
            self.ws.set_setting("cdn_scan_ports", ports)
        added = I.declare_cdn_hosts(self.ws, targets, ports)
        decl = set(self.ws.get_setting("cdn_declined_hosts", [])) - {x["name"] for x in added}
        self.ws.set_setting("cdn_declined_hosts", sorted(decl))              # they are assets now: not 'declined' anymore
        st["status"], st["detail"] = "done", f"Added {plural(len(added), 'asset')} with ports {ports}, tagged with their CDN zone"
        st2 = job.step(f"Probe {plural(len(added), 'new asset')} over the network")
        a3 = job.ask({"type": "choice", "title": "Scan them now?",
                      "why": "This sends TLS handshakes only: no logins, no application data. The next step still asks for your authorisation reference.",
                      "options": [{"id": "yes", "label": "Scan now"}, {"id": "no", "label": "Not now"}]})
        if not a3 or a3.get("choice") != "yes":
            st2["status"], st2["detail"] = "skipped", "Not scanned now: they stay not assessed (choose Assess on them whenever you want)"
            return
        self._probe_new(job, added, st2)

    def _probe_new(self, job: Job, added: list, st: dict):
        t = scan_targets([{"name": x["name"], "type": x["type"], "ports": x["ports"], "aliases": x["aliases"]} for x in added])
        by = self._authorize(job, "These targets came out of your CDN zone data. Probing sends TLS handshakes only (no logins, no application data).", None, t)
        if not by:
            st["status"], st["detail"] = "skipped", "Not authorised: they stay not assessed"
            return
        self._scan_batches(job, st, by, t["groups"], t["cidrs"], t["ports"] or [443], 5, None, "cdn discovered hosts")

