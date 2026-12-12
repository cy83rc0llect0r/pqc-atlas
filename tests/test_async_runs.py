"""Runs are server-side and durable: they finish without any client attached, expand subdomains on the server,
and a restart records interrupted runs instead of forgetting them. Synthetic example.test data only."""
import time

import pytest

from pqc_atlas.hub import groups as G
from pqc_atlas.hub import jobs as J
from pqc_atlas.hub.db import Workspace
from pqc_atlas.hub.vault import Vault
from test_asset_groups import _add_host, _fake_run


@pytest.fixture
def ws(tmp_path):
    w = Workspace(tmp_path / "ws")
    yield w
    w.close()


def _wait(job, secs=10):
    for _ in range(int(secs / 0.05)):
        if job.status not in ("running", "waiting_input"):
            return
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_subdomain_lookup_runs_inside_the_server_job(ws):
    jobs = J.Jobs(ws, Vault(ws))
    seen = []

    def find(d):
        seen.append(d)
        if d == "broken.example.test":
            raise RuntimeError("log service unreachable")
        return ["www.example.test", "api.example.test"]

    items = __import__("pqc_atlas.hub.ingest", fromlist=["x"]).items_from_hostlist("example.test:443\nbroken.example.test:443")
    job = jobs.start_bulk_add(items, "Web", {"domains": ["example.test", "broken.example.test"], "ports": "443", "find": find})
    _wait(job)
    assert job.status == "done" and sorted(seen) == ["broken.example.test", "example.test"]
    names = {r["name"] for r in ws.q("SELECT name FROM assets")}
    assert {"www.example.test", "api.example.test", "example.test", "broken.example.test"} <= {n.split(":")[0] for n in names}
    assert [s["label"] for s in job.steps][0] == "Look up subdomains"
    assert any("lookup failed for broken.example.test" in line for line in job.log)       # a failed lookup is noted, never fatal


def test_restart_records_interrupted_runs(ws):
    jobs = J.Jobs(ws, Vault(ws))
    stuck = J.Job("Authorised active scan")
    jobs.jobs[stuck.id] = stuck                       # registered, never finished: the process "dies" here
    assert [x["id"] for x in ws.get_setting("job_inflight", [])] == [stuck.id]
    again = J.Jobs(ws, Vault(ws))                     # the hub restarts
    hist = ws.get_setting("job_history", [])
    assert hist[-1]["id"] == stuck.id and hist[-1]["status"] == "interrupted"
    assert "restarted" in hist[-1]["steps"][0]["detail"]
    assert ws.get_setting("job_inflight", []) == []
    assert again.recent() == []


def test_finished_runs_leave_the_inflight_list(ws):
    jobs = J.Jobs(ws, Vault(ws))
    job = jobs.start_bg("quick", lambda j, st: {"ok": True}, "quick")
    _wait(job)
    time.sleep(0.1)
    assert ws.get_setting("job_inflight", []) == []
    assert ws.get_setting("job_history", [])[-1]["id"] == job.id


def test_report_listing_and_archive_never_generate(ws):
    g = G.create_group(ws, "Prod")
    a = _add_host(ws, "a.example.test:443", "Prod")
    _fake_run(ws, [a], g)
    assert G.report_files(ws, g["id"]) == {"files": [], "generated": ""}
    G.generate_group_report(ws, g["id"])
    rf = G.report_files(ws, g["id"])
    assert {"report.html", "report.md", "run.json"} <= {f["name"] for f in rf["files"]} and rf["generated"]
