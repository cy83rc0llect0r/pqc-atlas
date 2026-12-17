"""Stopping the hub must not wait for the rest of a scan; an empty group is never shown as assessed."""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from pqc_atlas.hub import groups as G
from pqc_atlas.hub import ingest as I  # noqa: N812
from pqc_atlas.hub import service as S  # noqa: N812
from pqc_atlas.hub.db import Workspace

SRC = Path(__file__).resolve().parent.parent / "src"


@pytest.fixture
def ws(tmp_path):
    w = Workspace(tmp_path / "ws")
    yield w
    w.close()


def _ungrouped(w):
    return next(g for g in G.list_groups(w) if g["id"] == G.UNGROUPED)


def test_group_without_assets_is_not_assessed(ws):
    I.execute(ws, I.propose(ws, "hosts.txt", b"api.example.org:443\n")["id"])
    ids = [r["id"] for r in S.list_assets(ws)["items"]]
    G.assign_assets(ws, ids, G.create_group(ws, "Web")["id"])
    g = _ungrouped(ws)
    assert g["asset_count"] == 0
    assert g["assessed"] is False and g["last_assessed"] == "" and g["last_run_status"] == "no assets"
    with pytest.raises(G.GroupError, match="no assets"):
        G.generate_group_report(ws, G.UNGROUPED)


@pytest.mark.skipif(os.name == "nt", reason="SIGTERM is POSIX")
def test_sigterm_during_a_scan_exits_quickly(tmp_path):
    # listeners that complete the TCP handshake and then never answer: every probe runs into its timeout
    listeners = []
    for _ in range(240):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(128)
        listeners.append(s)
    data = tmp_path / "ws"
    w = Workspace(data)
    hosts = "".join(f"127.0.0.1:{s.getsockname()[1]}\n" for s in listeners)
    I.execute(w, I.propose(w, "hosts.txt", hosts.encode())["id"])
    ids = [r["id"] for r in S.list_assets(w)["items"]]
    w.close()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    log = tmp_path / "serve.log"
    with log.open("w") as out:
        p = subprocess.Popen([sys.executable, "-u", "-m", "pqc_atlas", "serve", "--data", str(data), "--port", str(port)],
                             stdout=out, stderr=out, env={**os.environ, "PYTHONPATH": str(SRC)})
    try:
        url = None
        for _ in range(100):
            url = re.search(r"(http://[\d.]+:\d+)/\?token=(\S+)", log.read_text())
            if url:
                break
            time.sleep(0.2)
        assert url, log.read_text()
        base, token = url[1], url[2]
        body = {"asset_ids": ids, "authorized_by": "TEST-1", "confirm_authorized": True, "rate": 50}
        req = urllib.request.Request(base + "/api/jobs", data=json.dumps(body).encode(),
                                     headers={"X-Token": token, "Content-Type": "application/json", "Origin": base})
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10).read()
        time.sleep(3)
        started = time.time()
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=25)                     # inside Kubernetes' default 30 s grace period
        assert time.time() - started < 25
    finally:
        if p.poll() is None:
            p.kill()
        for s in listeners:
            s.close()
    w = Workspace(data)
    try:                                       # an aborted scan must not be stored as a result
        assert not w.q("SELECT id FROM runs WHERE kind='scan'")
    finally:
        w.close()
