#!/usr/bin/env python3
"""Try PQC Atlas without touching anything real.

  python examples/demo.py            # builds a synthetic estate, then opens the web workspace on http://127.0.0.1:8765

It starts three throw-away TLS servers on 127.0.0.1 (classical, hybrid post-quantum when your OpenSSL supports it, and a legacy TLS 1.2 one),
imports a sample firewall configuration, declares a few example hosts, and assesses the local servers. Nothing leaves your machine.
"""
import argparse
import contextlib
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "src"))
import envgen  # noqa: E402
from pqc_atlas.hub import ingest as I  # noqa: E402, N812
from pqc_atlas.hub import jobs as J  # noqa: E402, N812
from pqc_atlas.hub import service as S  # noqa: E402, N812
from pqc_atlas.hub.db import Workspace  # noqa: E402
from pqc_atlas.hub.server import serve  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(Path(tempfile.gettempdir()) / "pqc-atlas-demo"))
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-serve", action="store_true", help="only build the demo workspace")
    a = ap.parse_args()
    work = Path(tempfile.mkdtemp(prefix="pqc-atlas-demo-env-"))
    env = envgen.build_all(work)
    c = env["certs"]
    with contextlib.ExitStack() as st:
        ports = {k: st.enter_context(envgen.tls_server(k, c["rsa2048"], c["rsa2048_key"])) for k in ("classical", "hybrid", "legacy12")}
        ws = Workspace(a.data)
        text = "\n".join(["shop.example.org:443,8443", "api.example.org:443", "vpn.example.org", "10.20.0.0/24"] + [f"127.0.0.1:{p}" for p in ports.values()]) + "\n"
        p = I.propose(ws, "hosts.txt", text.encode())
        I.execute(ws, p["id"])
        p = I.propose(ws, "edge-firewall.conf", (ROOT / "tests" / "fixtures" / "fortigate.conf").read_bytes())
        I.execute(ws, p["id"])
        local = [S.asset_detail_min(ws, r["id"]) for r in S.list_assets(ws)["items"] if r["name"] == "127.0.0.1"]
        t = J.scan_targets(local)
        J.active_scan(ws, "DEMO-1", t["hosts"], t["cidrs"], t["ports"], 10, None, "demo scan", t["groups"])
        print(f"Demo workspace ready in {a.data}")
        if a.no_serve:
            return 0
        print(f"Open http://127.0.0.1:{a.port}  (Ctrl-C to stop)")
        return serve(a.data, "127.0.0.1", a.port, None, open_browser=False)


if __name__ == "__main__":
    sys.exit(main())
