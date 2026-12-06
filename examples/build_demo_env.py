#!/usr/bin/env python3
"""Build the representative synthetic estate used by the test suite and (optionally) assess it, including live TLS endpoints.

  python3 examples/build_demo_env.py --out /tmp/demo                # create fixtures + scope.toml
  python3 examples/build_demo_env.py --out /tmp/demo --scan reports # also start 3 local TLS servers, scan, write reports

Everything is synthetic: certificates are generated on the fly, secrets are planted markers to prove they never reach a report,
and the 'hybrid' endpoint only negotiates ML-KEM if this Python's OpenSSL supports it (3.5+).
"""
import argparse
import contextlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "src"))
import envgen  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--scan", metavar="REPORT_DIR")
    a = ap.parse_args()
    out = Path(a.out)
    env = envgen.build_all(out)
    scope = out / "scope.toml"

    def toml(servers):
        net = ""
        if servers:
            net = ("\n[[targets.network]]\nhost = \"127.0.0.1\"\nprotocol = \"tls\"\nports = [%s]\n" % ", ".join(str(p) for p in servers.values()))
        cloud = "".join(f'\n[[targets.cloud]]\nprovider = "{p}"\nname = "{p}-demo"\nexport = "{env["cloud"][f]}"\n' for p, f in
                        (("aws-kms", "aws-kms.json"), ("gcp-kms", "gcp-kms.json"), ("azure-keyvault", "azure-kv.json"), ("aws-acm", "aws-acm.json")))
        return f'''[run]
name = "demo-estate"
workers = 4
[authorization]
active_scan = {str(bool(servers)).lower()}
authorized_by = "demo: local synthetic servers only"
allowed_networks = ["127.0.0.0/8"]
[[context]]
match = "web01"
criticality = "high"
retention_years = 15
exposure = "external"
[[targets.hosts]]
name = "web01"
path = "{env["host"]}"
[[targets.repositories]]
name = "shop-api"
path = "{env["repo"]}"
[[targets.storage]]
name = "backup-volume"
path = "{env["atrest"]}"
[[targets.kubernetes]]
name = "kind-dev"
export_dir = "{env["k8s"]}"
[[targets.kubernetes]]
name = "ocp-prod"
export_dir = "{env["k8s_os"]}"
{cloud}{net}'''

    if not a.scan:
        scope.write_text(toml({}))
        print(f"demo estate in {out}; scope: {scope}\nrun: pqc-atlas scan --scope {scope} --out {out}/report")
        return 0
    from pqc_atlas.cli import main as cli
    c = env["certs"]
    with contextlib.ExitStack() as st:
        servers = {k: st.enter_context(envgen.tls_server(k, c["rsa2048"], c["rsa2048_key"])) for k in ("classical", "hybrid", "legacy12")}
        scope.write_text(toml(servers))
        print("live endpoints:", json.dumps(servers))
        return cli(["scan", "--scope", str(scope), "--out", a.scan, "--store", str(Path(a.scan) / "history.db")])


if __name__ == "__main__":
    sys.exit(main())
