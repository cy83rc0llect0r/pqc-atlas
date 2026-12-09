"""Synthetic report fixture: a ~600-endpoint RunResult that reproduces the duplication problems
seen in a real report, with generic example.test names only (RFC 2606 style; never real hosts).

Shape (defaults):
  * 300 hosts, each with one TLS endpoint child (so ~600 network assets), plus certificate assets
  * 90 hosts unreachable, with a mix of real errno/TLS failure strings in their coverage problems
  * 40 endpoints present the SAME intermediate CA certificate (one fact, many occurrences)
  * 70 endpoints accept TLS 1.0 or 1.1 (classical P2 protocol findings)
  * 100 endpoints use classical RSA key establishment with UNKNOWN retention (needs-context P3)
  * 8 endpoints negotiated the hybrid group X25519MLKEM768 (positive observation)
  * 30 endpoints are CDN-fronted (attribution in identifiers, like the real scan)
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from pqc_atlas import kb, risk  # noqa: E402
from pqc_atlas.model import Asset, Finding, Observation, make_asset  # noqa: E402
from pqc_atlas.pipeline import build_findings  # noqa: E402
from pqc_atlas.run import RunResult  # noqa: E402

ERRNO_MIX = [
    ("Name or service not known", "does_not_resolve"),
    ("No address associated with hostname", "does_not_resolve"),
    ("Temporary failure in name resolution", "transient_dns"),
    ("[Errno 111] Connection refused", "refused"),
    ("[Errno 113] No route to host", "no_route"),
    ("[Errno 101] Network is unreachable", "scanner_side_network"),
    ("timed out", "timeout"),
    ("SSL alert number 40 (handshake_failure)", "tls_rejected"),
    ("SSL alert number 112 (unrecognized_name)", "tls_rejected"),
]

CA_SUBJECT = "CN=Example Test Intermediate CA,O=Example Test CA,C=US"
CA_ISSUER = "CN=Example Test Root CA,O=Example Test CA,C=US"
CA_SERIAL = "0a1b2c3d4e5f6071"


def _obs(a: Asset, algo: str, cat: str, loc: str, *, role: str = "", kind: str = "confirmed_observed",
         usage: str = "observed_in_use", attrs: dict | None = None, params: dict | None = None, api: str = "",
         limitations: list | None = None) -> Observation:
    return Observation(asset_id=a.id, category=cat, algorithm=algo, method="fixture.m", evidence_kind=kind, location=loc,
                       usage_state=usage, role=role, attrs=attrs or {}, params=params or {}, api=api,
                       limitations=limitations or [])


def build_report_fixture(n_hosts: int = 300, n_unreachable: int = 90, n_ca_presenters: int = 40,
                          n_legacy_tls: int = 70, n_classical_kex: int = 100, n_hybrid: int = 8,
                          n_cdn: int = 30) -> RunResult:
    assets: dict[str, Asset] = {}
    obs: list[Observation] = []
    statuses: dict[str, dict] = {}
    coverage: list[dict] = []

    def add(a: Asset, status: str, missing: list | None = None, problems: list | None = None) -> Asset:
        assets[a.id] = a
        statuses[a.id] = {"status": status, "detail": {"missing": missing or [], "problems": problems or []}}
        return a

    host_names = [f"svc-{i:03d}.example.test" for i in range(n_hosts)]
    for i, hname in enumerate(host_names):
        unreachable = i < n_unreachable
        host = make_asset("host", hname)
        ep = make_asset("network_endpoint", f"{hname}:443", parent_id=host.id)
        if unreachable:
            err, _ = ERRNO_MIX[i % len(ERRNO_MIX)]
            add(host, "inaccessible", problems=[{"method": "host.certs", "result": "inaccessible", "reason": err}])
            add(ep, "inaccessible", problems=[{"method": "net.tls_handshake", "result": "inaccessible", "reason": err}])
            coverage.append({"asset_id": ep.id, "method": "net.tls_handshake", "result": "inaccessible", "reason": err, "plane": "network"})
        else:
            add(host, "assessed")
            add(ep, "assessed")
            coverage.append({"asset_id": ep.id, "method": "net.tls_handshake", "result": "success", "reason": "handshake probes completed", "plane": "network"})
        if i < n_cdn:
            ep.identifiers["cdn_providers"] = ["testcdn"]
            ep.identifiers["cdn_matches"] = ["testcdn:203.0.113.0/24"]

    # reachable endpoints: index within reachable set decides the profile
    reach = [i for i in range(n_hosts) if i >= n_unreachable]
    for j, i in enumerate(reach):
        hname = host_names[i]
        ep = assets[[a.id for a in assets.values() if a.name == f"{hname}:443"][0]]
        loc = f"{hname}:443"
        # every reachable endpoint: leaf certificate + chain with the shared intermediate CA
        leaf = make_asset("certificate", f"00leaf{i:04x}|CN={hname}", parent_id=ep.id)
        add(leaf, "assessed")
        obs.append(_obs(leaf, "RSA-2048", "certificate", f"{loc}#cert0", role="signature", api="x509.signature",
                        params={"hash": "SHA-256"},
                        attrs={"subject": f"CN={hname}", "issuer": CA_SUBJECT, "not_before": "2026-01-01T00:00:00Z",
                               "not_after": "2027-01-01T00:00:00Z", "validity_years": 1.0, "is_ca": False, "self_signed": False,
                               "serial": f"leaf{i:04x}", "trust_tags": [], "chain_position": 0, "chain_source": "ssl-module",
                               "trust_status": "presented_unverified"},
                        limitations=["certificate as presented by the server; trust-path validation not performed"]))
        if j < n_ca_presenters:
            ca = make_asset("certificate", f"{CA_SERIAL[:12]}|{CA_SUBJECT[:40]}", parent_id=ep.id)
            add(ca, "assessed")
            ca_attrs = {"subject": CA_SUBJECT, "issuer": CA_ISSUER, "not_before": "2025-08-01T00:00:00Z",
                        "not_after": "2040-08-01T00:00:00Z", "validity_years": 15.0, "is_ca": True, "self_signed": False,
                        "serial": CA_SERIAL, "trust_tags": ["intermediate_ca"], "chain_position": 1,
                        "chain_source": "ssl-module", "trust_status": "presented_unverified"}
            ca_lims = ["certificate as presented by the server; trust-path validation not performed"]
            obs.append(_obs(ca, "RSA-2048", "certificate", f"{loc}#cert1", role="signature", api="x509.signature",
                            params={"hash": "SHA-256"}, attrs=ca_attrs, limitations=ca_lims))
            obs.append(_obs(ca, "RSA-2048", "certificate", f"{loc}#cert1", role="signature", api="x509.subject_public_key",
                            params={"key_bits": 2048}, attrs=ca_attrs, limitations=ca_lims))
        if j < n_legacy_tls:
            obs.append(_obs(ep, "TLSv1.0" if j % 2 == 0 else "TLSv1.1", "protocol", f"{loc}#v", kind="confirmed_observed",
                           usage="configured", attrs={"protocol_version": "TLSv1.0" if j % 2 == 0 else "TLSv1.1", "protocol": "tls"}, api="tls.version"))
        if j < n_classical_kex:
            obs.append(_obs(ep, "RSA-2048", "key_establishment", f"{loc}#k", role="key_establishment", api="tls.kex",
                            attrs={"protocol": "tls"}))
        if j < n_hybrid:
            obs.append(_obs(ep, "X25519MLKEM768", "key_establishment", f"{loc}#h", role="key_establishment", api="tls.group"))

    findings = build_findings(obs, assets, risk.Settings())
    return RunResult(run_id="run-fixture01", started="2026-12-09T10:00:00Z", finished="2026-12-09T10:20:00Z",
                     scope_name="report-fixture", scope={"name": "report-fixture", "read_only": True, "hndl_horizon_years": 10,
                                                         "policy_profile": "nist-ir-8547", "authorization": {"active_scan": True, "authorized_by": "fixture"}},
                     assets=assets, findings=findings, coverage=coverage, statuses=statuses,
                     blind_spots=[{"id": "runtime", "description": "No runtime/pcap observation", "impact": "configured crypto may differ from running crypto"},
                                  {"id": "vendor", "description": "Vendor implementations not verified", "impact": "vendor claims unverified"},
                                  {"id": "firmware", "description": "Firmware/hardware roots not inspected", "impact": "device crypto unknown"}],
                     notes=["fixture note: synthetic data"])
