import ssl

import pytest

from conftest import findings, run_with, status_of
from pqc_atlas.collectors import tlswire as W

HYBRID_OK = ssl.OPENSSL_VERSION_INFO >= (3, 5, 0)
AUTH = {"active_scan": True, "authorized_by": "TICKET-1", "allowed_networks": ["127.0.0.0/8"]}


def probe(tmp_path, port, auth=AUTH):
    return run_with(tmp_path, {"network": [{"host": "127.0.0.1", "ports": [port], "protocol": "tls"}]}, auth=auth, collectors=["network"])


def test_classical_server_has_no_pq_group(tmp_path, tls_servers):
    r = probe(tmp_path, tls_servers["classical"])
    assert not [f for f in r.findings.values() if f.pqc_state in ("pqc", "hybrid") and f.usage_state == "observed_in_use"]
    kex = findings(r, purpose="key_establishment", usage_state="observed_in_use")
    assert kex and all(f.pqc_state == "classical_public_key" for f in kex)
    assert status_of(r, f"127.0.0.1:{tls_servers['classical']}") == "assessed"


@pytest.mark.skipif(not HYBRID_OK, reason="interpreter OpenSSL lacks ML-KEM hybrid groups")
def test_hybrid_group_observed_in_use(tmp_path, tls_servers):
    r = probe(tmp_path, tls_servers["hybrid"])
    hyb = [f for f in r.findings.values() if f.pqc_state == "hybrid" and f.usage_state == "observed_in_use"]
    assert hyb and hyb[0].algorithm == "X25519MLKEM768"
    assert hyb[0].evidence_quality == "confirmed_observed"
    assert hyb[0].migration_readiness.level in ("hybrid_in_use", "hybrid_in_use_nonstandard")


@pytest.mark.skipif(not HYBRID_OK, reason="needs hybrid-capable server")
def test_hybrid_kex_does_not_make_certificate_pq(tmp_path, tls_servers):
    from pqc_atlas.reports import core
    r = probe(tmp_path, tls_servers["hybrid"])
    sigs = findings(r, purpose="signature", pqc_state="classical_public_key")
    assert sigs, "RSA certificate chain must still be reported as classical"
    ep = [x for x in core.readiness_by_asset(r) if x["asset_type"] == "network_endpoint"][0]
    assert ep["readiness_class"] == "hybrid" and any("certificate" in c for c in ep["caveats"])
    assert ep["pq_scope"]["signature"]["classical"] >= 1


def test_tls13_is_not_pq_evidence(tmp_path, tls_servers):
    r = probe(tmp_path, tls_servers["classical"])
    v13 = findings(r, algorithm="TLSv1.3")
    assert v13 and all(f.migration_readiness.level == "not_applicable" for f in v13)


def test_legacy_server_rsa_kex(tmp_path, tls_servers):
    r = probe(tmp_path, tls_servers["legacy12"])
    assert findings(r, algorithm="TLSv1.2")
    rsa_kex = [f for f in findings(r, algorithm="RSA") if f.purpose.startswith("key_establishment")]
    assert rsa_kex


def test_active_scan_requires_authorization(tmp_path, tls_servers):
    r = probe(tmp_path, tls_servers["classical"], auth={})
    assert not r.findings
    assert status_of(r, f"127.0.0.1:{tls_servers['classical']}") == "excluded"


def test_host_outside_allowed_networks_not_probed(tmp_path, tls_servers):
    r = probe(tmp_path, tls_servers["classical"], auth={"active_scan": True, "authorized_by": "T", "allowed_networks": ["10.0.0.0/8"]})
    assert not r.findings and status_of(r, f"127.0.0.1:{tls_servers['classical']}") == "excluded"


def test_closed_port_is_failure_not_silence(tmp_path):
    r = probe(tmp_path, 9)
    assert status_of(r, "127.0.0.1:9") in ("assessment_failed", "inaccessible", "partially_assessed", "not_assessed")
    assert not r.findings


def test_unsupported_protocol_is_gap(tmp_path):
    r = run_with(tmp_path, {"network": [{"host": "127.0.0.1", "ports": [3389], "protocol": "rdp"}]}, auth=AUTH, collectors=["network"])
    assert status_of(r, "127.0.0.1:3389") == "not_assessed"


def _sh_body(group, hrr=False, key_len=1120):
    import struct
    rnd = W.HRR_RANDOM if hrr else b"\x07" * 32
    ks = struct.pack(">H", group) + ((b"" if hrr else struct.pack(">H", key_len) + b"\x00" * key_len))
    exts = struct.pack(">HH", 43, 2) + b"\x03\x04" + struct.pack(">HH", 51, len(ks)) + ks
    return struct.pack(">H", 0x0303) + rnd + b"\x00" + struct.pack(">H", 0x1301) + b"\x00" + struct.pack(">H", len(exts)) + exts


def test_client_hello_carries_mlkem_sized_keyshare():
    ch = W.build_client_hello("example.test", groups=[0x11EC, 0x001D], shares=[0x11EC])
    assert len(ch) > 1184 + 32      # ML-KEM-768 encapsulation key (1184) + X25519 share present
    assert ch[0] == 22


def test_server_hello_selects_hybrid_group():
    sh = W.parse_server_hello(_sh_body(0x11EC))
    assert sh.key_share_group == 0x11EC and sh.key_share_len == 1120 and not sh.is_hrr
    assert sh.selected_version == 0x0304


def test_hrr_is_recognised_and_not_confused_with_selection():
    sh = W.parse_server_hello(_sh_body(0x11EC, hrr=True))
    assert sh.is_hrr and sh.key_share_group == 0x11EC


def test_garbage_records_do_not_crash():
    for blob in (b"", b"\x16\x03\x03\x00", b"\x15\x03\x03\x00\x02\x02\x28", b"\xff" * 64):
        W.parse_records(blob)


def test_cidr_expansion_and_wildcard_allowed_hosts(tmp_path, tls_servers):
    from pqc_atlas.collectors.netprobe import expand_hosts
    from pqc_atlas.scope import Authorization
    assert len(expand_hosts(None, {"cidr": "192.0.2.0/24"})) == 254
    with pytest.raises(ValueError):
        expand_hosts(None, {"cidr": "10.0.0.0/8"})
    a = Authorization(allowed_hosts=["*example.org"], allowed_networks=["192.0.2.0/24"])
    assert a.host_allowed("www.example.org")[0] and a.host_allowed("EXAMPLE.ORG")[0] and a.host_allowed("192.0.2.7")[0]
    assert not a.host_allowed("other.example.net")[0] and not a.host_allowed("192.0.3.7")[0]
    r = run_with(tmp_path, {"network": [{"cidr": "127.0.0.1/32", "ports": [tls_servers["classical"]], "protocol": "tls"}]},
                 auth={"active_scan": True, "authorized_by": "T", "allowed_networks": ["127.0.0.0/8"]}, collectors=["network"])
    assert r.findings


def test_each_hostname_sent_as_sni_and_the_cap_is_reported(tmp_path, env):
    """Several hostnames on one address: every one is sent as SNI (the certificate without the right SNI can be a
    default one and would give wrong findings), bounded at a sensible cap, and the cap is said, not silent."""
    import socket
    import ssl
    import threading

    c = env["certs"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(c["rsa2048"]), str(c["rsa2048_key"]))
    seen = []
    ctx.sni_callback = lambda ss, name, ctxt: seen.append(name)   # records every SNI name the client sends
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except (socket.timeout, OSError):
                continue
            try:
                conn.settimeout(3)
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except Exception:  # noqa: BLE001  raw ClientHello probes may not complete a full handshake
                pass

    threading.Thread(target=serve, daemon=True).start()
    names = [f"n{i}.example.org" for i in range(10)]
    try:
        r = run_with(tmp_path, {"network": [{"hosts": ["127.0.0.1"], "ports": [port], "protocol": "tls", "sni": {"127.0.0.1": names}}]},
                     auth={"active_scan": True, "authorized_by": "T", "allowed_hosts": ["127.0.0.1"], "allowed_ports": [port]}, collectors=["network"])
        rec = next(x for x in r.coverage if x["method"] == "net.tls_handshake")
        assert "SNI hostnames capped" in rec["reason"] and "8 of 10" in rec["reason"]   # the cap shows up in coverage
        assert set(names[:8]) <= set(seen)                       # every kept name was actually sent as SNI
        assert not set(names[8:]) & set(seen)                   # past the cap, nothing is sent
        assert status_of(r, f"127.0.0.1:{port}") == "assessed"
    finally:
        stop.set()
        srv.close()


@pytest.mark.skipif(not HYBRID_OK, reason="needs hybrid-capable server")
def test_hybrid_finding_is_explained_and_never_empty(tmp_path, tls_servers):
    """A positive observation must explain itself: non-empty priority reasons, an explicit no-action
    recommendation, and hub detail sections that are never empty. It must never claim quantum-safety."""
    r = probe(tmp_path, tls_servers["hybrid"])
    hyb = [f for f in r.findings.values() if f.algorithm == "X25519MLKEM768"]
    assert hyb, "expected the hybrid group to be negotiated"
    for f in hyb:
        assert f.priority["tier"] == "P4" and f.priority["reasons"], "positive finding must carry an explanation"
        assert "proof of what was checked, not as a problem" in " ".join(f.priority["reasons"])
        assert f.recommendations and "No action needed" in f.recommendations[0]["action"]
        assert "quantum-safe" not in str(f.priority) + str(f.recommendations)
    # every finding in the run explains itself (no empty "why" anywhere)
    assert all(f.priority["reasons"] for f in r.findings.values())
    # hub detail: why and recommended are filled for the hybrid finding
    from pqc_atlas.hub import service as S
    from pqc_atlas.hub.db import Workspace
    ws = Workspace(tmp_path / "ws")
    S.ingest_run(ws, r, "src-t", "scan", "t")
    hid = ws.one("SELECT id FROM findings WHERE algorithm='X25519MLKEM768'")["id"]
    wf = S.finding_detail(ws, hid)["why_flagged"]
    assert wf["why"] and "proof of what was checked" in wf["why"][0]
    assert wf["recommended"] and "assessed separately" in wf["recommended"][0]
    ws.close()


@pytest.mark.skipif(not HYBRID_OK, reason="needs hybrid-capable server")
def test_hybrid_caveats_reach_every_export(tmp_path, tls_servers):
    """The hybrid finding's caveats ('handshake not completed', 'selection reflects this ClientHello')
    must appear in SARIF, findings.csv, report.html and the printable report - additive columns only."""
    import json
    r = probe(tmp_path, tls_servers["hybrid"])
    from pqc_atlas.reports.exports import sarif
    from pqc_atlas.reports import render
    sj = json.loads(sarif(r))
    hy = next(x for x in sj["runs"][0]["results"] if "X25519MLKEM768" in json.dumps(x))
    lims = json.dumps(hy["properties"]["limitations"])
    assert "handshake not completed" in lims and "selection reflects this ClientHello" in lims
    html = render.html_report(r)
    assert "handshake not completed" in html and "selection reflects this ClientHello" in html
    # hub-backed exports: findings.csv and the printable report
    from pqc_atlas.hub import service as S
    from pqc_atlas.hub.db import Workspace
    from pqc_atlas.hub.vault import Vault
    from pqc_atlas.hub.server import App
    from pqc_atlas.hub.printable import html_report as printable
    ws = Workspace(tmp_path / "ws")
    S.ingest_run(ws, r, "src-t", "scan", "t")
    app = App(ws, Vault(ws), "TOK")
    _, csv_data = app.export("findings.csv")
    assert "limitations" in csv_data.splitlines()[0] and "handshake not completed" in csv_data
    p = printable(ws)
    assert "handshake not completed" in p and "selection reflects this ClientHello" in p
    ws.close()


@pytest.mark.skipif(not HYBRID_OK, reason="needs hybrid-capable server")
def test_positive_observations_never_count_as_risks(tmp_path, tls_servers):
    """The Open-findings split: observations (quantum risk AND hndl both "none") are never Risks and never
    enter hndl_high. The filter hides them on demand; unknown levels always stay visible (counted as risks)."""
    from pqc_atlas.hub import service as S
    from pqc_atlas.hub.db import Workspace
    r = probe(tmp_path, tls_servers["hybrid"])
    ws = Workspace(tmp_path / "ws")
    S.ingest_run(ws, r, "src-t", "scan", "t")
    d = S.dashboard(ws)
    assert d["hndl_high"] == 0, "a positive observation must never inflate the HNDL headline count"
    assert d["open_observations"] > 0 and d["open_risks"] > 0
    assert d["open_risks"] + d["open_observations"] == sum(d["open_by_priority"].values())   # additive split, raw total kept
    hyb_risk_rows = ws.q("SELECT id FROM findings WHERE status IN ('open','triaged','in_progress','mitigated') "
                         "AND NOT (json_extract(row_json,'$.quantum_risk')='none' AND json_extract(row_json,'$.hndl')='none') "
                         "AND algorithm='X25519MLKEM768'")
    assert hyb_risk_rows == [], "the hybrid observation must sit in Observations, never in Risks"
    # AES-256 (quantum risk none) is an observation; AES-128 (grover-reduced margin) and SHA-1 are risks
    aes256 = ws.one("SELECT COUNT(*) n FROM findings WHERE algorithm='AES' AND status NOT IN ('resolved') AND json_extract(row_json,'$.quantum_risk')='none'")
    assert aes256["n"] > 0
    all_obs = S.list_findings(ws, page_by_group=True)["items"]
    assert any(x["algorithm"] == "X25519MLKEM768" for x in all_obs)
    risks_only = S.list_findings(ws, page_by_group=True, include_observations=False)["items"]
    assert not any(x["algorithm"] == "X25519MLKEM768" and x.get("quantum_risk") == "none" for x in risks_only)
    assert any(x.get("quantum_risk") != "none" for x in risks_only)
    ws.close()


def test_suite_families_are_stable_grouped_and_discoverable(tmp_path, tls_servers):
    """Commit 4 hard rules: (a) a family's members are severity-identical so nothing weak hides;
    (b) IDs are deterministic across runs and independent of the suite list; (c) every individual suite
    stays discoverable (suites listed in the grouped finding); (e) coverage/readiness do not change."""
    r1 = probe(tmp_path, tls_servers["legacy12"])
    r2 = probe(tmp_path, tls_servers["legacy12"])
    ids1 = {f.id for f in r1.findings.values()}
    ids2 = {f.id for f in r2.findings.values()}
    assert ids1 == ids2, "same server must produce identical finding IDs across runs"
    # grouped bulk-cipher families: every individual suite name is discoverable, and each family is severity-homogeneous
    import json as _json
    for f in r1.findings.values():
        suites = [s for e in f.evidence for s in ((e.detail or {}).get("suites") or [])]
        if suites:
            assert all(s in _json.dumps(f.to_dict()) for s in suites), f"suite names must stay discoverable: {suites}"
    # the SHA-1 MAC weakness is its own P3 finding, never hidden inside a bulk-cipher P4 group
    sha1 = [f for f in r1.findings.values() if f.algorithm == "SHA-1"]
    assert sha1 and all(f.priority["tier"] == "P3" for f in sha1)
    # RSA key transport grouped, still a key-establishment finding
    rsa = [f for f in r1.findings.values() if f.algorithm == "RSA" and f.purpose.startswith("key_establishment")]
    assert rsa and any("RSA key transport" in f.title for f in rsa)
    # readiness unchanged by grouping
    from pqc_atlas.reports import core
    rd = core.readiness_by_asset(r1)
    ep = [x for x in rd if x["asset_type"] == "network_endpoint"][0]
    assert ep["coverage_status"] == "assessed" and ep["readiness_class"] in ("classical", "hybrid")


@pytest.mark.skipif(not HYBRID_OK, reason="needs hybrid-capable server")
def test_hybrid_negotiated_and_supported_merge_into_one_finding(tmp_path, tls_servers):
    """d: negotiated (net.tls_handshake) and supported (net.pq_group_probe) for the SAME group merge into one
    finding carrying both methods; groups that were only supported stay separate."""
    r = probe(tmp_path, tls_servers["hybrid"])
    hyb = [f for f in r.findings.values() if f.algorithm == "X25519MLKEM768"]
    assert len(hyb) == 1, f"negotiated and supported must merge into one finding, got {len(hyb)}"
    f = hyb[0]
    methods = set(m for e in f.evidence for m in [e.method])
    assert methods == {"net.tls_handshake", "net.pq_group_probe"}, "merged finding keeps both methods in evidence"
    assert f.usage_state == "observed_in_use" and f.priority["tier"] == "P4"


def test_family_id_independent_of_suite_list():
    """b: adding or removing a suite changes the group's details but not its ID — the ID is a function of
    (asset, family), because the suite list lives in detail/attrs which are not ID inputs."""
    from pqc_atlas.model import Observation
    from pqc_atlas.pipeline import build_findings
    from pqc_atlas.model import Asset, make_asset
    a = make_asset("network_endpoint", "127.0.0.1:443", None)
    assets = {a.id: a}
    def obs(suites):
        return Observation(asset_id=a.id, category="symmetric", algorithm="AES", method="net.tls_handshake",
                           evidence_kind="confirmed_observed", location="127.0.0.1:443", usage_state="configured",
                           api="tls.suites.cipher.AES.256.GCM", params={"key_bits": 256, "mode": "GCM"},
                           title="Cipher suites AES-256 GCM", detail={"suites": suites}, attrs={"protocol": "tls"})
    f1 = build_findings([obs(["TLS_A_SUITE", "TLS_B_SUITE"])], assets)
    f2 = build_findings([obs(["TLS_A_SUITE"])], assets)
    (f1id,) = f1.keys()
    (f2id,) = f2.keys()
    assert f1id == f2id, "same family + same asset = same ID, whatever the suite list"
    assert [e.detail.get("suites") for e in f1[f1id].evidence] != [e.detail.get("suites") for e in f2[f2id].evidence]


def test_sha1_mac_suites_group_into_one_family():
    """Grouping is a pure function of the suites: three CBC suites with SHA-1 MAC land in ONE family with all
    three suites listed - no OpenSSL dependency, same rule the live probe follows."""
    from pqc_atlas.collectors.netprobe import _collect_suite_fam
    fams = {}
    for s in ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"):
        _collect_suite_fam(fams, s)
    assert ("mac", "SHA-1") in fams and len(fams[("mac", "SHA-1")]["suites"]) == 3
    # ALL CBC suites land in ONE family (one finding: "CBC-mode cipher suites accepted"),
    # regardless of cipher or key size; the suites are the evidence
    cbc = fams.get(("cbc",))
    assert cbc and {s for s in cbc["suites"]} == {"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"}
    # a GCM suite lands in its own family, not with the CBC ones
    _collect_suite_fam(fams, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
    assert ("cipher", "AES", 256, "GCM") in fams


# ---------------------------------------------------------------- trust-path confirmation (Rule D input)
def test_tls_chain_trust_status_platform_store_vs_ca_bundle(tmp_path, env, tls_servers):
    """The second, verifying handshake records trust-path status: the self-signed fixture cert is
    not_trusted against the platform store, confirmed_trusted when the scope's ca_bundle contains it.
    The fixture cert is short-lived (365 days), so its tier must stay P3 either way (horizon gate)."""
    port = tls_servers["classical"]
    r = probe(tmp_path, port)
    certs = [f for f in r.findings.values() if f.category == "certificate"]
    assert certs, "the TLS probe must produce certificate findings"
    assert all(f.attrs.get("trust_status") == "not_trusted" for f in certs), \
        "self-signed fixture cert must not be trusted by the platform store"
    assert all(f.attrs.get("verify_error") for f in certs)
    assert all(f.priority["tier"] == "P3" for f in certs), "short-lived fixture root: horizon gate keeps it P3"

    r2 = run_with(tmp_path, {"network": [{"host": "127.0.0.1", "ports": [port], "protocol": "tls"}]}, auth=AUTH,
                  collectors=["network"], run_extra={"ca_bundle": str(env["certs"]["rsa2048"])})
    certs2 = [f for f in r2.findings.values() if f.category == "certificate"]
    assert certs2 and all(f.attrs.get("trust_status") == "confirmed_trusted" for f in certs2), \
        "with the fixture cert in the ca_bundle the chain validates"
    assert all("trust store" in (f.attrs.get("trust_basis") or "") for f in certs2)
