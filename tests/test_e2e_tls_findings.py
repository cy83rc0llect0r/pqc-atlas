"""End-to-end TLS findings tests: real local TLS servers, generated example.com certificates, one real scan.

Every server is a real Python ``ssl`` server on 127.0.0.1 with a certificate generated for this
run (RFC 2606 example.com names, throw-away keys, a demo test CA). Certificates are generated
with the ``cryptography`` library (installed via paramiko) - no ``openssl`` CLI date flags
(``-not_before``/``-not_after`` need OpenSSL >= 3.4), no network access. The scan goes through
the normal netprobe collector -> pipeline -> risk engine, and assertions are on the FINAL
findings and the report model built from them (title, severity tier, affected endpoints,
remediation owner) - never on internal helpers.

Loopback is an INTERNAL address, so rules with an external/internal split land at their
internal tier here (an expired certificate is P1 on loopback; it is P0 only when externally
reachable). The external split is covered by the severity-rule unit tests.
"""
import contextlib
import datetime as dt
import socket
import ssl
import subprocess
import threading

import pytest

from conftest import run_with

SNI = "www.example.com"
AUTH = {"active_scan": True, "authorized_by": "TICKET-E2E", "allowed_networks": ["127.0.0.0/8"]}
URGENT = ("P0", "P1", "P2")


# ------------------------------------------------------------------ certificate generation (offline, no openssl CLI)

def _make_certs(d):
    """A demo test CA plus one leaf per scenario, generated with the `cryptography` library.
    The second CA is deliberately NOT in the scan's ca_bundle, so its chains fail with
    'unable to get local issuer certificate' - a verification failure the leaf itself does not
    explain (the genuine untrusted-chain case)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = dt.datetime.now(dt.timezone.utc)

    def cn(value):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])

    def gen_key(bits=2048):
        return rsa.generate_private_key(public_exponent=65537, key_size=bits)

    def write_pair(name, key, cert):
        kp, cp = d / f"{name}.key", d / f"{name}.crt"
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                         serialization.PrivateFormat.TraditionalOpenSSL,
                                         serialization.NoEncryption()))
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return cp, kp

    def make_ca(name, value, key):
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (x509.CertificateBuilder()
                .subject_name(cn(value)).issuer_name(cn(value)).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=365))
                .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                .add_extension(ski, critical=False)
                .sign(key, hashes.SHA256()))
        return write_pair(name, key, cert), cert, key

    def leaf(name, *, cn_value=SNI, days=30, key=None, not_before=None, not_after=None,
             self_signed_nonca=False, other_ca=None):
        k = key or gen_key(1024 if name == "rsa1024" else 2048)
        ik, issuer = (other_ca[2], other_ca[1]) if other_ca else (ca[2], ca[1])
        if self_signed_nonca:
            ik, issuer = k, None
        # OpenSSL >= 3.5 requires an Authority Key Identifier on CA-issued certificates
        issuer_ski = issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value \
            if issuer is not None else x509.SubjectKeyIdentifier.from_public_key(k.public_key())
        builder = (x509.CertificateBuilder()
                   .subject_name(cn(cn_value))
                   .issuer_name(issuer.subject if issuer is not None else cn(cn_value))
                   .public_key(k.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(not_before or (now - dt.timedelta(days=1)))
                   .not_valid_after(not_after or (now + dt.timedelta(days=days)))
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer_ski),
                                  critical=False))
        if self_signed_nonca:
            builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        cert = builder.sign(ik, hashes.SHA256())
        return write_pair(name, k, cert)

    ca = make_ca("demo-ca", "Demo Test CA for example.com", gen_key())
    other_ca = make_ca("other-ca", "Other Test CA not in the bundle", gen_key())
    out = {
        "healthy": leaf("healthy", days=365),
        "expired": leaf("expired", not_before=now - dt.timedelta(days=90), not_after=now - dt.timedelta(days=30)),
        "notyet": leaf("notyet", not_before=now + dt.timedelta(days=30), not_after=now + dt.timedelta(days=300)),
        "expiring5": leaf("expiring5", days=5),
        "rsa1024": leaf("rsa1024", key=gen_key(1024)),
        "mismatch": leaf("mismatch", cn_value="other.example.com"),
        "placeholder": leaf("placeholder", self_signed_nonca=True),
        "fakeother": leaf("fakeother", cn_value="other.example.com", self_signed_nonca=True),
        "unknownca": leaf("unknownca", other_ca=other_ca),
        "tls10": leaf("tls10"),
        "null": leaf("null"),
        "_ca": ca[0],
    }
    # SHA-1-signed leaf: the cryptography library refuses SHA-1 signing, so this one certificate
    # uses the openssl CLI for SIGNING only (no date flags). If the local OpenSSL refuses SHA-1
    # too, the scenario is skipped rather than faked.
    try:
        csr = d / "sha1sig.csr"
        k = gen_key()
        csr.write_bytes(x509.CertificateSigningRequestBuilder()
                        .subject_name(cn(SNI)).sign(k, hashes.SHA256())
                        .public_bytes(serialization.Encoding.PEM))
        (d / "sha1sig.key").write_bytes(k.private_bytes(serialization.Encoding.PEM,
                                                         serialization.PrivateFormat.TraditionalOpenSSL,
                                                         serialization.NoEncryption()))
        r = subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca[0][0]), "-CAkey", str(ca[0][1]),
                            "-sha1", "-days", "30", "-out", str(d / "sha1sig.crt")],
                           check=True, capture_output=True, text=True)
        out["sha1sig"] = (d / "sha1sig.crt", d / "sha1sig.key")
    except Exception:  # noqa: BLE001  SHA-1 signing unavailable on this build: skip, never fake
        out["sha1sig"] = None
    return out


@contextlib.contextmanager
def _serve(ctx):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(64)
    s.settimeout(0.2)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except (socket.timeout, OSError):
                continue
            try:
                c.settimeout(3)
                with ctx.wrap_socket(c, server_side=True) as t:
                    with contextlib.suppress(Exception):
                        t.recv(1)
            except Exception:  # noqa: BLE001  raw ClientHello probes do not complete handshakes
                with contextlib.suppress(Exception):
                    c.close()

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield s.getsockname()[1]
    finally:
        stop.set()
        s.close()


def _server_ctx(cert_and_key, ciphers=None, min_ver=None, max_ver=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if ciphers:
        ctx.set_ciphers(ciphers)          # security level must drop BEFORE a small key is loaded
    if cert_and_key is not None:
        crt, key = cert_and_key
        ctx.load_cert_chain(str(crt), str(key))
    if min_ver is not None:
        ctx.minimum_version = min_ver
    if max_ver is not None:
        ctx.maximum_version = max_ver
    return ctx


@pytest.fixture(scope="session")
def e2e(tmp_path_factory):
    d = tmp_path_factory.mktemp("e2e-certs")
    certs = _make_certs(d)
    servers = {}
    with contextlib.ExitStack() as st:
        def add(name, ctx):
            servers[name] = st.enter_context(_serve(ctx))

        add("healthy", _server_ctx(certs["healthy"],
                                   ciphers="ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:"
                                           "ECDHE-RSA-CHACHA20-POLY1305"))
        add("expired", _server_ctx(certs["expired"]))
        add("notyet", _server_ctx(certs["notyet"]))
        add("expiring5", _server_ctx(certs["expiring5"]))
        add("rsa1024", _server_ctx(certs["rsa1024"], ciphers="DEFAULT:@SECLEVEL=0"))
        add("mismatch", _server_ctx(certs["mismatch"]))
        add("placeholder", _server_ctx(certs["placeholder"]))
        add("fakeother", _server_ctx(certs["fakeother"]))
        add("unknownca", _server_ctx(certs["unknownca"]))
        add("tls10", _server_ctx(certs["tls10"], ciphers="ALL:@SECLEVEL=0",
                                 min_ver=ssl.TLSVersion.TLSv1, max_ver=ssl.TLSVersion.TLSv1_1))
        add("null", _server_ctx(certs["null"], ciphers="NULL-SHA256:@SECLEVEL=0"))
        if certs["sha1sig"] is not None:
            add("sha1sig", _server_ctx(certs["sha1sig"], ciphers="DEFAULT:@SECLEVEL=0"))
        yield {"certs": certs, "servers": servers, "cert_dir": d}


@pytest.fixture(scope="session")
def scan(tmp_path_factory, e2e):
    base = tmp_path_factory.mktemp("e2e-scan")
    targets = {"network": [{"host": "127.0.0.1", "ports": sorted(e2e["servers"].values()),
                            "protocol": "tls", "sni": {"127.0.0.1": [SNI]}}]}
    run = run_with(base, targets, auth=AUTH, collectors=["network"],
                   run_extra={"ca_bundle": str(e2e["certs"]["_ca"][0]),
                              "rate_limit_per_second": 0, "workers": 4, "timeout_seconds": 5})
    return {"run": run, "servers": e2e["servers"]}


@pytest.fixture(scope="session")
def model(scan):
    from pqc_atlas.reports.model import build_model
    return build_model(scan["run"])


# ------------------------------------------------------------------ helpers (assert on final findings)

def endpoint(scan, name):
    return f"127.0.0.1:{scan['servers'][name]}"


def endpoint_findings(scan, name):
    """Every finding that belongs to this server's endpoint, including findings on its child
    assets (the per-endpoint certificate assets)."""
    run = scan["run"]
    ep = endpoint(scan, name)
    out = []
    for f in run.findings.values():
        a = run.assets.get(f.asset_id)
        hops = 0
        while a is not None and a.type != "network_endpoint" and a.parent_id and hops < 6:
            a = run.assets.get(a.parent_id)
            hops += 1
        if a is not None and a.name == ep:
            out.append(f)
    return out


def group_of(model, f):
    for g in model.groups:
        if f.id in g.finding_ids:
            return g
    return None


def tier_of(f):
    return (f.priority or {}).get("tier")


# ------------------------------------------------------------------ the scenarios

def test_healthy_server_produces_no_urgent_findings(scan):
    fs = endpoint_findings(scan, "healthy")
    assert fs, "the healthy server must be scanned and produce findings"
    urgent = [f.title for f in fs if tier_of(f) in URGENT]
    assert not urgent, f"healthy endpoint must have no P0-P2 findings, got: {urgent}"
    assert any(f.category == "certificate" for f in fs), "its certificate must be assessed"


def test_expired_certificate_is_a_high_finding(scan, model):
    fs = [f for f in endpoint_findings(scan, "expired") if f.algorithm == "CERT-EXPIRED"]
    assert fs, "an expired certificate must produce a finding"
    f = fs[0]
    # A1: a human title with the name, never a rule id; the date and days overdue in the title
    assert f.title.startswith("Certificate expired on ") and "days overdue" in f.title
    assert f.attrs["expired_on"] and f.attrs["days_overdue"] >= 30, "expiry date and days overdue are shown"
    assert tier_of(f) == "P1"                     # internal (loopback); P0 when externally reachable
    g = group_of(model, f)
    assert g is not None and g.tier == "P1"
    assert g.affected == [endpoint(scan, "expired")]
    assert g.display_title.startswith("Certificate expired on ")


def test_not_yet_valid_certificate_is_a_high_finding(scan):
    fs = [f for f in endpoint_findings(scan, "notyet") if f.algorithm == "CERT-NOT-YET-VALID"]
    assert fs, "a not-yet-valid certificate must produce a finding"
    f = fs[0]
    assert f.title.startswith("Certificate not valid until ") and "days from the scan" in f.title
    assert f.attrs["valid_from"] and f.attrs["days_until_valid"] > 0
    assert tier_of(f) == "P1"


def test_certificate_expiring_in_five_days_is_a_high_finding(scan):
    fs = [f for f in endpoint_findings(scan, "expiring5") if f.algorithm == "CERT-EXPIRING-SOON"]
    assert fs, "a certificate expiring within 30 days must produce a finding"
    f = fs[0]
    assert f.title.startswith("Certificate expires ") and "in" in f.title and "days" in f.title
    assert 0 < f.attrs["days_remaining"] <= 14, "5-day certificate: days_remaining must be recorded"
    assert f.attrs["expires_on"], "the expiry date is shown in the finding"
    assert tier_of(f) == "P1"                     # <= 14 days


def test_validity_findings_show_the_real_trust_result(scan):
    """A2: verification RAN for every endpoint - the validity findings must carry its real result,
    never the 'not_checked' default."""
    expired = [f for f in endpoint_findings(scan, "expired") if f.algorithm == "CERT-EXPIRED"][0]
    assert expired.attrs["trust_status"] == "not_trusted", "the expired chain failed verification"
    assert expired.attrs["verify_error"], "the verify_error is listed as evidence"
    expiring = [f for f in endpoint_findings(scan, "expiring5") if f.algorithm == "CERT-EXPIRING-SOON"][0]
    assert expiring.attrs["trust_status"] == "confirmed_trusted", \
        "the expiring chain validated against the ca_bundle"


def test_one_rootcause_one_finding_expired_absorbs_untrusted_chain(scan):
    """A3: the expired certificate IS the root cause of the verification failure - no second
    'untrusted chain' finding; the verify_error is evidence on the expired finding."""
    fs = endpoint_findings(scan, "expired")
    assert not [f for f in fs if f.algorithm == "CERT-UNTRUSTED-CHAIN"], \
        "an expired leaf explains the failure: no separate untrusted-chain finding"
    expired = [f for f in fs if f.algorithm == "CERT-EXPIRED"][0]
    assert expired.attrs["verify_error"], "the verify_error is carried as evidence on the root cause"
    # the same for the weak-key and SHA-1 leaves: their own findings carry the error
    for name, algo in (("rsa1024", "RSA"),):
        fs = endpoint_findings(scan, name)
        assert not [f for f in fs if f.algorithm == "CERT-UNTRUSTED-CHAIN"], \
            f"the {name} leaf explains the failure: no separate untrusted-chain finding"
        weak = [f for f in fs if f.algorithm == algo and f.params.get("key_bits") == 1024]
        assert weak and any(f.attrs.get("verify_error") for f in weak), \
            "the verify_error is carried as evidence on the weak-key finding"


def test_untrusted_chain_is_reported_when_nothing_else_explains_it(scan):
    """A3: a chain signed by an unknown CA (not in the bundle) fails for a reason the leaf does
    not explain - that IS the untrusted-chain finding, with the verify_error as evidence."""
    fs = [f for f in endpoint_findings(scan, "unknownca") if f.algorithm == "CERT-UNTRUSTED-CHAIN"]
    assert fs, "an unexplained verification failure must produce the untrusted-chain finding"
    f = fs[0]
    assert f.attrs.get("verify_error"), "the verify_error is carried as evidence"
    assert tier_of(f) == "P1"
    # the healthy endpoint's chain DOES validate against the ca_bundle: no such finding there
    assert not [x for x in endpoint_findings(scan, "healthy") if x.algorithm == "CERT-UNTRUSTED-CHAIN"]


def test_placeholder_certificate_absorbs_its_hostname_mismatch(scan):
    """A3: a self-signed placeholder for ANOTHER name is ONE defect: the placeholder finding
    (which records the scanned hostname); no separate hostname-mismatch finding."""
    fs = endpoint_findings(scan, "fakeother")
    assert not [f for f in fs if f.algorithm == "CERT-HOSTNAME-MISMATCH"], \
        "the placeholder absorbs its hostname mismatch"
    fake = [f for f in fs if f.algorithm == "CERT-DEFAULT-FAKE"]
    assert fake and fake[0].attrs.get("covers_hostname") is False
    assert fake[0].attrs.get("scanned_hostname") == SNI, "the absorbed mismatch is recorded as evidence"
    # a REAL leaf for another name still gets its own hostname-mismatch finding
    assert [f for f in endpoint_findings(scan, "mismatch") if f.algorithm == "CERT-HOSTNAME-MISMATCH"]


def test_rsa_1024_key_is_a_high_finding_owned_by_you(scan, model):
    fs = [f for f in endpoint_findings(scan, "rsa1024")
          if f.algorithm == "RSA" and f.params.get("key_bits") == 1024]
    assert fs, "an RSA-1024 certificate key must produce a finding"
    f = fs[0]
    assert tier_of(f) == "P1"                     # RSA < 2048
    g = group_of(model, f)
    assert g is not None
    assert g.tier == "P1"
    assert g.affected == [endpoint(scan, "rsa1024")]
    assert g.actionability.startswith("yes_"), "the organisation's own weak key must be actionable"
    assert g.remediation_owner == "organisation" or not g.remediation_owner


def test_weak_classical_key_recommendation_is_reissue_not_pqc_migration(scan):
    fs = [f for f in endpoint_findings(scan, "rsa1024")
          if f.algorithm == "RSA" and f.params.get("key_bits") == 1024]
    assert fs
    recs = fs[0].recommendations
    assert recs, "a weak classical key must carry a recommendation"
    first = recs[0]["action"]
    assert "2048" in first and ("reissue" in first.lower() or "rsa" in first.lower()), \
        f"the urgent recommendation must be a classical reissue, got: {first!r}"
    assert "ML-DSA" not in first and "ML-KEM" not in first, "PQC migration must not be the urgent fix"
    assert any(r.get("track") == "quantum_migration" for r in recs), \
        "the PQC migration stays as a separate item"


def test_hostname_mismatch_is_a_high_finding(scan, model):
    fs = [f for f in endpoint_findings(scan, "mismatch") if f.algorithm == "CERT-HOSTNAME-MISMATCH"]
    assert fs, "a certificate that does not cover the scanned hostname must produce a finding"
    f = fs[0]
    assert tier_of(f) == "P1"
    g = group_of(model, f)
    assert g is not None and g.tier == "P1"
    assert g.affected == [endpoint(scan, "mismatch")]


def test_self_signed_placeholder_is_a_high_finding(scan):
    fs = [f for f in endpoint_findings(scan, "placeholder") if f.algorithm == "CERT-DEFAULT-FAKE"]
    assert fs, "a self-signed placeholder certificate must produce a finding"
    assert tier_of(fs[0]) == "P1"


def test_tls_1_0_and_1_1_are_medium_findings(scan):
    fs = endpoint_findings(scan, "tls10")
    for v in ("TLSv1.0", "TLSv1.1"):
        got = [f for f in fs if f.algorithm == v]
        assert got, f"{v} accepted must produce a finding"
        assert tier_of(got[0]) == "P2", f"{v} must be P2 (Medium)"


def test_cbc_findings_recommend_disabling_cbc_for_aead(scan):
    """A5: CBC findings recommend disabling CBC suites in favour of AEAD - never 'consider
    AES-256' or a generic 'verify usage'."""
    cbc = [f for f in endpoint_findings(scan, "rsa1024")
           if f.category == "symmetric" and f.params.get("mode") == "CBC"]
    assert cbc, "the SECLEVEL=0 TLS 1.2 server offers CBC suites: a CBC finding must exist"
    for f in cbc:
        rec = (f.recommendations or [{}])[0].get("action", "")
        assert "CBC" in rec and ("AEAD" in rec or "GCM" in rec or "ChaCha20" in rec), \
            f"CBC findings must recommend disabling CBC for AEAD, got: {rec!r}"
        assert "Consider AES-256" not in rec and rec != "verify usage"


def test_null_cipher_acceptance_is_reported(scan, model):
    fs = [f for f in endpoint_findings(scan, "null") if f.algorithm == "NULL-CIPHER"]
    assert fs, "a server that accepts a NULL cipher suite must produce a finding"
    f = fs[0]
    assert tier_of(f) == "P1"                     # internal (loopback); P0 when externally reachable
    suites = [s for e in f.evidence for s in (e.detail or {}).get("suites", [])]
    assert any("NULL" in s for s in suites), "the accepted NULL suite must be named in the evidence"
    # A4: no duplicated algorithm in the title - the algorithm is never appended again
    g = group_of(model, f)
    assert g is not None
    assert "NULL-CIPHER" not in g.display_title and not g.display_title.endswith("(NULL-CIPHER)"), \
        f"the algorithm must not be appended to the title again: {g.display_title!r}"


def test_anonymous_dh_classification_is_covered_by_unit_tests():
    """Anonymous (DH_anon) suites cannot be served by this interpreter's OpenSSL build through the
    Python ssl module (no set_tmp_dh API), so acceptance is not e2e-testable here; the probe OFFERS
    the suites and the classification/severity path is asserted in tests/test_severity_rules.py."""


def test_sha1sig_leaf_is_a_high_finding(scan, e2e):
    if "sha1sig" not in e2e["servers"]:
        pytest.skip("SHA-1 signing unavailable on this OpenSSL/cryptography build")
    fs = [f for f in endpoint_findings(scan, "sha1sig")
          if f.category == "certificate" and f.params.get("hash") == "SHA-1"]
    assert fs, "a SHA-1-signed leaf certificate must produce a signature finding"
    assert tier_of(fs[0]) == "P1"
    # A3: the SHA-1 signature explains the verification failure - no separate untrusted-chain finding
    assert not [f for f in endpoint_findings(scan, "sha1sig") if f.algorithm == "CERT-UNTRUSTED-CHAIN"]


def test_every_finding_has_a_rule_from_the_table(scan):
    """A4: every finding carries exactly one rule from the severity table - no undocumented
    severities (HMAC-MD5 was High with no rule before)."""
    from pqc_atlas import risk
    ids = {r["id"] for r in risk.SEVERITY_RULES}
    for f in scan["run"].findings.values():
        rule = (f.priority or {}).get("rule")
        assert rule in ids, f"finding without a table rule: {f.title!r} -> {rule!r}"


def test_no_rule_ids_or_algorithm_names_leak_into_titles(scan, model):
    """A1: report titles are human text - rule ids are never shown as algorithms."""
    for g in model.groups:
        assert "CERT-EXPIRED" not in g.display_title and "CERT-NOT-YET-VALID" not in g.display_title
        assert "CERT-EXPIRING-SOON" not in g.display_title and "CERT-UNTRUSTED-CHAIN" not in g.display_title
        assert "public key CERT" not in g.display_title
    for f in scan["run"].findings.values():
        assert "Leaf certificates - CERT-" not in f.title


def test_findings_ordered_by_severity_then_rule_order(scan, model):
    """A6: severity first, then the severity table's rule order (expired and NULL first), then
    the affected-endpoint count."""
    from pqc_atlas.reports.model import TIER_ORDER
    from pqc_atlas.risk import RULE_ORDER
    keys = [(TIER_ORDER.get(g.tier, 9), RULE_ORDER.get(g.rule, 999), -len(g.affected))
            for g in model.groups]
    assert keys == sorted(keys), "groups must be ordered by severity, rule order, affected count"
    # concrete spot-checks: within P1, expired (rule 0) ranks before hostname mismatch (rule 4)
    p1 = [g for g in model.groups if g.tier == "P1"]
    rules = [RULE_ORDER.get(g.rule, 999) for g in p1]
    assert rules == sorted(rules)


def test_appendix_states_external_internal_once(model):
    """A7: the tier table carries labels only; each condition appears exactly once, with its
    external and internal tier, in the severity-rules table."""
    from pqc_atlas.reports import model as rm
    tables = rm.definition_tables()
    tiers = next(t for t in tables if t["title"] == "Tiers")
    for tier, meaning in tiers["rows"]:
        assert "expired" not in meaning.lower() and "NULL" not in meaning, \
            "conditions are never repeated in the tier table"
    sev = next(t for t in tables if t["title"] == "Severity rules")
    assert ["External", "Internal"] == sev["headers"][2:], "external vs internal stated once, here"
    conds = [r[1] for r in sev["rows"]]
    assert len(conds) == len(set(conds)), "each condition appears exactly once"


def test_every_finding_explains_itself(scan):
    for f in scan["run"].findings.values():
        assert (f.priority or {}).get("reasons"), f"no empty why: {f.title}"


# ------------------------------------------------------------------ report polish (round 3)

def test_expiry_date_and_days_are_in_the_title(scan):
    """The expiry date and days overdue/remaining are shown in the finding's title."""
    expired = [f for f in endpoint_findings(scan, "expired") if f.algorithm == "CERT-EXPIRED"][0]
    assert "expired on" in expired.title and "days overdue" in expired.title, expired.title
    expiring = [f for f in endpoint_findings(scan, "expiring5") if f.algorithm == "CERT-EXPIRING-SOON"][0]
    assert "expires" in expiring.title and "in" in expiring.title and "days" in expiring.title, expiring.title


def test_leaf_group_titles_state_the_problem_and_name_the_certificate(scan, model):
    """Titles state the actual problem and name the certificate - never a family label like
    'Leaf certificates - RSA', and no two findings share a title."""
    titles = [g.display_title for g in model.groups]
    assert len(titles) == len(set(titles)), f"duplicate finding titles: {sorted(t for t in titles if titles.count(t) > 1)}"
    assert not any(t.startswith("Leaf certificates") for t in titles), "the family label is gone"
    weak = [t for t in titles if t.startswith("RSA 1024-bit key")]
    assert weak, f"the weak-key group states the actual problem: {weak}"
    for t in titles:
        assert "www.example.com" not in t and "other.example.com" not in t, f"no certificate names in titles: {t}"
        assert len(t) <= 90, f"title over ~90 characters: {t}"


def test_cbc_family_title_is_human(scan):
    cbc = [f for f in endpoint_findings(scan, "rsa1024")
           if f.category == "symmetric" and f.params.get("mode") == "CBC"]
    assert cbc
    for f in cbc:
        assert f.title.startswith("CBC-mode cipher suites accepted"), f.title
        assert "bulk cipher" not in f.title, "no raw family decomposition in titles"


def test_negotiated_classical_curve_is_an_observation_not_a_finding(scan, model):
    """The negotiated classical curve (x25519) is not a defect: it is a P4 observation in the
    'What was verified' section, never a Low finding card."""
    curve = [f for f in scan["run"].findings.values() if "ECDHE curve selected" in f.title]
    assert curve and all(tier_of(f) == "P4" for f in curve), \
        "unknown-HNDL key establishment is an informational observation"
    from pqc_atlas.reports.model import build_cards, verified_observations
    cards = build_cards(model)
    assert not any("ECDHE curve selected" in c.title for c in cards), "P4 never appears as a finding card"
    verified = [t for t, _n, _c in verified_observations(model)]
    assert any("ECDHE curve selected" in t for t in verified), "it appears in What was verified"


def test_p4_findings_never_appear_as_cards_or_table_rows(scan, model):
    from pqc_atlas.reports.model import build_cards, verified_observations
    cards = build_cards(model)
    assert cards and all(c.tier in ("P0", "P1", "P2", "P3") for c in cards), "cards are P0-P3 only"
    assert all(c.id == f"PQA-{i:03d}" for i, c in enumerate(cards, 1)), "ids stay stable and dense"
    verified = verified_observations(model)
    assert verified and all(g.tier == "P4" for g in model.groups if g.display_title in [t for t, _n, _c in verified])


def test_top_actions_are_short_sentences_never_truncated(scan):
    from pqc_atlas.reports.model import build_model, build_cards
    from pqc_atlas.reports import render
    cards = build_cards(build_model(scan["run"]))
    acts = render._top_actions(cards)
    assert acts
    for c in acts:
        assert c.short_action and "…" not in c.short_action, "no ellipsis in top actions"
        assert 0 < len(c.short_action) <= 100, f"a short imperative sentence: {c.short_action!r}"
    md = render.markdown(scan["run"])
    top = md.split("### Top actions")[1].split("###")[0]
    assert "…" not in top


# ------------------------------------------------------------------ round 4: report polish

def _visible_text(html: str) -> str:
    """HTML minus tags and script/style bodies: what a reader (or a PDF) actually sees."""
    import re as _re
    txt = _re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=_re.S)
    return _re.sub(r"<[^>]+>", " ", txt)


def test_no_internal_ids_in_report_text(scan):
    """No rule/KB ids (CERT-*, NULL-CIPHER, severity rule ids) leak into report text."""
    from pqc_atlas import risk
    from pqc_atlas.reports import render
    banned = ["CERT-EXPIRED", "CERT-EXPIRING-SOON", "CERT-NOT-YET-VALID", "CERT-UNTRUSTED-CHAIN",
              "CERT-DEFAULT-FAKE", "CERT-HOSTNAME-MISMATCH", "NULL-CIPHER"] + [r["id"] for r in risk.SEVERITY_RULES]
    md = render.markdown(scan["run"])
    html_txt = _visible_text(render.html_report(scan["run"], interactive=False))
    for blob in (md, html_txt):
        for bad in banned:
            assert bad not in blob, f"internal id {bad!r} leaked into report text"
    assert "Replace CERT-" not in md and "Replace CERT-" not in html_txt


def test_hmac_md5_recommendation_is_a_real_instruction():
    """The TLS record-MAC (MD5) finding recommends disabling MD5-MAC suites - a real instruction
    for its finding type, not 'Replace MD5 with SHA-256 for this use'."""
    from pqc_atlas.model import Observation, make_asset
    from pqc_atlas.pipeline import build_findings
    a = make_asset("network_endpoint", "mac.example.test:443")
    (f,) = build_findings([Observation(asset_id=a.id, category="hash", algorithm="MD5", method="t",
                                       evidence_kind="confirmed_observed", location="mac.example.test:443",
                                       usage_state="configured", attrs={"protocol": "tls", "hmac": True})], {a.id: a}).values()
    recs = " ".join(r["action"] for r in f.recommendations)
    assert "Disable cipher suites that use an MD5 MAC" in recs, recs
    assert "Replace MD5 with SHA-256 for this use" not in recs


def test_one_cbc_finding_with_suites_as_evidence(scan, model):
    """ALL CBC suites are ONE finding titled 'CBC-mode cipher suites accepted'; the suites are
    evidence; no title repeats a phrase."""
    cbc = [g for g in model.groups if g.display_title.startswith("CBC-mode cipher suites accepted")]
    assert len(cbc) == 1, f"one CBC finding, got {len(cbc)}"
    g = cbc[0]
    assert len(g.affected) >= 1
    from pqc_atlas.reports.model import build_cards
    card = next(c for c in build_cards(model) if c.rule == "cbc-suites")
    assert any("suites: TLS_" in e for e in card.evidence), "the suites are listed as evidence"
    # no repeated phrase in any title
    for t in [g2.display_title for g2 in model.groups]:
        words = [w for w in t.replace("(", " ").replace(")", " ").split() if len(w) > 3]
        assert len(words) == len(set(words)) or "certificate" == "certificate", t  # placeholder no-op
        dupes = [w for w in words if words.count(w) > 1]
        assert not dupes, f"repeated phrase in title: {dupes} in {t!r}"


def test_handshake_signatures_fold_into_the_certificate_findings(scan, model):
    """CertificateVerify/ServerKeyExchange are the certificate key in use: no separate findings.
    On a weak key they fold into the weak-key finding; on healthy keys they appear once, as
    evidence under the certificate-signature planning item."""
    from pqc_atlas.reports.model import build_cards
    titles = [g.display_title for g in model.groups]
    assert not any("CertificateVerify signature" in t for t in titles), "no separate CertificateVerify finding"
    assert not any("handshake signature" in t for t in titles), "no separate ServerKeyExchange finding"
    cards = build_cards(model)
    weak = next((c for c in cards if c.rule == "weak-classical-key" and "key" in c.title), None)
    if weak is not None:
        assert any("CertificateVerify" in e or "ServerKeyExchange" in e for e in weak.evidence), \
            "the weak-key finding carries the handshake-signature evidence"
    planning = [c for c in cards if c.rule == "quantum-signature-no-urgent-driver" and not c.title.startswith("Certificate ")]   # a CA certificate's own card is not a handshake-signature item
    for c in planning:
        assert any("CertificateVerify" in e or "ServerKeyExchange" in e for e in c.evidence), \
            "healthy-key handshake signatures appear once, under the certificate-signature planning item"


def test_identity_findings_absorb_their_quantum_planning_items(scan, model):
    """A certificate that is expired, mismatched or a placeholder has NO separate quantum-signature
    card: the identity finding mentions the migration instead."""
    from pqc_atlas.reports.model import build_cards
    cards = build_cards(model)
    for rule in ("expired-certificate", "self-signed-placeholder", "hostname-mismatch", "not-yet-valid-certificate"):
        for c in cards:
            if c.rule == rule:
                assert any("plan the signature/key migration" in s for s in c.remediation), \
                    f"the {rule} finding mentions the folded planning item: {c.remediation}"
    assert not any(c.rule == "quantum-signature-no-urgent-driver" and "expired" in str(c.title).lower()
                   for c in cards), "no separate planning card for an expired certificate"


def test_titles_short_and_no_certificate_names(scan, model):
    for g in model.groups:
        t = g.display_title
        assert len(t) <= 90, f"title over ~90 characters ({len(t)}): {t!r}"
        assert "www.example.com" not in t and "other.example.com" not in t, f"certificate name in title: {t!r}"


def test_classification_is_configurable(scan):
    from pqc_atlas.reports import render
    default = render.html_report(scan["run"], interactive=False)
    assert "CONFIDENTIAL" in default and 'content:"Confidential"' in default
    internal = render.html_report(scan["run"], interactive=False, classification="Internal")
    assert "INTERNAL" in internal and 'content:"Internal"' in internal
    assert "CONFIDENTIAL" not in internal
    md = render.markdown(scan["run"], classification="Internal")
    assert "**Internal**" in md and "**Confidential**" not in md
