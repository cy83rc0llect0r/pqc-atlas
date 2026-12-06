import ssl

from pqc_atlas import kb
from pqc_atlas.collectors import x509

import envgen


def test_normalize_known():
    assert kb.normalize("RSA-2048")[0] == "RSA" and kb.normalize("RSA-2048")[1].get("key_bits") == 2048
    a, p = kb.normalize("AES-256-GCM")
    assert a == "AES" and p.get("key_bits") == 256
    assert kb.normalize("ML-KEM-768")[0] == "ML-KEM-768"
    assert kb.normalize("sntrup761x25519-sha512@openssh.com")[0] != kb.UNKNOWN


def test_prestandard_is_not_standard():
    a, _ = kb.normalize("kyber768")
    assert a == "Kyber-prestandard"
    assert kb.get(a)["std_status"] != "standardized"


def test_unknown_is_unknown_never_guessed():
    assert kb.normalize("frobnicate-9000")[0] == kb.UNKNOWN


def test_library_capability_is_capability_only():
    assert kb.library_pqc_capability("openssl", "3.0.11")[0] == "not_capable"
    assert kb.library_pqc_capability("openssl", "3.5.0")[0] == "capable"
    assert kb.library_pqc_capability("some-unlisted-crypto-lib", "1.0")[0] == "unknown"


def test_cipher_suite_decompose():
    d = kb.decompose_cipher_suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
    assert d["kex"] == "ECDHE" and d["auth"] == "RSA" and not d["tls13"]
    d = kb.decompose_cipher_suite("TLS_RSA_WITH_AES_128_CBC_SHA")
    assert d["kex"] == "RSA"


def test_x509_real_certs(env):
    c = x509.parse_certificate(x509.pem_certs(env["certs"]["rsa2048"].read_text())[0])
    assert c.key_algorithm == "RSA" and c.key_params["key_bits"] == 2048 and c.sig_params.get("hash") == "SHA-256"
    c = x509.parse_certificate(x509.pem_certs(env["certs"]["ecp256"].read_text())[0])
    assert c.key_params.get("curve") in ("P-256", "secp256r1")
    c = x509.parse_certificate(x509.pem_certs(env["certs"]["rsa1024_sha1"].read_text())[0])
    assert c.key_params["key_bits"] == 1024 and c.sig_params["hash"] == "SHA-1"


def test_x509_pq_oid_cert(env):
    c = x509.parse_certificate(x509.pem_certs(env["certs"]["mldsa65"].read_text())[0])
    assert c.sig_algorithm == "ML-DSA-65" and c.key_algorithm == "ML-DSA-65"


def test_x509_unknown_oid_reported_not_guessed():
    der = envgen.fake_cert("x", "1.2.3.4.5.6", "1.2.3.4.5.7", 64, 64)
    c = x509.parse_certificate(der)
    assert c.unknown_oids


def test_x509_garbage_does_not_crash():
    for blob in (b"", b"\x30\x03\x02\x01", b"\xff" * 50, b"\x30\x82\xff\xff" + b"\x00" * 10):
        try:
            x509.parse_certificate(blob)
        except x509.DERError:
            pass
