"""Unit tests for SSH algorithm classification (collectors.netprobe.ssh_algo)."""

from pqc_atlas import kb
from pqc_atlas.collectors.netprobe import ssh_algo

CERT_FLAG = ("none", "SSH certificate host key (CA-signed)")


def kex(name):
    return ssh_algo(name, "kex")


def host_key(name):
    return ssh_algo(name, "host_key")


# --- key exchange ---------------------------------------------------------------------


def test_group_exchange_keeps_negotiated_group_advisory():
    algo, params, flags = kex("diffie-hellman-group-exchange-sha256")
    assert algo == "DH"
    assert params == {}
    assert ("low", "DH group-exchange: group size negotiated per connection") in flags


def test_group_exchange_sha1_also_flags_sha1():
    algo, _params, flags = kex("diffie-hellman-group-exchange-sha1")
    assert algo == "DH"
    assert ("medium", "SHA-1 based key exchange") in flags
    assert ("low", "DH group-exchange: group size negotiated per connection") in flags


def test_fixed_group_kex_reports_key_bits():
    algo, params, flags = kex("diffie-hellman-group14-sha256")
    assert (algo, params, flags) == ("DH", {"key_bits": 2048}, [])
    algo, params, flags = kex("diffie-hellman-group1-sha1")
    assert algo == "DH"
    assert params == {"key_bits": 1024}
    assert ("medium", "SHA-1 based key exchange") in flags


def test_ecdh_nist_curves_report_curve_and_bits():
    algo, params, flags = kex("ecdh-sha2-nistp256")
    assert (algo, params, flags) == ("ECDH", {"curve": "P-256", "key_bits": 256}, [])
    algo, params, _flags = kex("ecdh-sha2-nistp521")
    assert params == {"curve": "P-521", "key_bits": 521}


def test_ecdh_oid_named_curve_is_classified():
    # RFC 5656 s6.1 allows ASN.1-OID curve names; these used to be UNKNOWN,
    # hiding a quantum-vulnerable ECDH exchange from the inventory.
    algo, params, flags = kex("ecdh-sha2-1.3.132.0.34")
    assert (algo, params, flags) == ("ECDH", {"curve": "P-384", "key_bits": 384}, [])
    algo, params, _flags = kex("ecdh-sha2-1.2.840.10045.3.1.7")
    assert params == {"curve": "P-256", "key_bits": 256}


def test_ecdh_unknown_curve_does_not_raise():
    # A scanner must degrade gracefully on unexpected server KEXINIT contents;
    # an unrecognised nistp* name used to raise KeyError and abort the probe.
    algo, params, flags = kex("ecdh-sha2-nistp192")
    assert (algo, params, flags) == ("ECDH", {}, [])


def test_hybrid_and_unknown_kex():
    assert kex("sntrup761x25519-sha512@openssh.com")[0] == "sntrup761x25519-sha512"
    assert kex("mlkem768x25519-sha256")[0] == "mlkem768x25519-sha256"
    assert kex("kyber768-sha256")[0] == "HYBRID-UNSPECIFIED"
    assert kex("something-new") == (kb.UNKNOWN, {}, [])


# --- host keys -------------------------------------------------------------------------


def test_plain_host_keys():
    assert host_key("ssh-rsa") == ("RSA", {"hash": "SHA-1"}, [("high", "ssh-rsa host-key signatures use SHA-1")])
    assert host_key("rsa-sha2-256") == ("RSA", {"hash": "SHA-256"}, [])
    assert host_key("rsa-sha2-512") == ("RSA", {"hash": "SHA-512"}, [])
    assert host_key("ssh-ed25519") == ("Ed25519", {}, [])
    assert host_key("ecdsa-sha2-nistp384") == ("ECDSA", {"curve": "P-384"}, [])
    assert host_key("ssh-dss") == ("DSA", {}, [])


def test_host_certificates_classify_the_base_algorithm():
    algo, params, flags = host_key("ssh-rsa-cert-v01@openssh.com")
    assert algo == "RSA"
    assert params == {"hash": "SHA-1"}
    assert ("high", "ssh-rsa host-key signatures use SHA-1") in flags
    assert CERT_FLAG in flags

    assert host_key("rsa-sha2-512-cert-v01@openssh.com") == ("RSA", {"hash": "SHA-512"}, [CERT_FLAG])
    assert host_key("ssh-ed25519-cert-v01@openssh.com") == ("Ed25519", {}, [CERT_FLAG])
    assert host_key("ecdsa-sha2-nistp256-cert-v01@openssh.com") == ("ECDSA", {"curve": "P-256"}, [CERT_FLAG])
    assert host_key("ssh-dss-cert-v01@openssh.com") == ("DSA", {}, [CERT_FLAG])


def test_unknown_host_key_stays_unknown():
    assert host_key("some-future-keytype") == (kb.UNKNOWN, {}, [])
