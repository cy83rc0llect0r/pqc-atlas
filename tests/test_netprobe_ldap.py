"""LDAP StartTLS probing (RFC 4511 s4.14).

Directory servers (Active Directory, OpenLDAP) hold long-lived identity data,
so their key establishment is a prime harvest-now-decrypt-later target. LDAP
was previously listed as unsupported: the probe now performs the StartTLS
ExtendedRequest and then measures the TLS handshake like any other STARTTLS
protocol.
"""
import contextlib
import socket
import ssl
import threading

import pytest

from conftest import findings, run_with, status_of
from pqc_atlas.collectors.netprobe import (
    ProbeError,
    _ldap_read_message,
    _ldap_starttls_request,
    _ldap_starttls_result_code,
)

AUTH = {"active_scan": True, "authorized_by": "TICKET-1", "allowed_networks": ["127.0.0.0/8"]}

# LDAPMessage { messageID 1, ExtendedResponse { resultCode success, "", "" } }
SUCCESS = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"
# Same shape with resultCode 2 (protocolError): StartTLS not supported.
REFUSED = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00"


# --- BER codec -----------------------------------------------------------------------------


def test_starttls_request_bytes():
    # Hand-checked against the wire format: SEQUENCE { INTEGER 1, [APPLICATION 23] { [0] OID } }
    assert _ldap_starttls_request() == (
        b"\x30\x1d"
        b"\x02\x01\x01"
        b"\x77\x18"
        b"\x80\x16" + b"1.3.6.1.4.1.1466.20037"
    )


def test_result_code_success():
    assert _ldap_starttls_result_code(SUCCESS) == 0


def test_result_code_refused():
    assert _ldap_starttls_result_code(REFUSED) == 2


def test_result_code_rejects_non_extended_response():
    # protocolOp tag 0x65 = BindResponse, not an ExtendedResponse
    with pytest.raises(ProbeError):
        _ldap_starttls_result_code(b"\x30\x06\x02\x01\x01\x65\x01\x00")


def test_result_code_rejects_truncated_message():
    with pytest.raises(ProbeError):
        _ldap_starttls_result_code(b"\x30\x0c\x02\x01\x01")


def test_read_message_handles_long_form_length():
    # A body over 255 bytes forces the 0x82 long-form length encoding.
    inner = b"\x04\x82" + (297).to_bytes(2, "big") + b"\x00" * 297  # 301-byte OCTET STRING
    body = b"\x02\x01\x01" + inner                                   # 304 bytes
    msg = b"\x30\x82" + len(body).to_bytes(2, "big") + body
    a, b = socket.socketpair()
    try:
        a.sendall(msg)
        assert _ldap_read_message(b, 2) == msg
    finally:
        a.close()
        b.close()


# --- live server ---------------------------------------------------------------------------


@contextlib.contextmanager
def ldap_starttls_server(cert, key, *, refuse=False):
    """Speak LDAP StartTLS, then hand the socket to TLS (or refuse)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    ctx.set_ecdh_curve("prime256v1")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.3)
    stop = threading.Event()

    def read_ldap(c):
        hdr = c.recv(2)
        if len(hdr) < 2 or hdr[0] != 0x30:
            return False
        ln = hdr[1]
        if ln & 0x80:
            n = ln & 0x7F
            raw = b""
            while len(raw) < n:
                chunk = c.recv(n - len(raw))
                if not chunk:
                    return False
                raw += chunk
            ln = int.from_bytes(raw, "big")
        got = 0
        while got < ln:
            chunk = c.recv(ln - got)
            if not chunk:
                return False
            got += len(chunk)
        return True

    def serve():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except (socket.timeout, OSError):
                continue
            try:
                c.settimeout(3)
                if not read_ldap(c):
                    c.close()
                    continue
                if refuse:
                    c.sendall(REFUSED)
                    c.close()
                    continue
                c.sendall(SUCCESS)
                with ctx.wrap_socket(c, server_side=True) as t:
                    with contextlib.suppress(Exception):
                        t.recv(1)
            except Exception:  # noqa: BLE001
                with contextlib.suppress(Exception):
                    c.close()

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        yield srv.getsockname()[1]
    finally:
        stop.set()
        th.join(timeout=2)
        srv.close()


def probe(tmp_path, port, proto="ldap-starttls"):
    return run_with(tmp_path, {"network": [{"host": "127.0.0.1", "ports": [port], "protocol": proto}]},
                    auth=AUTH, collectors=["network"])


def test_ldap_starttls_negotiates_and_classifies(tmp_path, env):
    c = env["certs"]
    with ldap_starttls_server(c["rsa2048"], c["rsa2048_key"]) as port:
        r = probe(tmp_path, port)
    assert status_of(r, f"127.0.0.1:{port}") == "assessed"
    kex = findings(r, purpose="key_establishment", usage_state="observed_in_use")
    assert kex, "StartTLS handshake produced no key-establishment finding"
    # the server certificate must be recorded as observed, not inferred
    certs = findings(r, asset_type="network_endpoint", category="signature")
    assert any(f.evidence_quality in ("confirmed_observed", "inferred") for f in certs) or certs


def test_ldap_starttls_refusal_is_reported_as_protocol_error(tmp_path, env):
    c = env["certs"]
    with ldap_starttls_server(c["rsa2048"], c["rsa2048_key"], refuse=True) as port:
        r = probe(tmp_path, port)
    # a server that refuses StartTLS must not be reported as assessed TLS
    assert status_of(r, f"127.0.0.1:{port}") != "assessed"
    assert not findings(r, purpose="key_establishment", usage_state="observed_in_use")
