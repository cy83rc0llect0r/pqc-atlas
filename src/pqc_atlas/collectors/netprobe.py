"""Active network probing (TLS, STARTTLS, PostgreSQL SSL, SSH). Requires explicit authorization.

Distinguishes four things per endpoint (spec 3.1):
  advertised/supported  - what the server offers (SSH KEXINIT, TLS group-support probes, cipher enumeration)
  negotiated            - what a realistic ClientHello actually receives in the ServerHello
  handshake signatures  - observed in TLS<=1.2 ServerKeyExchange; INFERRED from the leaf key in TLS 1.3
  certificate           - parsed separately (collectors.certs), never conflated with key establishment
"""
from __future__ import annotations

import hashlib
import socket
import ssl
import struct
import threading
import time

from .. import kb
from ..kb import data as D
from ..model import Observation, make_asset
from . import tlswire as W
from .base import Ctx, classify_ip_exposure
from .certs import _readable_cert_name, cert_covers, cert_observations

DEFAULT_PORT_PROTO = {22: "ssh", 25: "smtp-starttls", 587: "smtp-starttls", 143: "imap-starttls", 110: "pop3-starttls",
                      389: "ldap-starttls",
                      5432: "postgres-ssl", 443: "tls", 8443: "tls", 636: "tls", 993: "tls", 995: "tls", 465: "tls", 853: "tls",
                      6443: "tls", 2379: "tls", 10250: "tls", 9443: "tls", 4443: "tls"}
UNSUPPORTED_PROTO = {"rdp": "RDP TLS negotiation not implemented",
                     "mysql": "MySQL TLS upgrade not implemented", "mssql": "MSSQL TLS upgrade not implemented",
                     "ike": "IKEv2 probing not implemented", "openvpn": "OpenVPN probing not implemented",
                     "quic": "QUIC/HTTP3 probing not implemented (UDP)", "wireguard": "WireGuard is a fixed-suite protocol; config-only"}
SSL_NAMES = {0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}
GROUP_PROBE = W.PQ_PROBE_GROUPS + [0x001D, 0x0017, 0x0018, 0x0019, 0x001E]


class ProbeError(Exception):
    def __init__(self, kind: str, msg: str):
        super().__init__(msg)
        self.kind = kind   # timeout | refused | unreachable | protocol


def _recv_exact_line(sock, timeout):
    sock.settimeout(timeout)
    buf = b""
    while not buf.endswith(b"\n"):
        c = sock.recv(1024)
        if not c:
            break
        buf += c
        if len(buf) > 8192:
            break
    return buf


# ---------------- LDAP StartTLS (RFC 4511 s4.14) --------------------------------------------
LDAP_STARTTLS_OID = "1.3.6.1.4.1.1466.20037"


def _ber_len(n: int) -> bytes:
    """DER/BER definite length, minimal form."""
    if n < 0x80:
        return bytes([n])
    out = bytearray()
    while n:
        out.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(out)]) + bytes(out)


def _ldap_starttls_request(msg_id: int = 1) -> bytes:
    """BER-encode an LDAP StartTLS ExtendedRequest.

    LDAPMessage ::= SEQUENCE { messageID INTEGER, protocolOp [APPLICATION 23] SEQUENCE {
        requestName [0] LDAPOID } }
    """
    name = LDAP_STARTTLS_OID.encode("ascii")
    request_name = b"\x80" + _ber_len(len(name)) + name          # [0] requestName
    ext_request = b"\x77" + _ber_len(len(request_name)) + request_name  # [APPLICATION 23]
    body = b"\x02\x01" + bytes([msg_id & 0xFF]) + ext_request
    return b"\x30" + _ber_len(len(body)) + body


def _tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_length) for the TLV starting at i."""
    if i + 2 > len(buf):
        raise ProbeError("protocol", "truncated LDAP response")
    tag = buf[i]
    ln = buf[i + 1]
    hdr = 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or i + 2 + n > len(buf):
            raise ProbeError("protocol", "unsupported LDAP length encoding")
        ln = int.from_bytes(buf[i + 2:i + 2 + n], "big")
        hdr = 2 + n
    start = i + hdr
    if start + ln > len(buf):
        raise ProbeError("protocol", "truncated LDAP response content")
    return tag, start, ln


def _recv_exact(sock, n: int, timeout) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise ProbeError("protocol", "LDAP server closed the connection")
        buf += c
    return buf


def _ldap_read_message(sock, timeout) -> bytes:
    """Read one complete LDAPMessage (outer SEQUENCE, definite length)."""
    hdr = _recv_exact(sock, 2, timeout)
    if hdr[0] != 0x30:
        raise ProbeError("protocol", f"unexpected LDAP response tag 0x{hdr[0]:02x}")
    ln = hdr[1]
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4:
            raise ProbeError("protocol", "unsupported LDAP length encoding")
        raw = _recv_exact(sock, n, timeout)
        ln = int.from_bytes(raw, "big")
        hdr += raw
    if ln > 1 << 20:
        raise ProbeError("protocol", f"LDAP response too large ({ln} bytes)")
    return hdr + _recv_exact(sock, ln, timeout)


def _ldap_starttls_result_code(msg: bytes) -> int:
    """Extract resultCode from an LDAP ExtendedResponse.

    LDAPMessage ::= SEQUENCE { messageID INTEGER, protocolOp [APPLICATION 24] SEQUENCE {
        resultCode ENUMERATED, matchedDN, diagnosticMessage } }
    """
    tag, start, ln = _tlv(msg, 0)
    if tag != 0x30:
        raise ProbeError("protocol", f"unexpected LDAP message tag 0x{tag:02x}")
    tag, start, ln = _tlv(msg, start)              # messageID
    if tag != 0x02:
        raise ProbeError("protocol", "LDAP response is missing messageID")
    tag, start, ln = _tlv(msg, start + ln)         # protocolOp
    if tag != 0x78:
        raise ProbeError("protocol", f"unexpected LDAP protocolOp tag 0x{tag:02x} (expected ExtendedResponse)")
    tag, start, ln = _tlv(msg, start)              # resultCode
    if tag != 0x0A or ln < 1:
        raise ProbeError("protocol", "LDAP ExtendedResponse is missing resultCode")
    return msg[start]


# Set when the process is stopping: scan worker threads are joined at interpreter exit, so without this a large
# range keeps the process alive until every remaining endpoint has been probed.
SHUTDOWN = threading.Event()


def open_conn(ctx: Ctx, host: str, port: int, proto: str):
    s = None
    last: ProbeError | None = None
    for _attempt in range(ctx.scope.retries + 1):
        ctx.limiter.wait()
        if SHUTDOWN.is_set():
            raise ProbeError("unreachable", "scan stopped: the process is shutting down")
        try:
            s = socket.create_connection((host, port), timeout=ctx.scope.timeout)
            s.settimeout(ctx.scope.timeout)
            break
        except socket.timeout as e:
            last = ProbeError("timeout", f"connect timeout: {e}")
        except ConnectionRefusedError as e:
            last = ProbeError("refused", str(e))
            break
        except OSError as e:
            last = ProbeError("unreachable", str(e))
    if s is None:
        raise last or ProbeError("unreachable", "connect failed")
    try:
        if proto == "smtp-starttls":
            _recv_exact_line(s, ctx.scope.timeout)
            s.sendall(b"EHLO pqc_atlas.invalid\r\n")
            resp = b""
            deadline = time.monotonic() + ctx.scope.timeout
            while time.monotonic() < deadline and b"\r\n250 " not in resp and not resp.startswith(b"250 "):
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
            if b"STARTTLS" not in resp.upper():
                s.close()
                raise ProbeError("protocol", "server does not advertise STARTTLS")
            s.sendall(b"STARTTLS\r\n")
            if not _recv_exact_line(s, ctx.scope.timeout).startswith(b"220"):
                s.close()
                raise ProbeError("protocol", "STARTTLS refused")
        elif proto == "imap-starttls":
            _recv_exact_line(s, ctx.scope.timeout)
            s.sendall(b"a001 STARTTLS\r\n")
            if b"OK" not in _recv_exact_line(s, ctx.scope.timeout).upper():
                s.close()
                raise ProbeError("protocol", "IMAP STARTTLS refused")
        elif proto == "pop3-starttls":
            _recv_exact_line(s, ctx.scope.timeout)
            s.sendall(b"STLS\r\n")
            if not _recv_exact_line(s, ctx.scope.timeout).startswith(b"+OK"):
                s.close()
                raise ProbeError("protocol", "POP3 STLS refused")
        elif proto == "postgres-ssl":
            s.sendall(struct.pack(">II", 8, 80877103))
            if s.recv(1) != b"S":
                s.close()
                raise ProbeError("protocol", "PostgreSQL server does not accept SSL")
        elif proto == "ldap-starttls":
            # LDAP has no greeting: send the ExtendedRequest and inspect the
            # ExtendedResponse. A server that does not support StartTLS answers
            # with a non-zero resultCode (or closes the connection), never with
            # a TLS record, so both paths must fail the probe rather than hang.
            s.sendall(_ldap_starttls_request())
            code = _ldap_starttls_result_code(_ldap_read_message(s, ctx.scope.timeout))
            if code != 0:
                s.close()
                raise ProbeError("protocol", f"LDAP StartTLS refused (resultCode {code})")
    except socket.timeout:
        s.close()
        raise ProbeError("timeout", "timeout during protocol preamble")
    except OSError as e:
        s.close()
        raise ProbeError("unreachable", f"preamble failed: {e}")
    return s


def _exchange(ctx: Ctx, host, port, proto, hello: bytes) -> W.ServerFlight:
    s = open_conn(ctx, host, port, proto)
    try:
        s.sendall(hello)
        buf = b""
        deadline = time.monotonic() + ctx.scope.timeout
        while time.monotonic() < deadline and len(buf) < 262144:
            s.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                chunk = s.recv(16384)
            except socket.timeout:
                break
            except ConnectionResetError:
                break
            if not chunk:
                break
            buf += chunk
            fl = W.parse_server_flight(buf)
            if fl.alert or fl.complete or (fl.hello and (fl.hello.is_hrr or fl.hello.selected_version == 0x0304)):
                return fl
        return W.parse_server_flight(buf)
    finally:
        try:
            s.close()
        except OSError:
            pass


def _sni(host: str) -> str | None:
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


SNI_CAP = 8        # certificates are fetched once per hostname: cap the probing so one address with dozens of names stays bounded


def ssl_certs(ctx: Ctx, host, port, proto, sni) -> tuple[list[bytes], dict]:
    """Retrieve certificate chain via the ssl module (works for TLS 1.3). Security level relaxed: we observe, not trust."""
    s = open_conn(ctx, host, port, proto)
    sc = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    sc.check_hostname = False
    sc.verify_mode = ssl.CERT_NONE
    try:
        sc.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    try:
        sc.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ValueError, ssl.SSLError):
        pass
    try:
        ss = sc.wrap_socket(s, server_hostname=sni)
    except (ssl.SSLError, OSError, socket.timeout) as e:
        s.close()
        raise ProbeError("protocol", f"ssl handshake failed: {e}")
    try:
        chain: list[bytes] = []
        try:
            raw = ss.get_unverified_chain()
            chain = [c if isinstance(c, bytes) else ssl.PEM_cert_to_DER_cert(c) for c in raw] if raw else []
        except Exception:  # noqa: BLE001
            leaf = ss.getpeercert(True)
            chain = [leaf] if leaf else []
        info = {"version": ss.version(), "cipher": ss.cipher()}
        return chain, info
    finally:
        ss.close()


def verify_trust_path(ctx: Ctx, host, port, proto, sni) -> dict:
    """Second, VERIFYING handshake: is the presented chain actively trusted by the platform trust store
    (or the scope's ca_bundle)? Read-only observation. check_hostname stays off - the question is chain
    trust, not name matching. On Python >= 3.13 get_verified_chain() confirms WHICH certs were on the
    validated path (per-certificate fingerprints); on 3.11/3.12 only chain-level success/failure is
    available and per-cert confirmation is not claimed."""
    out: dict = {"verified": False, "error": "", "source": "", "verified_fingerprints": [], "cert_verify_failed": False}
    bundle = getattr(ctx.scope, "ca_bundle", "") or ""
    try:
        sc = ssl.create_default_context()
        sc.check_hostname = False
        if bundle:
            sc.load_verify_locations(cafile=bundle)
            out["source"] = "ca-bundle"
        else:
            out["source"] = "platform"
        s = open_conn(ctx, host, port, proto)
        try:
            ss = sc.wrap_socket(s, server_hostname=sni or None)
            try:
                out["verified"] = True
                try:
                    raw = ss.get_verified_chain()
                    out["verified_fingerprints"] = [hashlib.sha256(c if isinstance(c, bytes) else ssl.PEM_cert_to_DER_cert(c)).hexdigest()
                                                     for c in (raw or [])]
                except AttributeError:
                    pass          # Python < 3.13: chain-level confirmation only
            finally:
                ss.close()
        except ssl.SSLCertVerificationError as e:
            # a CERTIFICATE-VERIFICATION failure (expired, not yet valid, unknown issuer, incomplete
            # chain): the chain is untrusted. A handshake that failed for other reasons (no shared
            # cipher/protocol) says nothing about trust and must NOT claim untrust.
            s.close()
            out["cert_verify_failed"] = True
            raise
        except (ssl.SSLError, OSError, socket.timeout):
            s.close()
            raise
    except (ssl.SSLError, OSError, socket.timeout) as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


def _chain_trust_attrs(ver: dict | None, der: bytes) -> dict:
    """trust_status attrs for one presented chain certificate, from the verify_trust_path result."""
    if not ver:
        return {"trust_status": "presented_unverified"}
    if ver.get("verified"):
        fps = ver.get("verified_fingerprints") or []
        if not fps or hashlib.sha256(der).hexdigest() in fps:
            # 3.13+: only certs on the validated path; pre-3.13 (no fingerprints): chain-level confirmation
            return {"trust_status": "confirmed_trusted",
                    "trust_basis": "chain validated against the " + ver.get("source", "") + " trust store"
                                   + ("" if fps else " (chain-level; per-certificate path confirmation requires Python 3.13+)")}
        return {"trust_status": "presented_unverified"}
    return {"trust_status": "not_trusted", "verify_error": ver.get("error", "")}


def _leaf_explains_verify_failure(leaf) -> str:
    """Structured root-cause check: does the LEAF certificate itself explain why chain verification
    failed? Returns "" when nothing about the leaf explains it (the failure is then a genuinely
    untrusted/incomplete chain - its own finding). One root cause must give ONE finding: when this
    returns a cause, that cause's finding carries the verify_error as evidence instead."""
    from datetime import datetime, timezone
    from . import x509 as _x509
    if leaf is None:
        return ""
    nb, na = _x509.validity_window(leaf)
    now = datetime.now(timezone.utc)
    if na and na < now:
        return "expired"
    if nb and nb > now:
        return "not_yet_valid"
    if leaf.self_signed and not leaf.is_ca:
        return "self_signed_placeholder"
    bits = leaf.key_params.get("key_bits")
    if (leaf.key_algorithm == "RSA" and isinstance(bits, int) and bits < 2048) or \
            (leaf.key_algorithm in ("EC-KEYTYPE", "ECDSA", "ECDH") and isinstance(bits, int) and bits < 224):
        return "weak_key"
    if leaf.sig_params.get("hash") in ("SHA-1", "MD5", "MD2", "MD4"):
        return "weak_signature_hash"
    return ""


def _group_algo(name: str) -> str:
    return D.TLS_GROUP_TO_ALGO.get(name, kb.UNKNOWN)


def probe_tls(ctx: Ctx, ep, host: str, port: int, proto: str, snis: list[str] | None = None) -> dict:
    """Run the probe suite. Returns a result dict used for observations & coverage.
    `snis` are the hostnames that share this address: each is sent as SNI, because without the right SNI a server
    may answer with a default certificate and give wrong findings. Capped at SNI_CAP; the cap is reported."""
    names = [s.strip() for s in dict.fromkeys(snis or []) if s and s.strip()]
    capped = (len(names), SNI_CAP) if len(names) > SNI_CAP else None
    use = names[:SNI_CAP]
    sni = use[0] if use else _sni(host)
    R: dict = {"versions": {}, "groups_supported": [], "negotiated": None, "tls12": None, "suites12": [], "suites13": [],
               "certs": [], "cert_source": None, "errors": [], "probes": 0, "sni_names": use, "sni_certs": [], "sni_capped": capped}
    R["sni_used"] = sni          # tls_observations needs it for the leaf-covers-hostname check

    def run(hello, label):
        R["probes"] += 1
        return _exchange(ctx, host, port, proto, hello)

    # 1) TLS 1.3-capable offer with realistic key shares, hybrid first (as modern clients do)
    fl = run(W.build_client_hello(sni, groups=[0x11EC, 0x001D, 0x0017, 0x0018], shares=[0x11EC, 0x001D]), "default+hybrid")
    if fl.hello and (fl.hello.selected_version == 0x0304):
        R["versions"]["TLSv1.3"] = True
        R["negotiated"] = {"version": "TLSv1.3", "suite": fl.hello.cipher_suite, "group": fl.hello.key_share_group,
                           "hrr": fl.hello.is_hrr, "key_share_len": fl.hello.key_share_len, "offer": "hybrid+classical shares"}
        if fl.hello.is_hrr:
            # server wants a group for which we sent no share; re-offer with only classical share to see final behaviour
            R["negotiated"]["note"] = "server issued HelloRetryRequest naming the selected group"
    elif fl.hello:
        R["versions"]["TLSv1.3"] = False
        R["negotiated12_hint"] = fl.hello.version
    elif fl.alert:
        R["versions"]["TLSv1.3"] = False
        R["errors"].append(f"alert {fl.alert} to TLS1.3 offer")
    else:
        R["errors"].append("no TLS response to ClientHello (not a TLS endpoint or filtered)")
        return R

    # 2) Group support enumeration with empty key_share (HRR = supported, alert = unsupported)
    if R["versions"].get("TLSv1.3"):
        for g in GROUP_PROBE:
            fl = run(W.build_client_hello(sni, groups=[g], empty_key_share=True), f"group {g:04x}")
            if fl.hello and fl.hello.is_hrr and fl.hello.key_share_group == g:
                R["groups_supported"].append(g)
            elif fl.hello and fl.hello.selected_version == 0x0304 and fl.hello.key_share_group == g:
                R["groups_supported"].append(g)
        # TLS 1.3 suites (offer each alone)
        for su in W.TLS13_SUITES:
            fl = run(W.build_client_hello(sni, groups=[0x001D], shares=[0x001D], suites=[su]), "suite13")
            if fl.hello and fl.hello.selected_version == 0x0304 and fl.hello.cipher_suite == su:
                R["suites13"].append(su)

    # 3) Legacy / TLS1.2 version probes + TLS1.2 flight (reveals cert, SKE, handshake signature)
    for ver, rec in ((0x0303, 0x0301), (0x0302, 0x0301), (0x0301, 0x0301), (0x0300, 0x0300)):
        name = SSL_NAMES[ver]
        fl = run(W.build_client_hello(sni, groups=[0x001D, 0x0017, 0x0018], tls13=False, legacy_version=ver, record_version=rec,
                                      suites=W.TLS12_SUITES), name)
        if fl.hello and fl.hello.version == ver and not fl.alert:
            R["versions"][name] = True
            if ver == 0x0303:
                R["tls12"] = fl
        elif fl.hello:
            R["versions"][name] = False
        elif fl.alert:
            R["versions"][name] = False
        else:
            R["versions"][name] = None

    # 4) TLS1.2 suite enumeration (bounded)
    if R["versions"].get("TLSv1.2"):
        remaining = list(W.TLS12_SUITES)
        for _ in range(len(remaining)):
            fl = run(W.build_client_hello(sni, groups=[0x001D, 0x0017, 0x0018], tls13=False, suites=remaining), "enum12")
            if not (fl.hello and fl.hello.version == 0x0303 and fl.hello.cipher_suite in remaining):
                break
            R["suites12"].append(fl.hello.cipher_suite)
            remaining.remove(fl.hello.cipher_suite)
            if not remaining:
                break

    # 5) certificates: ssl module (TLS1.3 safe) with TLS1.2 flight fallback
    try:
        chain, info = ssl_certs(ctx, host, port, proto, sni)
        if chain:
            R["certs"], R["cert_source"] = chain, "ssl-module"
            R["ssl_info"] = info
    except ProbeError as e:
        R["errors"].append(f"ssl-module certificate retrieval: {e}")
    if not R["certs"] and R["tls12"] and R["tls12"].certificates:
        R["certs"], R["cert_source"] = R["tls12"].certificates, "tls12-flight"
    # 5b) trust-path confirmation: a second, VERIFYING handshake against the platform trust store
    # (or the scope's ca_bundle). Read-only; check_hostname off (chain trust, not name matching).
    if R["certs"]:
        R["trust_verify"] = verify_trust_path(ctx, host, port, proto, sni)
    # 6) certificates per hostname: same address, different SNI can serve a different (or default) certificate
    for name in use[1:]:
        try:
            chain, _info = ssl_certs(ctx, host, port, proto, name)
        except ProbeError as e:
            R["errors"].append(f"certificate with SNI {name}: {e}")
            continue
        if chain:
            R["sni_certs"].append({"sni": name, "chain": chain, "trust_verify": verify_trust_path(ctx, host, port, proto, name)})
    return R


def _leaf_identity(leaf, sni: str) -> str:
    """The leaf certificate's IDENTITY status: "" (healthy) | expired | not_yet_valid |
    placeholder | mismatch. Used to keep a broken-identity certificate's OTHER findings
    (quantum-signature planning) from becoming separate report cards."""
    from datetime import datetime, timezone
    from . import x509 as _x509
    if leaf is None:
        return ""
    nb, na = _x509.validity_window(leaf)
    now = datetime.now(timezone.utc)
    if na and na < now:
        return "expired"
    if nb and nb > now:
        return "not_yet_valid"
    if leaf.self_signed and not leaf.is_ca:
        return "placeholder"
    if sni and not leaf.is_ca and not cert_covers(leaf, sni):
        return "mismatch"
    return ""


def tls_observations(ctx: Ctx, ep, R: dict, loc: str):
    M = "net.tls_handshake"
    # the LEAF certificate, parsed once: its identity status and key tie the handshake-signature
    # observations to the certificate's own findings (one root cause = one finding)
    leaf = None
    if R.get("certs"):
        from . import x509 as _x509
        try:
            leaf = _x509.parse_certificate(R["certs"][0])
        except _x509.DERError:
            leaf = None
    leaf_identity = _leaf_identity(leaf, R.get("sni_used") or "")
    # structured input for the 'no hybrid key exchange on an external endpoint' rule: did this
    # endpoint show ANY post-quantum/hybrid group (negotiated or supported)?
    hybrid_seen = any((kb.get(_group_algo(D.TLS_GROUPS.get(g, ""))) or {}).get("pqc") for g in R.get("groups_supported", []))
    neg = R.get("negotiated")
    if neg and neg.get("group") is not None:
        _g_algo = _group_algo(D.TLS_GROUPS.get(neg["group"], ""))
        hybrid_seen = hybrid_seen or bool((kb.get(_g_algo) or {}).get("pqc"))
    # protocol versions
    sup = [v for v, ok in R["versions"].items() if ok]
    for v in sup:
        ctx.emit(Observation(asset_id=ep.id, category="protocol", algorithm=v, method=M, evidence_kind="confirmed_observed", location=loc,
                             usage_state="configured", api=f"tls.version.{v}", title=f"Server accepts {v}",
                             detail={"all_versions": {k: R['versions'][k] for k in R['versions']}, "supported_groups_tls13": [D.TLS_GROUPS.get(g, hex(g)) for g in R["groups_supported"]]},
                             attrs={"protocol_version": v, "protocol": "tls"},
                             limitations=["'accepts' means the server completed a ServerHello for this version offer; clients may never use it"]))
    if neg:
        gname = D.TLS_GROUPS.get(neg["group"], f"0x{neg['group']:04x}") if neg["group"] is not None else None
        if gname:
            algo = _group_algo(gname)
            pq = bool((kb.get(algo) or {}).get("pqc"))
            ctx.emit(Observation(asset_id=ep.id, category="key_establishment", algorithm=algo if algo != kb.UNKNOWN else (gname or "unknown-group"),
                                 method=M, evidence_kind="confirmed_observed", location=loc, usage_state="observed_in_use", api="tls.negotiated_group",
                                 params={"group": gname}, title=f"TLS 1.3 key exchange group selected by server: {gname}",
                                 detail={"client_offer": "X25519MLKEM768 + x25519 key shares; groups x25519, secp256r1, secp384r1",
                                         "server_hello_key_share_len": neg.get("key_share_len"), "hello_retry_request": neg.get("hrr")},
                                 attrs={"protocol": "tls", "passive_collection_possible": True,
                                        "stack_pqc_capable": None,
                                        "endpoint_hybrid_observed": hybrid_seen},
                                 limitations=["selection reflects this ClientHello; clients with different offers may negotiate differently",
                                              "handshake not completed (no decapsulation key); selection observed at ServerHello"]))
        else:
            # TLS 1.3 was accepted but no key_share could be parsed from the ServerHello, so no group is
            # known to have been selected. Report that as a gap rather than as a selected group named None.
            ctx.emit(Observation(asset_id=ep.id, category="key_establishment", algorithm="unknown-group", method=M, evidence_kind="confirmed_observed",
                                 location=loc, usage_state="observed_in_use", api="tls.negotiated_group",
                                 title="TLS 1.3 negotiated, but the selected key-exchange group could not be read from the ServerHello",
                                 attrs={"protocol": "tls", "ambiguous": True},
                                 limitations=["the ServerHello carried no parsable key_share; the negotiated group is unknown"]))
        if neg.get("suite") is None or not D.TLS_CIPHER_SUITES.get(neg["suite"]):
            ctx.emit(Observation(asset_id=ep.id, category="symmetric", algorithm=f"unknown-suite-0x{neg['suite']:04x}", method=M, evidence_kind="confirmed_observed",
                                 location=loc, usage_state="observed_in_use", api="tls.negotiated_cipher", title="Unrecognised negotiated cipher suite",
                                 attrs={"ambiguous": True}))
    # PQ / hybrid group support (support != use). A group that was also NEGOTIATED is emitted with the negotiated
    # observation's group key, so the pipeline merges both into ONE finding carrying both methods; groups that are
    # only supported (HRR) keep their own finding.
    for g in R["groups_supported"]:
        gname = D.TLS_GROUPS.get(g, hex(g))
        algo = _group_algo(gname)
        if (kb.get(algo) or {}).get("pqc"):
            was_negotiated = bool(neg) and neg.get("group") == g
            ctx.emit(Observation(asset_id=ep.id, category="key_establishment", algorithm=algo, method="net.pq_group_probe", evidence_kind="confirmed_observed",
                                 location=loc, usage_state="observed_in_use" if was_negotiated else "configured",
                                 api="tls.negotiated_group" if was_negotiated else "tls.supported_pq_group",
                                 params={"group": gname},
                                 title=f"TLS 1.3 key exchange group selected by server: {gname}" if was_negotiated else f"Server supports post-quantum/hybrid TLS group {gname}",
                                 detail={"method": "supported_groups=[G] + empty key_share -> HelloRetryRequest naming G", "negotiated_in_default_probe": was_negotiated},
                                 attrs={"protocol": "tls"},
                                 limitations=["support demonstrated by HelloRetryRequest; whether a given client negotiates it depends on the client offer",
                                              "authentication (certificate signature) remains classical unless a PQ certificate is observed"]))
    # cipher suites: grouped per algorithm family (one finding per family, suites listed in detail)
    fams: dict = {}
    unknown_suites: set[int] = set()
    if neg and D.TLS_CIPHER_SUITES.get(neg["suite"]):
        _collect_suite_fam(fams, D.TLS_CIPHER_SUITES[neg["suite"]], negotiated=True)
    for su in R.get("suites13", []):
        name = D.TLS_CIPHER_SUITES.get(su)
        if name:
            _collect_suite_fam(fams, name)
        else:
            unknown_suites.add(su)
    for su in R.get("suites12", []):
        name = D.TLS_CIPHER_SUITES.get(su)
        if name:
            _collect_suite_fam(fams, name)
        else:
            unknown_suites.add(su)
    _emit_suite_families(ctx, ep, fams, loc, M)
    # A suite the knowledge base cannot name is still something the server OFFERS. Dropping it would
    # hide configured crypto (a weak suite merely offered, not negotiated) while the handshake is
    # recorded as "success", so surface each one for triage instead of guessing its properties.
    for su in sorted(unknown_suites):
        ctx.emit(Observation(asset_id=ep.id, category="symmetric", algorithm=f"unknown-suite-0x{su:04x}", method=M, evidence_kind="confirmed_observed",
                             location=loc, usage_state="configured", api="tls.supported_suite", title=f"Server offers cipher suite 0x{su:04x}, which is not in the knowledge base",
                             detail={"suite_code": su}, attrs={"protocol": "tls", "ambiguous": True},
                             limitations=["suite codepoint observed in the server's offer; its key exchange, cipher and MAC could not be determined"]))
    # TLS 1.2 flight
    fl12 = R.get("tls12")
    if fl12 and fl12.hello:
        ske = fl12.ske or {}
        if ske.get("kind") == "ECDHE":
            gname = ske["group_name"]
            ctx.emit(Observation(asset_id=ep.id, category="key_establishment", algorithm=_group_algo(gname) if _group_algo(gname) != kb.UNKNOWN else gname,
                                 method=M, evidence_kind="confirmed_observed", location=loc, usage_state="observed_in_use", api="tls12.negotiated_group",
                                 params={"group": gname}, title=f"TLS 1.2 ECDHE curve selected: {gname}",
                                 attrs={"protocol": "tls", "passive_collection_possible": True,
                                        "endpoint_hybrid_observed": hybrid_seen}))
        elif ske.get("kind") == "DHE":
            ctx.emit(Observation(asset_id=ep.id, category="key_establishment", algorithm="DH", method=M, evidence_kind="confirmed_observed", location=loc,
                                 usage_state="observed_in_use", api="tls12.negotiated_dh", params={"key_bits": ske.get("dh_bits")},
                                 title=f"TLS 1.2 finite-field DHE group {ske.get('dh_bits')} bits",
                                 attrs={"protocol": "tls", "passive_collection_possible": True,
                                        "endpoint_hybrid_observed": hybrid_seen}))
        if "sig_alg_name" in ske:
            algo, params = _sigscheme(ske["sig_alg_name"])
            # the handshake signature IS the certificate key in use: it routes to the certificate's
            # own signature planning item (or the weak-key finding), never a separate finding
            hs_attrs = {"protocol": "tls", "handshake_signature": True,
                        "handshake_scheme": f"TLS 1.2 ServerKeyExchange signed with {ske['sig_alg_name']}"}
            if leaf is not None:
                hs_attrs.update(serial=leaf.serial[:16], subject=leaf.subject, cert_identity=leaf_identity)
            ctx.emit(Observation(asset_id=ep.id, category="signature", algorithm=algo, method=M, evidence_kind="confirmed_observed", location=loc,
                                 usage_state="observed_in_use", role="signature", params=params, api="tls12.handshake_signature",
                                 title=f"TLS 1.2 handshake signature: {ske['sig_alg_name']} (classical)",
                                 detail={"scheme": ske["sig_alg_name"]}, attrs=hs_attrs))
    # certificate chain
    chain = R.get("certs") or []
    ver = R.get("trust_verify")
    # (the LEAF was parsed once at the top of the function: its structured properties decide the
    # root cause of a verification failure, a hostname mismatch, and where the handshake-signature
    # observations belong - one root cause must give ONE finding)
    explained = _leaf_explains_verify_failure(leaf) if leaf is not None else ""
    # a presented chain that FAILED certificate verification is its own finding (unknown issuer /
    # incomplete chain): every verifying client rejects the handshake. Only a CERTIFICATE-verification
    # failure counts - a handshake that failed for other reasons (no shared cipher/protocol) says
    # nothing about trust - and when the LEAF itself explains the failure (expired, not yet valid,
    # self-signed placeholder, weak key, SHA-1/MD5 signature) that root cause's finding carries the
    # verify_error as evidence instead; no second "untrusted chain" finding is added.
    if chain and ver and not ver.get("verified") and ver.get("cert_verify_failed") and not explained:
        ctx.emit(Observation(asset_id=ep.id, category="config", algorithm="CERT-UNTRUSTED-CHAIN", method=M, evidence_kind="confirmed_observed",
                             location=loc, usage_state="observed_in_use", api="tls.chain_untrusted",
                             title="Presented certificate chain does not validate against the trust store",
                             detail={"verify_error": ver.get("error", ""), "trust_source": ver.get("source", ""),
                                     "sni": R.get("sni_used"), "chain_length": len(chain)},
                             attrs={"protocol": "tls", "verify_error": ver.get("error", ""),
                                    "trust_source": ver.get("source", ""), "sni": R.get("sni_used")},
                             limitations=["chain validation performed read-only against the " + (ver.get("source") or "platform")
                                          + " trust store; hostname matching was not part of this check"]))
    # C9: does the presented LEAF certificate cover the scanned hostname? (only when a name was sent
    # as SNI - an IP scan claims no name, so there is nothing to mismatch). Read-only name match.
    # A self-signed non-CA (default/placeholder) certificate ABSORBS the mismatch: the placeholder
    # finding is the root cause - a name-mismatch finding on top of it would be the same defect twice.
    leaf_mismatch = None
    _sni_used = R.get("sni_used")
    if leaf is not None and _sni_used and not leaf.is_ca and not cert_covers(leaf, _sni_used) \
            and not (leaf.self_signed and not leaf.is_ca):
        leaf_mismatch = leaf
    for i, der in enumerate(chain[:10]):
        extra = {"chain_position": i, "chain_source": R.get("cert_source"), "trust_tags": [] if i == 0 else [],
                 **_chain_trust_attrs(ver, der)}
        if i == 0 and leaf_identity:
            # the leaf's identity status: keeps a broken-identity certificate's other findings
            # (quantum-signature planning) from becoming separate report cards
            extra["cert_identity"] = leaf_identity
        if i == 0 and leaf_mismatch is not None:
            extra["covers_hostname"] = False
        if i == 0 and leaf is not None and _sni_used and not leaf.is_ca and leaf.self_signed \
                and not cert_covers(leaf, _sni_used):
            # the placeholder finding absorbs the hostname mismatch: record it there as evidence
            extra["covers_hostname"] = False
            extra["scanned_hostname"] = _sni_used
        cert_observations(ctx, ep, der, f"{loc}#cert{i}", M, kind="confirmed_observed", usage="observed_in_use",
                          extra_attrs=extra,
                          limitations=["certificate as presented by the server; trust-path validation not performed" if not (ver or {}).get("verified")
                                      else "trust path validated against the " + (ver.get("source") or "platform") + " trust store"])
    if leaf_mismatch is not None:
        names = [_readable_cert_name(leaf_mismatch.subject, leaf_mismatch.serial)] + list(leaf_mismatch.san_dns[:5])
        ctx.emit(Observation(asset_id=ep.id, category="config", algorithm="CERT-HOSTNAME-MISMATCH", method=M, evidence_kind="confirmed_observed",
                             location=loc, usage_state="observed_in_use", api="tls.leaf_name_mismatch",
                             title="Presented certificate does not cover the scanned hostname",
                             detail={"scanned_hostname": _sni_used, "certificate_names": names, "subject": leaf_mismatch.subject},
                             attrs={"scanned_hostname": _sni_used, "cert_names": names, "covers_hostname": False,
                                    "serial": leaf_mismatch.serial[:16], "subject": leaf_mismatch.subject},
                             limitations=["the certificate was presented for this hostname during our handshake; a name-matching client would reject it"]))
    # certificates fetched per hostname (same address, SNI selects the certificate actually served)
    for sc in R.get("sni_certs", []):
        sver = sc.get("trust_verify")
        for i, der in enumerate(sc["chain"][:10]):
            cert_observations(ctx, ep, der, f"{loc} sni={sc['sni']}#cert{i}", M, kind="confirmed_observed", usage="observed_in_use",
                              extra_attrs={"chain_position": i, "chain_source": "ssl-module", "sni": sc["sni"], "trust_tags": [] if i == 0 else [],
                                           **_chain_trust_attrs(sver, der)},
                              limitations=[f"certificate as presented for hostname {sc['sni']} (sent as SNI); trust-path validation not performed" if not (sver or {}).get("verified")
                                           else f"trust path for hostname {sc['sni']} validated against the " + (sver.get("source") or "platform") + " trust store"])
    # TLS1.3 handshake signature is encrypted -> inferred from leaf key. The CertificateVerify
    # signature IS the certificate key in use: it routes to the certificate's own signature
    # planning item (or the weak-key finding), never a separate finding.
    if leaf is not None and R["versions"].get("TLSv1.3"):
        inferred = {"RSA": "RSA", "EC-KEYTYPE": "ECDSA", "Ed25519": "Ed25519", "Ed448": "Ed448"}.get(leaf.key_algorithm, leaf.key_algorithm)
        ctx.emit(Observation(asset_id=ep.id, category="signature", algorithm=inferred, method=M, evidence_kind="inferred", location=loc,
                             usage_state="configured", role="signature", params={k: v for k, v in leaf.key_params.items() if k in ("key_bits", "curve")},
                             api="tls13.handshake_signature", title=f"TLS 1.3 CertificateVerify signature (inferred from leaf key {leaf.key_algorithm})",
                             attrs={"protocol": "tls", "handshake_signature": True,
                                    "handshake_scheme": "TLS 1.3 CertificateVerify signed with the certificate key",
                                    "serial": leaf.serial[:16], "subject": leaf.subject, "cert_identity": leaf_identity},
                             limitations=["TLS 1.3 CertificateVerify is encrypted; scheme inferred from leaf certificate key type, not observed"]))


def _sigscheme(name: str) -> tuple[str, dict]:
    n = name.lower()
    h = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
    hh = next((h[k] for k in h if n.endswith(k)), None)
    params = {"hash": hh} if hh else {}
    if n.startswith("rsa"):
        params["padding"] = "PSS" if "pss" in n else "PKCS1v1.5"
        return "RSA", params
    if n.startswith("ecdsa"):
        return "ECDSA", params
    if n in ("ed25519", "ed448"):
        return ("Ed25519" if n == "ed25519" else "Ed448"), {}
    if n.startswith("mldsa"):
        return f"ML-DSA-{n[5:]}", {}
    return kb.UNKNOWN, {}


def _collect_suite_fam(fams: dict, suite: str | None, negotiated: bool = False):
    """Bucket a cipher suite into its severity-identical family: same bulk cipher, key size, mode and MAC means the
    same priority and the same risk dimensions, so nothing weak can hide inside a group. Members differing in any
    of those (AES-128 vs AES-256, CBC with SHA-1 MAC vs SHA-256 MAC) land in separate families.
    NULL (no encryption), anonymous (no authentication) and EXPORT-grade suites land in their own
    'weaksuite' family: acceptance of any of them is reported as such."""
    if not suite:
        return
    d = kb.decompose_cipher_suite(suite)
    enc, bits = d.get("enc"), (d.get("enc_params") or {}).get("key_bits")
    weak = ("null" if enc == "NULL-CIPHER" else
            "anon" if d.get("kex") == "DH_anon" else
            "export" if d.get("export") else None)
    if weak:
        fam = fams.setdefault(("weaksuite", weak), {"suites": [], "negotiated": False, "d": d})
        fam["suites"].append(suite)
        fam["negotiated"] = fam["negotiated"] or negotiated
    if (d.get("enc_params") or {}).get("mode") == "CBC" and not weak:
        # ALL CBC suites are ONE fact ("CBC-mode cipher suites accepted"): one finding listing
        # the suites as evidence, never one finding per key size
        fam = fams.setdefault(("cbc",), {"suites": [], "negotiated": False, "d": d})
        fam["suites"].append(suite)
        fam["negotiated"] = fam["negotiated"] or negotiated
    elif enc and weak not in ("null", "export"):
        # NULL/EXPORT suites are reported ONCE, by their weaksuite family above: emitting the
        # generic bulk-cipher family as well would duplicate the same fact
        key = ("cipher", enc, bits, (d.get("enc_params") or {}).get("mode"))
        fam = fams.setdefault(key, {"suites": [], "negotiated": False, "d": d})
        fam["suites"].append(suite)
        fam["negotiated"] = fam["negotiated"] or negotiated
    if d["kex"] == "RSA":
        fam = fams.setdefault(("rsakex",), {"suites": [], "negotiated": False, "d": d})
        fam["suites"].append(suite)
    if d["mac"] in ("SHA-1", "MD5"):
        fam = fams.setdefault(("mac", d["mac"]), {"suites": [], "negotiated": False, "d": d})
        fam["suites"].append(suite)


def _emit_suite_families(ctx, ep, fams: dict, loc, method):
    """One observation per cipher-suite family: the finding ID is a function of (asset, family) only — the suite
    list lives in detail/attrs, which are not part of the ID, so adding or removing a suite changes the group's
    details but never its ID."""
    for key in sorted(fams, key=str):
        fam = fams[key]
        suites = sorted(set(fam["suites"]))
        usage = "observed_in_use" if fam["negotiated"] else "configured"
        kind = key[0]
        if kind == "weaksuite":
            weak = key[1]
            algo = {"null": "NULL-CIPHER", "anon": "DH", "export": fam["d"].get("enc") or "DES"}[weak]
            text = {"null": "NULL cipher suite accepted: the connection has NO confidentiality (no encryption)",
                    "anon": "anonymous DH suite accepted: the handshake has NO authentication (trivially man-in-the-middled)",
                    "export": "EXPORT-grade suite accepted: deliberately weakened, 40-bit-class cryptography"}[weak]
            ctx.emit(Observation(asset_id=ep.id, category="symmetric" if weak != "anon" else "key_establishment",
                                 algorithm=algo, method=method, evidence_kind="confirmed_observed", location=loc,
                                 usage_state=usage, role="" if weak != "anon" else "key_establishment",
                                 api=f"tls.suites.weak.{weak}",
                                 title=f"Server accepts {weak.upper()} cipher suite(s): {', '.join(suites)}",
                                 detail={"suites": suites, "weak_suite_class": weak},
                                 attrs={"protocol": "tls", "weak_suite_class": weak,
                                        "classical_flags": [("critical", text)]}))
        elif kind == "cbc":
            # ONE finding for every CBC suite (any cipher, any key size): the suites are evidence
            enc = fam["d"].get("enc") or "AES"
            ctx.emit(Observation(asset_id=ep.id, category="symmetric", algorithm=enc,
                                 method=method, evidence_kind="confirmed_observed", location=loc,
                                 usage_state=usage, api="tls.suites.cbc",
                                 params={"mode": "CBC", "integrity": True},
                                 title=f"CBC-mode cipher suites accepted: {enc} ({len(suites)} suite(s): {', '.join(suites)})",
                                 detail={"suites": suites},
                                 attrs={"protocol": "tls", "classical_flags": [
                                     ("low", "MAC-then-encrypt CBC is vulnerable to padding-oracle class attacks; prefer AEAD suites")]}))
        elif kind == "cipher":
            _, enc, bits, mode = key
            api = "tls.suites.cipher." + ".".join(str(x) for x in (enc, bits, mode) if x is not None)
            params = {k: v for k, v in (("key_bits", bits), ("mode", mode)) if v is not None}
            # human titles: say what was observed, not the internal family decomposition
            if mode in ("GCM", "CCM"):
                title = f"AEAD cipher suites accepted: {enc} {bits}-bit {mode} ({len(suites)} suite(s): {', '.join(suites)})"
            elif enc == "ChaCha20-Poly1305":
                title = f"ChaCha20-Poly1305 cipher suites accepted ({len(suites)} suite(s): {', '.join(suites)})"
            else:
                label = "-".join(str(x) for x in (enc, bits, mode) if x is not None)
                title = f"Cipher suites {label}: bulk cipher {enc} ({len(suites)} suite(s): {', '.join(suites)})"
            ctx.emit(Observation(asset_id=ep.id, category="symmetric", algorithm=enc, method=method, evidence_kind="confirmed_observed", location=loc,
                                 usage_state=usage, api=api, params=params, title=title,
                                 detail={"suites": suites, "kex": fam["d"]["kex"], "mac": fam["d"]["mac"]},
                                 attrs={"protocol": "tls"}))
        elif kind == "rsakex":
            ctx.emit(Observation(asset_id=ep.id, category="key_establishment", algorithm="RSA", method=method, evidence_kind="confirmed_observed", location=loc,
                                 usage_state=usage, role="key_establishment", api="tls.suites.rsa_kex",
                                 title=f"Static RSA key transport: {len(suites)} suite(s) without forward secrecy ({', '.join(suites)})",
                                 detail={"suites": suites},
                                 attrs={"protocol": "tls", "static_rsa_key_transport": True,
                                        "classical_flags": [("medium", "static RSA key transport: no forward secrecy; recorded sessions are exposed if the key ever leaks")],
                                        "passive_collection_possible": True}))
        elif kind == "mac":
            mac = key[1]
            sev, text = (("high", "HMAC-MD5 record MAC") if mac == "MD5" else ("medium", f"HMAC-{mac} record MAC in CBC suite"))
            ctx.emit(Observation(asset_id=ep.id, category="hash", algorithm=mac, method=method, evidence_kind="confirmed_observed", location=loc,
                                 usage_state=usage, api=f"tls.suites.mac.{mac}", title=f"Record MAC uses HMAC-{mac} ({len(suites)} suite(s): {', '.join(suites)})",
                                 detail={"suites": suites},
                                 attrs={"protocol": "tls", "hmac": True, "classical_flags": [(sev, text)]}))


# ---------------- SSH ------------------------------------------------------------------------

SSH_REFERENCE_CLIENT_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256",
                            "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
                            "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
                            "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1"]


def parse_ssh_kexinit(data: bytes) -> dict:
    """Parse an SSH binary packet containing SSH_MSG_KEXINIT (RFC 4253 s7.1)."""
    plen = struct.unpack(">I", data[:4])[0]
    pad = data[4]
    payload = data[5:4 + plen - pad]
    if not payload or payload[0] != 20:
        raise ValueError("not KEXINIT")
    off = 17
    names = []
    for _ in range(10):
        ln = struct.unpack(">I", payload[off:off + 4])[0]
        names.append(payload[off + 4:off + 4 + ln].decode("ascii", "replace").split(",") if ln else [])
        off += 4 + ln
    keys = ["kex", "host_key", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]
    return dict(zip(keys, names))


def ssh_algo(name: str, kind: str) -> tuple[str, dict, list]:
    """Map an SSH algorithm name to (KB id, params, classical flags)."""
    n = name.lower().split("@")[0] if kind != "kex" else name.lower()
    flags: list = []
    if kind == "kex":
        if n in D.SSH_KEX_CLASSIFY:
            return D.SSH_KEX_CLASSIFY[n], {}, flags
        if n.startswith("curve25519"):
            return "X25519", {}, flags
        if n.startswith("ecdh-sha2-"):
            # RFC 5656 s6.1 names the curve either by its NIST name
            # (ecdh-sha2-nistp256) or by its ASN.1 OID (ecdh-sha2-1.3.132.0.34).
            # An unknown curve identifier must degrade to a bare ECDH finding
            # instead of raising KeyError out of the collector.
            c = {"nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521",
                 "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"}.get(n.split("-")[-1])
            return "ECDH", ({"curve": c, "key_bits": int(c.split("-")[1])} if c else {}), flags
        # group-exchange must be tested before the generic diffie-hellman-group
        # prefix: "diffie-hellman-group-exchange-*" also starts with
        # "diffie-hellman-group", and the group-number lookup does not apply to
        # it (the group size is negotiated per connection, which is exactly the
        # advisory the generic branch silently swallowed).
        if n.startswith("diffie-hellman-group-exchange"):
            return "DH", {}, [("low", "DH group-exchange: group size negotiated per connection")] + ([("medium", "SHA-1 based key exchange")] if n.endswith("sha1") else [])
        if n.startswith("diffie-hellman-group"):
            bits = {"group1": 1024, "group14": 2048, "group15": 3072, "group16": 4096, "group17": 6144, "group18": 8192}.get(n.split("-")[2], None)
            if n.endswith("sha1"):
                flags.append(("medium", "SHA-1 based key exchange"))
            return "DH", ({"key_bits": bits} if bits else {}), flags
        if "mlkem" in n or "kyber" in n or "sntrup" in n:
            return "HYBRID-UNSPECIFIED", {}, flags
        return kb.UNKNOWN, {}, flags
    if kind == "host_key":
        # OpenSSH host certificates are named <algo>-cert-v01[@openssh.com];
        # the certified key uses the same algorithm as the plain host-key name
        # (OpenSSH PROTOCOL.certkeys), so classify the base algorithm and mark
        # the certificate.
        is_cert = n.endswith("-cert-v01")
        if is_cert:
            n = n[: -len("-cert-v01")]
        cert_flag = [("none", "SSH certificate host key (CA-signed)")] if is_cert else []
        if n == "ssh-rsa":
            return "RSA", {"hash": "SHA-1"}, [("high", "ssh-rsa host-key signatures use SHA-1")] + cert_flag
        if n.startswith("rsa-sha2"):
            h = n.split("-")[-1]
            return "RSA", ({"hash": "SHA-" + h} if h.isdigit() else {}), cert_flag
        if n.startswith("ecdsa-sha2"):
            c = {"nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521"}.get(n.split("-")[-1])
            return "ECDSA", ({"curve": c} if c else {}), cert_flag
        if n.endswith("ed25519"):
            return "Ed25519", {}, cert_flag
        if n == "ssh-dss":
            return "DSA", {}, cert_flag
        return kb.UNKNOWN, {}, cert_flag
    if kind == "enc":
        if n.startswith("aes"):
            bits = int(n[3:6])
            mode = n.split("-")[1].upper().split("@")[0] if "-" in n else "CBC"
            fl = [("medium", "CBC-mode SSH cipher")] if mode == "CBC" else []
            return "AES", {"key_bits": bits, "mode": mode, "integrity": mode != "CBC"}, fl
        if n.startswith("chacha20"):
            return "ChaCha20-Poly1305", {}, flags
        if n == "3des-cbc":
            return "3DES", {}, flags
        if n in ("arcfour", "arcfour128", "arcfour256"):
            return "RC4", {}, flags
        if n == "blowfish-cbc":
            return "Blowfish", {}, flags
        if n == "cast128-cbc":
            return "CAST5", {}, flags
        if n == "none":
            return "NULL-CIPHER", {}, flags
        return kb.UNKNOWN, {}, flags
    if kind == "mac":
        base = n.replace("-etm", "")
        if base.startswith("hmac-sha2-"):
            return "HMAC", {"hash": "SHA-" + base.split("-")[-1]}, flags
        if base.startswith("hmac-sha1"):
            return "HMAC", {"hash": "SHA-1"}, [("low", "HMAC-SHA1 in SSH (non-collision use)")]
        if base.startswith("hmac-md5"):
            return "HMAC", {"hash": "MD5"}, [("high", "HMAC-MD5")]
        if base.startswith("umac"):
            return "HMAC", {}, flags
        return kb.UNKNOWN, {}, flags
    return kb.UNKNOWN, {}, flags


def probe_ssh(ctx: Ctx, host: str, port: int) -> dict:
    s = open_conn(ctx, host, port, "ssh")
    try:
        s.settimeout(ctx.scope.timeout)
        banner = b""
        while b"\n" not in banner and len(banner) < 4096:
            c = s.recv(1024)
            if not c:
                break
            banner += c
        if not banner.startswith(b"SSH-"):
            raise ProbeError("protocol", f"not an SSH banner: {banner[:40]!r}")
        first, _, rest = banner.partition(b"\n")
        s.sendall(b"SSH-2.0-pqc_atlas_probe\r\n")
        data = rest
        deadline = time.monotonic() + ctx.scope.timeout
        while time.monotonic() < deadline:
            if len(data) >= 5:
                plen = struct.unpack(">I", data[:4])[0]
                if plen > 100000:
                    raise ProbeError("protocol", "implausible SSH packet length")
                if len(data) >= 4 + plen:
                    break
            s.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                c = s.recv(8192)
            except socket.timeout:
                break
            if not c:
                break
            data += c
        try:
            kex = parse_ssh_kexinit(data)
        except (ValueError, struct.error, IndexError) as e:
            raise ProbeError("protocol", f"could not parse KEXINIT: {e}")
        return {"banner": first.decode("ascii", "replace").strip(), "kexinit": kex}
    except socket.timeout:
        raise ProbeError("timeout", "timeout reading SSH banner/KEXINIT")
    finally:
        s.close()


def ssh_observations(ctx: Ctx, ep, R: dict, loc: str):
    M = "net.ssh_kexinit"
    k = R["kexinit"]
    banner = R["banner"]
    import re
    m = re.search(r"OpenSSH[_-](\d+\.\d+)", banner)
    ver = m.group(1) if m else None
    cap = kb.library_pqc_capability("openssh", ver)[0] if ver else "unknown"
    stack_cap = True if cap == "capable" else False if cap == "not_capable" else None
    common = dict(method=M, evidence_kind="confirmed_observed", location=loc, usage_state="configured")
    lim = ["algorithms are what the server ADVERTISES in SSH_MSG_KEXINIT; the negotiated set depends on the client proposal"]
    ctx.emit(Observation(asset_id=ep.id, category="library", algorithm="openssh" if ver else f"ssh-server:{banner}", api="ssh.banner", title=f"SSH server software: {banner}",
                         params={}, detail={"banner": banner, "version": ver, "pqc_capability": cap}, attrs={"pqc_capability": cap, "version": ver,
                         "pqc_note": kb.library_pqc_capability("openssh", ver)[1] if ver else "banner does not reveal a recognised OpenSSH version",
                         "protocol": "ssh"}, method=M, evidence_kind="confirmed_observed", location=loc, usage_state="declared_only",
                         limitations=["software/version taken from the self-reported banner (can be masked or backported)"]))
    first_supported = next((n for n in SSH_REFERENCE_CLIENT_KEX if n in k["kex"]), None)
    for name in k["kex"]:
        if name.startswith(("ext-info", "kex-strict")):
            continue
        algo, params, flags = ssh_algo(name, "kex")
        pqd = bool((kb.get(algo) or {}).get("pqc"))
        ctx.emit(Observation(asset_id=ep.id, category="key_establishment", algorithm=algo if algo != kb.UNKNOWN else name, api=f"ssh.kex.{name}", params=params,
                             title=f"SSH key exchange advertised: {name}", attrs={"protocol": "ssh", "classical_flags": flags, "stack_pqc_capable": stack_cap,
                             "passive_collection_possible": True}, limitations=lim, detail={"algorithm_name": name}, **common))
    if first_supported:
        algo, params, flags = ssh_algo(first_supported, "kex")
        ssh_hybrid = bool((kb.get(algo) or {}).get("pqc")) or any(
            (kb.get(ssh_algo(n, "kex")[0]) or {}).get("pqc") for n in k["kex"] if not n.startswith(("ext-info", "kex-strict")))
        ctx.emit(Observation(asset_id=ep.id, category="key_establishment", algorithm=algo, api="ssh.reference_negotiated_kex", params=params,
                             title=f"SSH key exchange a modern OpenSSH client would negotiate: {first_supported}", method=M, evidence_kind="inferred",
                             location=loc, usage_state="configured", detail={"reference_client_order": SSH_REFERENCE_CLIENT_KEX[:5]},
                             attrs={"protocol": "ssh", "classical_flags": flags, "stack_pqc_capable": stack_cap, "passive_collection_possible": True,
                                    "endpoint_hybrid_observed": ssh_hybrid},
                             limitations=["computed from the server's KEXINIT and a reference client preference list; not an observed negotiation"]))
    for name in k["host_key"]:
        algo, params, flags = ssh_algo(name, "host_key")
        ctx.emit(Observation(asset_id=ep.id, category="signature", algorithm=algo if algo != kb.UNKNOWN else name, role="signature", api=f"ssh.hostkey.{name}",
                             params=params, title=f"SSH host-key algorithm advertised: {name}", attrs={"protocol": "ssh", "classical_flags": flags, "trust_tags": ["device_identity"]},
                             limitations=lim, **common))
    for name in sorted(set(k["enc_c2s"]) | set(k["enc_s2c"])):
        algo, params, flags = ssh_algo(name, "enc")
        ctx.emit(Observation(asset_id=ep.id, category="symmetric", algorithm=algo if algo != kb.UNKNOWN else name, api=f"ssh.cipher.{name}", params=params,
                             title=f"SSH cipher advertised: {name}", attrs={"protocol": "ssh", "classical_flags": flags}, limitations=lim, **common))
    for name in sorted(set(k["mac_c2s"]) | set(k["mac_s2c"])):
        algo, params, flags = ssh_algo(name, "mac")
        ctx.emit(Observation(asset_id=ep.id, category="mac", algorithm=algo if algo != kb.UNKNOWN else name, api=f"ssh.mac.{name}", params=params,
                             title=f"SSH MAC advertised: {name}", attrs={"protocol": "ssh", "classical_flags": flags}, limitations=lim, **common))


# ---------------- collector entry ----------------------------------------------------------------

def scan_endpoint(ctx: Ctx, host: str, port: int, proto: str, snis: list[str] | None = None):
    loc = f"{host}:{port}"
    exposure, basis = classify_ip_exposure(host)
    ep = make_asset("network_endpoint", loc, None, host=host, port=port, protocol=proto)
    ep.exposure, ep.exposure_basis = exposure, basis
    ep = ctx.add_asset(ep, "net.probe")
    auth = ctx.scope.auth
    if proto in UNSUPPORTED_PROTO:
        ctx.cov.record(ep.id, "net.tls_handshake", "unsupported", UNSUPPORTED_PROTO[proto], plane="network")
        return
    if not auth.active_scan:
        ctx.cov.record(ep.id, "net.tls_handshake" if proto != "ssh" else "net.ssh_kexinit", "excluded", "active scanning not authorized (authorization.active_scan=false)", plane="network")
        ctx.audit.log("probe_denied", target=loc, reason="active_scan disabled")
        return
    ok, why = auth.host_allowed(host)
    if not ok or not auth.port_allowed(port):
        reason = why if not ok else f"port {port} not in allowed_ports"
        ctx.cov.record(ep.id, "net.tls_handshake" if proto != "ssh" else "net.ssh_kexinit", "excluded", reason, plane="network")
        ctx.audit.log("probe_denied", target=loc, reason=reason)
        return
    ctx.audit.log("probe_start", target=loc, protocol=proto, authorized_by=auth.authorized_by, basis=why)
    # CDN range attribution (only when published ranges are configured): resolve the endpoint to ALL its addresses,
    # match every provider whose ranges contain them (several providers may match; nothing is picked silently).
    attrib, edge_note = None, ""
    if ctx.cdn_matcher is not None:
        from .. import cdnranges
        ips, rerr = cdnranges.resolve_host(host, port)
        attrib = {"asset_id": ep.id, "endpoint": loc, "ips": ips, "matches": [], "resolution_error": rerr, "probed": False}
        if ips:
            per_ip = {ip: ctx.cdn_matcher.match(ip) for ip in ips}
            attrib["matches"] = sorted(set(m for ms in per_ip.values() for m in ms))
            ep.identifiers.setdefault("resolved_ips", ips)
            if attrib["matches"]:
                # mixed attribution is stated, never resolved to one provider: every match is kept, and so is the count outside
                ep.identifiers.setdefault("cdn_providers", sorted({p for p, _c in attrib["matches"]}))
                ep.identifiers.setdefault("cdn_matches", sorted(f"{p}:{c}" for p, c in attrib["matches"]))
                edge_note = "; ".join(f"{p} edge ({c})" for p, c in attrib["matches"])
                outside = [ip for ip, ms in per_ip.items() if not ms]
                if outside:
                    edge_note += f"; {len(outside)} of {len(ips)} resolved addresses are outside every published range"
        if ips or rerr:
            ctx.cdn_note(attrib)
    try:
        if proto == "ssh":
            R = probe_ssh(ctx, host, port)
            ssh_observations(ctx, ep, R, loc)
            if edge_note:
                attrib["probed"] = True
            ctx.cov.record(ep.id, "net.ssh_kexinit", "success",
                           "KEXINIT parsed" + (f"; endpoint resolves into a published CDN range ({edge_note}): this describes "
                                               "the CDN edge, not the origin" if edge_note else ""),
                           plane="network", banner=R["banner"])
        else:
            R = probe_tls(ctx, ep, host, port, proto, snis)
            cap = R.get("sni_capped")
            if not R["versions"] or (all(v is None for v in R["versions"].values()) and not R.get("negotiated")):
                if any("no TLS response" in e for e in R["errors"]):
                    if attrib is not None:
                        attrib["probed"] = True          # the CDN edge answered the connection (just not with TLS)
                    # the port answers the connection but speaks no TLS: a coverage result, not a scan failure
                    msg = "port answers the connection but not with TLS: recorded as 'not TLS', not as a failure (a filter that drops after connect would look the same)"
                    ctx.cov.record(ep.id, "net.tls_handshake", "unsupported", msg, plane="network")
                    ctx.cov.record(ep.id, "net.pq_group_probe", "unsupported", "not a TLS endpoint: no PQ groups to probe", plane="network")
                else:
                    msg = "; ".join(R["errors"]) or "no TLS response"
                    ctx.cov.record(ep.id, "net.tls_handshake", "failed", msg, plane="network")
                    ctx.cov.record(ep.id, "net.pq_group_probe", "failed", msg, plane="network")
            else:
                if edge_note:
                    attrib["probed"] = True
                tls_observations(ctx, ep, R, loc)
                partial = bool(R["errors"]) and not R["certs"]
                reason = "; ".join(R["errors"]) or "handshake probes completed"
                if cap:
                    reason += f"; SNI hostnames capped: certificates checked for {cap[1]} of {cap[0]} names on this address"
                if edge_note:
                    # a note, never a downgrade: the probe succeeded; it measured the CDN edge, not the origin
                    reason += f"; endpoint resolves into a published CDN range ({edge_note}): this describes the CDN edge, not the origin"
                ctx.cov.record(ep.id, "net.tls_handshake", "partial" if partial else "success",
                               reason, plane="network", probes=R["probes"], cert_source=R.get("cert_source"))
                tls13 = R["versions"].get("TLSv1.3")
                ctx.cov.record(ep.id, "net.pq_group_probe", "success" if tls13 is not None else "partial",
                               "PQ/hybrid group support probed via HelloRetryRequest" if tls13 else "TLS 1.3 not supported by server: PQ groups cannot be negotiated; probe not applicable",
                               plane="network")
        ctx.audit.log("probe_done", target=loc)
    except ProbeError as e:
        res = {"timeout": "timeout", "refused": "inaccessible", "unreachable": "inaccessible", "protocol": "failed"}[e.kind]
        methods = ["net.ssh_kexinit"] if proto == "ssh" else ["net.tls_handshake", "net.pq_group_probe"]
        for m in methods:
            ctx.cov.record(ep.id, m, res, str(e), plane="network")
        ctx.audit.log("probe_failed", target=loc, kind=e.kind, error=str(e))


MAX_CIDR_HOSTS = 4096


def expand_hosts(ctx: Ctx, t: dict) -> list[str]:
    """A network target may name `host`, a list `hosts`, and/or a `cidr` (expanded to its usable addresses).
    Hostnames are never discovered or enumerated: wildcards in authorization.allowed_hosts only PERMIT names you list explicitly."""
    import ipaddress
    out = list(t.get("hosts") or []) + ([t["host"]] if t.get("host") else [])
    if t.get("cidr"):
        net = ipaddress.ip_network(t["cidr"], strict=False)
        if net.num_addresses > MAX_CIDR_HOSTS:
            raise ValueError(f"cidr {t['cidr']} has {net.num_addresses} addresses; the limit is {MAX_CIDR_HOSTS} per target (split it)")
        out += [str(a) for a in (net.hosts() if net.num_addresses > 2 else net)]
    return list(dict.fromkeys(out))


def collect(ctx: Ctx):
    from concurrent.futures import ThreadPoolExecutor
    jobs = []
    for t in ctx.scope.targets.get("network", []):
        snimap = t.get("sni") or {}
        for host in expand_hosts(ctx, t):
            for port in (t.get("ports") or [443]):
                if not ctx.scope.in_shard(f"{host}:{port}"):
                    continue
                proto = t.get("protocol", "auto")
                if proto == "auto":
                    proto = DEFAULT_PORT_PROTO.get(int(port), "tls")
                jobs.append((host, int(port), proto, snimap.get(host) or []))
    def run(j):
        try:
            scan_endpoint(ctx, *j)
        except Exception as e:  # noqa: BLE001
            a = ctx.add_asset(make_asset("network_endpoint", f"{j[0]}:{j[1]}", None, host=j[0], port=j[1], protocol=j[2]), "net.probe")
            ctx.cov.record(a.id, "net.tls_handshake" if j[2] != "ssh" else "net.ssh_kexinit", "failed", f"unexpected error: {type(e).__name__}: {e}", plane="network")
        finally:
            if ctx.scope.progress:                       # live progress: one call per endpoint, reached or not
                try:
                    ctx.scope.progress(j[0], j[1])
                except Exception:  # noqa: BLE001
                    pass
    with ThreadPoolExecutor(max_workers=max(1, ctx.scope.workers)) as ex:
        list(ex.map(run, jobs))
    _record_cdn_attribution(ctx, len(jobs))


def _record_cdn_attribution(ctx: Ctx, total: int):
    """Group the run's endpoint attributions under ONE 'cdn-edge:<provider>' asset per provider (its detail page lists
    every affected endpoint and its matched ranges), and note on it what the attribution means. NO finding and NO
    observation is emitted: attribution is a fact about the scan, not a vulnerability, and the endpoints themselves
    keep their normal coverage - a CDN-fronted endpoint is still fully probed and stays 'assessed'."""
    from .. import cdnranges
    if ctx.cdn_matcher is None or not ctx.cdn_attrib:
        return
    by_prov: dict[str, list[dict]] = {}
    for e in ctx.cdn_attrib:
        if not e.get("probed"):                      # only endpoints the CDN edge actually answered; a refused port says nothing
            continue
        for prov, _cidr in e.get("matches") or []:
            by_prov.setdefault(prov, []).append(e)
    for prov in sorted(by_prov):
        eps = by_prov[prov]
        snap = ctx.cdn_matcher.sources.get(prov) or {}
        names = sorted({e["endpoint"] for e in eps})
        cidrs = sorted({c for e in eps for p, c in (e.get("matches") or []) if p == prov})
        age = cdnranges.snapshot_age_days(snap)
        a = ctx.add_asset(make_asset("cdn", f"cdn-edge:{prov}", None, provider=prov, account=None, kind="cdn_edge_attribution"), "cdn.range_attribution")
        a.context["wtype"] = "cdn"                     # the taxonomy's own 'CDN / edge provider' type (a CDN is not a SaaS platform)
        a.context["cdn_attribution"] = {               # the whole grouping detail lives on the asset, not in a finding
            "endpoints": [{"endpoint": e["endpoint"], "ips": e.get("ips") or [],
                           "cidrs": sorted(c for p, c in (e.get("matches") or []) if p == prov)} for e in eps],
            "matched_cidrs": cidrs, "scanned": total, "snapshot_source": snap.get("source") or "manual",
            "snapshot_age_days": age, "resolution_errors": sorted({e["resolution_error"] for e in eps if e.get("resolution_error")}),
            "note": f"The TLS results for these endpoints describe the {prov} edge serving them, not necessarily the origin "
                    "server behind it; origin cryptography is not assessed by those probes. Attribution is inferred from the "
                    "provider's published IP-range list, not proof of proxying."}
        ctx.cov.record(a.id, "cdn.range_attribution", "success", f"{len(names)} of the {total} scanned endpoints resolved into {prov}'s "
                       f"published ranges ({', '.join(cidrs[:4])}{'...' if len(cidrs) > 4 else ''}) from {snap.get('source') or 'manual'} list"
                       + (f" (snapshot {age} day(s) old)" if age is not None else ""), plane="network")

