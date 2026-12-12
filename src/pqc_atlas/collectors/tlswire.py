"""Pure TLS wire-format helpers: ClientHello construction and server-flight parsing.

No sockets here, so everything is unit-testable with byte fixtures.

Scientific notes
----------------
* Group *support* test: offer supported_groups=[G] with an EMPTY key_share. RFC 8446 s4.1.1 lets
  a client do this to ask the server to choose; a server that supports G answers with a
  HelloRetryRequest naming G, one that does not sends handshake_failure. This detects support
  without needing a valid key share for G.
* Group *negotiation* test: a ClientHello that carries real-looking key shares (for hybrid
  X25519MLKEM768 the share is a structurally valid ML-KEM-768 encapsulation key || X25519 point,
  as real clients send). The ServerHello's key_share names the group actually selected. We cannot
  complete the handshake (we hold no ML-KEM decapsulation key) and do not try to.
"""
from __future__ import annotations

import os
import secrets
import struct
from dataclasses import dataclass, field

from ..kb import data as D

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

CLASSICAL_GROUPS = [0x001D, 0x0017, 0x0018]
PQ_PROBE_GROUPS = [0x11EC, 0x11ED, 0x11EB, 0x6399, 0x639A, 0x0201, 0x0202, 0x0200]
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
# TLS 1.2 and below. Includes the NULL (no encryption), anonymous-DH (no authentication) and
# EXPORT-grade suites: a probe that never OFFERS them can never report that a server ACCEPTS
# them, so they are part of every legacy version probe and the suite enumeration.
TLS12_SUITES = [0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA8, 0xCCA9, 0xC009, 0xC00A, 0xC013, 0xC014, 0xC027, 0xC028,
                0x009E, 0x009F, 0x0033, 0x0039, 0x009C, 0x009D, 0x002F, 0x0035, 0x003C, 0x003D, 0x000A, 0x0005, 0x0004, 0xC011, 0xC012,
                0x0001, 0x0002, 0x003B,                 # NULL: no encryption at all
                0x0034, 0x003A, 0x006B, 0x00A6, 0x001B,  # anonymous DH: no authentication
                0x0003, 0x0006, 0x0008, 0x000B, 0x000E]  # EXPORT-grade (40-bit)
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601, 0x0201, 0x0203]


def _u8(n): return struct.pack(">B", n)
def _u16(n): return struct.pack(">H", n)
def _u24(n): return struct.pack(">I", n)[1:]
def _vec16(b): return _u16(len(b)) + b
def _vec8(b): return _u8(len(b)) + b
def _ext(t, body): return _u16(t) + _vec16(body)


def fake_mlkem768_encapsulation_key() -> bytes:
    """A syntactically valid ML-KEM-768 encapsulation key (all 12-bit coefficients < q=3329).

    Passes the FIPS 203 modulus check, so a conforming server proceeds to encapsulate.
    It is random data, NOT a key we can decapsulate with.
    """
    q = 3329
    coeffs = [secrets.randbelow(q) for _ in range(768)]
    out = bytearray()
    for i in range(0, 768, 2):
        a, b = coeffs[i], coeffs[i + 1]
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0xF) << 4), b >> 4])
    return bytes(out) + os.urandom(32)


def _key_share_entry(group: int) -> bytes | None:
    if group == 0x001D:
        return _u16(group) + _vec16(os.urandom(32))
    if group == 0x11EC:  # X25519MLKEM768: ML-KEM-768 ek || X25519
        return _u16(group) + _vec16(fake_mlkem768_encapsulation_key() + os.urandom(32))
    return None   # other groups: only supported-group probing (no share built)


def build_client_hello(server_name: str | None, *, groups: list[int], shares: list[int] | None = None,
                       tls13: bool = True, legacy_version: int = 0x0303, record_version: int = 0x0301,
                       suites: list[int] | None = None, empty_key_share: bool = False,
                       sig_algs: list[int] | None = None) -> bytes:
    suites = suites if suites is not None else (TLS13_SUITES + TLS12_SUITES if tls13 else TLS12_SUITES)
    exts = b""
    if server_name:
        sn = server_name.encode("idna")
        exts += _ext(0, _vec16(b"\x00" + _vec16(sn)))
    exts += _ext(10, _vec16(b"".join(_u16(g) for g in groups)))
    exts += _ext(11, _vec8(b"\x00"))
    exts += _ext(13, _vec16(b"".join(_u16(s) for s in (sig_algs or SIG_ALGS))))
    exts += _ext(23, b"")
    if tls13:
        exts += _ext(43, _vec8(_u16(0x0304) + _u16(0x0303)))
        exts += _ext(45, _vec8(b"\x01"))
        if empty_key_share:
            ks = b""
        else:
            ks = b"".join(e for e in (_key_share_entry(g) for g in (shares or [groups[0]])) if e)
        exts += _ext(51, _vec16(ks))
    body = (_u16(legacy_version) + os.urandom(32) + _vec8(os.urandom(32 if tls13 else 0)) +
            _vec16(b"".join(_u16(s) for s in suites)) + _vec8(b"\x00") + _vec16(exts))
    hs = _u8(1) + _u24(len(body)) + body
    return _u8(22) + _u16(record_version) + _vec16(hs)


@dataclass
class ServerHello:
    version: int = 0
    selected_version: int | None = None
    cipher_suite: int = 0
    is_hrr: bool = False
    key_share_group: int | None = None
    key_share_len: int | None = None
    extensions: list = field(default_factory=list)


@dataclass
class ServerFlight:
    hello: ServerHello | None = None
    alert: tuple | None = None            # (level, description)
    certificates: list = field(default_factory=list)   # DER bytes
    ske: dict | None = None                # TLS<=1.2 ServerKeyExchange info
    complete: bool = False
    error: str = ""


def parse_records(data: bytes):
    off = 0
    while off + 5 <= len(data):
        ct, ver, ln = data[off], struct.unpack(">H", data[off + 1:off + 3])[0], struct.unpack(">H", data[off + 3:off + 5])[0]
        payload = data[off + 5:off + 5 + ln]
        if len(payload) < ln:
            yield ct, ver, payload, False
            return
        yield ct, ver, payload, True
        off += 5 + ln


def parse_server_hello(body: bytes) -> ServerHello:
    sh = ServerHello()
    sh.version = struct.unpack(">H", body[0:2])[0]
    rnd = body[2:34]
    sid_len = body[34]
    p = 35 + sid_len
    sh.cipher_suite = struct.unpack(">H", body[p:p + 2])[0]
    p += 3   # suite + compression
    sh.is_hrr = rnd == HRR_RANDOM
    if p + 2 <= len(body):
        elen = struct.unpack(">H", body[p:p + 2])[0]
        p += 2
        end = min(len(body), p + elen)
        while p + 4 <= end:
            et, el = struct.unpack(">HH", body[p:p + 4])
            ev = body[p + 4:p + 4 + el]
            sh.extensions.append(et)
            if et == 43 and len(ev) >= 2:
                sh.selected_version = struct.unpack(">H", ev[:2])[0]
            elif et == 51:
                if sh.is_hrr and len(ev) >= 2:
                    sh.key_share_group = struct.unpack(">H", ev[:2])[0]
                elif len(ev) >= 4:
                    sh.key_share_group = struct.unpack(">H", ev[:2])[0]
                    sh.key_share_len = struct.unpack(">H", ev[2:4])[0]
            p += 4 + el
    return sh


def parse_server_flight(data: bytes) -> ServerFlight:
    """Parse whatever the server sent in response to a ClientHello (best-effort, bounds-checked)."""
    fl = ServerFlight()
    hs_buf = b""
    try:
        for ct, ver, payload, whole in parse_records(data):
            if ct == 21 and len(payload) >= 2:
                fl.alert = (payload[0], payload[1])
                return fl
            if ct == 22:
                hs_buf += payload
            elif ct in (20, 23):
                break   # ChangeCipherSpec / encrypted application data: rest is not parseable
        off = 0
        while off + 4 <= len(hs_buf):
            mt = hs_buf[off]
            ml = int.from_bytes(hs_buf[off + 1:off + 4], "big")
            body = hs_buf[off + 4:off + 4 + ml]
            if len(body) < ml:
                fl.error = "truncated handshake message"
                break
            if mt == 2:
                fl.hello = parse_server_hello(body)
            elif mt == 11 and fl.hello and not (fl.hello.selected_version == 0x0304):
                total = int.from_bytes(body[0:3], "big")
                p = 3
                while p + 3 <= 3 + total and p + 3 <= len(body):
                    cl = int.from_bytes(body[p:p + 3], "big")
                    fl.certificates.append(body[p + 3:p + 3 + cl])
                    p += 3 + cl
            elif mt == 12 and fl.hello and fl.hello.selected_version != 0x0304:
                fl.ske = parse_ske(body, fl.hello.cipher_suite, fl.hello.version)
            elif mt == 14:
                fl.complete = True
            off += 4 + ml
    except (IndexError, struct.error) as e:
        fl.error = f"parse error: {e}"
    return fl


def parse_ske(body: bytes, suite: int, version: int) -> dict:
    name = D.TLS_CIPHER_SUITES.get(suite, "")
    out: dict = {}
    try:
        if "_ECDHE_" in name:
            if body[0] != 3:
                return {"kind": "ECDHE", "error": "non-named curve"}
            group = struct.unpack(">H", body[1:3])[0]
            publen = body[3]
            p = 4 + publen
            out = {"kind": "ECDHE", "group": group, "group_name": D.TLS_GROUPS.get(group, f"0x{group:04x}")}
            if version >= 0x0303:
                sa = struct.unpack(">H", body[p:p + 2])[0]
                out["sig_alg"] = sa
                out["sig_alg_name"] = D.TLS_SIG_SCHEMES.get(sa, f"0x{sa:04x}")
        elif "_DHE_" in name:
            plen = struct.unpack(">H", body[0:2])[0]
            p = 2 + plen
            glen = struct.unpack(">H", body[p:p + 2])[0]
            p += 2 + glen
            yslen = struct.unpack(">H", body[p:p + 2])[0]
            p += 2 + yslen
            pbytes = body[2:2 + plen].lstrip(b"\x00")
            out = {"kind": "DHE", "dh_bits": len(pbytes) * 8 - (8 - pbytes[0].bit_length()) if pbytes else 0}
            if version >= 0x0303:
                sa = struct.unpack(">H", body[p:p + 2])[0]
                out["sig_alg"], out["sig_alg_name"] = sa, D.TLS_SIG_SCHEMES.get(sa, f"0x{sa:04x}")
    except (IndexError, struct.error):
        out["error"] = "ServerKeyExchange parse error"
    return out
