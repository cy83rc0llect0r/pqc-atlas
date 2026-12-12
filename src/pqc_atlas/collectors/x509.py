"""Minimal, dependency-free DER / X.509 parser (metadata only).

Parses just enough of RFC 5280 to identify: signature algorithm, subject public
key algorithm/size/curve, validity, subject/issuer, CA flag, SAN DNS names.
It never touches private-key bodies. Unknown OIDs are surfaced as-is, never guessed.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..kb import data as D


class DERError(ValueError):
    pass


def _read_tlv(buf: bytes, off: int = 0):
    if off + 2 > len(buf):
        raise DERError("truncated")
    tag = buf[off]
    ln = buf[off + 1]
    p = off + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or p + n > len(buf):
            raise DERError("bad length")
        ln = int.from_bytes(buf[p:p + n], "big")
        p += n
    if p + ln > len(buf):
        raise DERError("length exceeds buffer")
    return tag, buf[p:p + ln], p + ln


def _children(content: bytes):
    off = 0
    while off < len(content):
        tag, val, off = _read_tlv(content, off)
        yield tag, val


def decode_oid(b: bytes) -> str:
    if not b:
        raise DERError("empty oid")
    first = b[0]
    parts = [first // 40, first % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def _parse_time(tag: int, v: bytes) -> datetime:
    s = v.decode("ascii", "replace")
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)


_ATTR_OIDS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST"}


def _parse_name(content: bytes) -> str:
    out = []
    for _, rdn in _children(content):
        for _, atv in _children(rdn):
            kids = list(_children(atv))
            if len(kids) == 2 and kids[0][0] == 0x06:
                oid = decode_oid(kids[0][1])
                out.append(f"{_ATTR_OIDS.get(oid, oid)}={kids[1][1].decode('utf-8', 'replace')}")
    return ",".join(out)


@dataclass
class ParsedCert:
    subject: str = ""
    issuer: str = ""
    serial: str = ""
    not_before: str = ""
    not_after: str = ""
    validity_years: float = 0.0
    sig_oid: str = ""
    sig_algorithm: str = "UNKNOWN"
    sig_params: dict = field(default_factory=dict)
    key_oid: str = ""
    key_algorithm: str = "UNKNOWN"
    key_params: dict = field(default_factory=dict)
    is_ca: bool | None = None
    self_signed: bool = False
    san_dns: list = field(default_factory=list)
    key_usage_present: bool = False
    version: int = 3
    unknown_oids: list = field(default_factory=list)

    def to_dict(self):
        return dict(self.__dict__)


def parse_certificate(der: bytes) -> ParsedCert:
    tag, cert, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise DERError("not a SEQUENCE")
    kids = list(_children(cert))
    if len(kids) < 3:
        raise DERError("certificate too short")
    tbs = list(_children(kids[0][1]))
    c = ParsedCert()
    i = 0
    if tbs[0][0] == 0xA0:
        ver = list(_children(tbs[0][1]))
        c.version = int.from_bytes(ver[0][1], "big") + 1 if ver else 1
        i = 1
    c.serial = tbs[i][1].hex()
    sig_inner = list(_children(tbs[i + 1][1]))
    c.sig_oid = decode_oid(sig_inner[0][1])
    c.issuer = _parse_name(tbs[i + 2][1])
    val = list(_children(tbs[i + 3][1]))
    nb, na = _parse_time(val[0][0], val[0][1]), _parse_time(val[1][0], val[1][1])
    c.not_before, c.not_after = nb.isoformat(), na.isoformat()
    c.validity_years = round((na - nb).total_seconds() / (365.25 * 86400), 2)
    c.subject = _parse_name(tbs[i + 4][1])
    c.self_signed = bool(c.subject) and c.subject == c.issuer
    spki = list(_children(tbs[i + 5][1]))
    alg = list(_children(spki[0][1]))
    c.key_oid = decode_oid(alg[0][1])
    name, params = D.OID_NAMES.get(c.key_oid, ("UNKNOWN", {}))
    c.key_algorithm, c.key_params = name, dict(params)
    if c.key_oid not in D.OID_NAMES:
        c.unknown_oids.append(c.key_oid)
    bitstr = spki[1][1]
    keybytes = bitstr[1:] if bitstr else b""
    if name == "RSA":
        try:
            _, rsa_seq, _ = _read_tlv(keybytes, 0)
            n_tag, n_val = list(_children(rsa_seq))[0]
            n_val = n_val.lstrip(b"\x00")
            c.key_params["key_bits"] = len(n_val) * 8 - (8 - n_val[0].bit_length()) if n_val else 0
        except DERError:
            pass
    elif name == "EC-KEYTYPE":
        if len(alg) > 1 and alg[1][0] == 0x06:
            coid = decode_oid(alg[1][1])
            cname, cbits = D.CURVE_OIDS.get(coid, (None, None))
            if cname:
                c.key_params.update(curve=cname, key_bits=cbits)
            else:
                c.key_params["curve_oid"] = coid
                c.unknown_oids.append(coid)
    elif name == "DSA" and len(alg) > 1:
        try:
            pq = list(_children(alg[1][1]))
            p_val = pq[0][1].lstrip(b"\x00")
            c.key_params["key_bits"] = len(p_val) * 8 - (8 - p_val[0].bit_length())
        except Exception:  # noqa: BLE001
            pass
    else:
        c.key_params["public_key_bytes"] = len(keybytes)
    sname, sparams = D.OID_NAMES.get(c.sig_oid, ("UNKNOWN", {}))
    if c.sig_oid == "1.2.840.113549.1.1.10":   # RSASSA-PSS: hash is in parameters
        sparams = dict(sparams)
        try:
            ps = list(_children(sig_inner[1][1])) if len(sig_inner) > 1 else []
            for t, v in ps:
                if t == 0xA0:
                    h_alg = list(_children(list(_children(v))[0][1]))
                    sparams["hash"] = D.HASH_OIDS.get(decode_oid(h_alg[0][1]), "UNKNOWN")
        except Exception:  # noqa: BLE001
            pass
    c.sig_algorithm, c.sig_params = sname, dict(sparams)
    if c.sig_oid not in D.OID_NAMES:
        c.unknown_oids.append(c.sig_oid)
    # extensions
    for t, v in tbs[i + 6:]:
        if t == 0xA3:
            try:
                for _, ext_seq in _children(v):
                    for _, ext in _children(ext_seq):
                        parts = list(_children(ext))
                        oid = decode_oid(parts[0][1])
                        val = parts[-1][1]
                        if oid == "2.5.29.19":   # basicConstraints
                            try:
                                _, bc, _ = _read_tlv(val, 0)
                                ch = list(_children(bc))
                                c.is_ca = bool(ch and ch[0][0] == 0x01 and ch[0][1] != b"\x00")
                            except DERError:
                                c.is_ca = None
                        elif oid == "2.5.29.15":
                            c.key_usage_present = True
                        elif oid == "2.5.29.17":   # SAN
                            _, san, _ = _read_tlv(val, 0)
                            for st, sv in _children(san):
                                if st == 0x82:
                                    c.san_dns.append(sv.decode("ascii", "replace"))
            except DERError:
                pass
    return c


def validity_window(c: "ParsedCert") -> tuple[datetime | None, datetime | None]:
    """(not_before, not_after) as aware datetimes, or (None, None) when unparseable."""
    out = []
    for s in (c.not_before, c.not_after):
        try:
            out.append(datetime.fromisoformat(s.replace("Z", "+00:00")))
        except (ValueError, AttributeError):
            out.append(None)
    return out[0], out[1]


PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def pem_certs(text: str) -> list[bytes]:
    out = []
    for m in PEM_CERT_RE.finditer(text):
        try:
            out.append(base64.b64decode("".join(m.group(1).split()), validate=False))
        except Exception:  # noqa: BLE001
            continue
    return out


def is_der_cert(data: bytes) -> bool:
    return len(data) > 40 and data[0] == 0x30 and data[1] in (0x82, 0x81, 0x83)


def parse_spki(der: bytes) -> tuple[str, dict, str]:
    """Parse a SubjectPublicKeyInfo (PEM 'PUBLIC KEY'). Returns (KB algorithm, params, oid)."""
    tag, seq, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise DERError("not a SEQUENCE")
    spki = list(_children(seq))
    alg = list(_children(spki[0][1]))
    oid = decode_oid(alg[0][1])
    name, params = D.OID_NAMES.get(oid, ("UNKNOWN", {}))
    params = dict(params)
    keybytes = spki[1][1][1:]
    if name == "RSA":
        _, rsa_seq, _ = _read_tlv(keybytes, 0)
        n_val = list(_children(rsa_seq))[0][1].lstrip(b"\x00")
        params["key_bits"] = len(n_val) * 8 - (8 - n_val[0].bit_length()) if n_val else 0
    elif name == "EC-KEYTYPE" and len(alg) > 1 and alg[1][0] == 0x06:
        cname, cbits = D.CURVE_OIDS.get(decode_oid(alg[1][1]), (None, None))
        if cname:
            params.update(curve=cname, key_bits=cbits)
    return name, params, oid


PEM_PUBKEY_RE = re.compile(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", re.S)


def pem_public_keys(text: str) -> list[bytes]:
    out = []
    for m in PEM_PUBKEY_RE.finditer(text):
        try:
            out.append(base64.b64decode("".join(m.group(1).split())))
        except Exception:  # noqa: BLE001
            pass
    return out
