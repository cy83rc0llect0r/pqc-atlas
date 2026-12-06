"""Network/security appliance configuration exports (FortiOS first). Read-only parsing of an exported config: evidence is
'confirmed_configured'; what the device actually NEGOTIATES is not observed (reported as an explicit coverage gap)."""
from __future__ import annotations

import re
from pathlib import Path

from .. import kb
from ..model import Asset, make_asset
from .base import Ctx, read_text_safe
from .config import Cfg

TOK = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')

# IKE/IPsec Diffie-Hellman group numbers (RFC 3526/5114/7919-style numbering used by FortiOS)
DH_GROUPS = {"1": ("DH", {"key_bits": 768}), "2": ("DH", {"key_bits": 1024}), "5": ("DH", {"key_bits": 1536}), "14": ("DH", {"key_bits": 2048}), "15": ("DH", {"key_bits": 3072}),
             "16": ("DH", {"key_bits": 4096}), "17": ("DH", {"key_bits": 6144}), "18": ("DH", {"key_bits": 8192}), "19": ("ECDH", {"curve": "P-256"}),
             "20": ("ECDH", {"curve": "P-384"}), "21": ("ECDH", {"curve": "P-521"}), "31": ("X25519", {}), "32": ("X448", {})}
TLS_NAMES = {"sslv3": "SSLv3", "tlsv1-0": "TLSv1.0", "tlsv1-1": "TLSv1.1", "tlsv1-2": "TLSv1.2", "tlsv1-3": "TLSv1.3", "tls-1.0": "TLSv1.0", "tls-1.1": "TLSv1.1", "tls-1.2": "TLSv1.2", "tls-1.3": "TLSv1.3",
             "tlsv1.0": "TLSv1.0", "tlsv1.1": "TLSv1.1", "tlsv1.2": "TLSv1.2", "tlsv1.3": "TLSv1.3", "tlsv1": "TLSv1.0"}
SECRET_KEYS = ("psksecret", "password", "passwd", "secret", "ENC ", "private-key", "privatekey", "psk")


def norm_tls(v: str) -> str | None:
    m = re.fullmatch(r"(?i)(?:tls)?-?v?1[-._]?([0-3])", v.strip().replace(" ", ""))
    if m:
        return f"TLSv1.{m.group(1)}"
    return TLS_NAMES.get(v.strip().lower().replace(" ", ""))


def _split(line: str) -> list[str]:
    return [a or b for a, b in TOK.findall(line)]


def parse_fortios(text: str) -> dict:
    """-> {'meta': {...}, 'records': [{'path': 'vpn ipsec phase1-interface', 'entry': 'name'|None, 'settings': {k: (value, line)}, 'line': n}]}"""
    meta, records, stack, cur = {}, [], [], {}
    m = re.search(r"#config-version=([A-Za-z0-9\-]+?)-(\d+\.\d+\.\d+)-FW-build(\d+)", text)
    if m:
        meta.update(model=m.group(1), firmware=m.group(2), build=m.group(3))
    def rec(path, entry, line):
        key = (path, entry)
        if key not in cur:
            cur[key] = {"path": path, "entry": entry, "settings": {}, "line": line}
            records.append(cur[key])
        return cur[key]
    cfgpath: list[str] = []
    entries: list[str | None] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        t = _split(line)
        w = t[0].lower()
        if w == "config" and len(t) > 1:
            cfgpath.append(" ".join(t[1:]))
            entries.append(None)
            rec(" / ".join(cfgpath), None, n)
        elif w == "edit" and len(t) > 1:
            entries[-1:] = [t[1]] if entries else [t[1]]
            rec(" / ".join(cfgpath), entries[-1], n)
        elif w == "next":
            if entries:
                entries[-1] = None
        elif w == "end":
            if cfgpath:
                cfgpath.pop()
                entries.pop()
        elif w == "set" and len(t) > 2 and cfgpath:
            rec(" / ".join(cfgpath), entries[-1], n)["settings"][t[1].lower()] = (" ".join(t[2:]), n)
    return {"meta": meta, "records": records}


def _find(parsed, prefix: str):
    return [r for r in parsed["records"] if r["path"] == prefix or r["path"].startswith(prefix + " /") ]


def _val(rec, key, default=None):
    v = rec["settings"].get(key)
    return v[0] if v else default


def scan_fortios(ctx: Ctx, name: str, path: Path, orig: str) -> Asset:
    text = read_text_safe(path, 20_000_000) or ""
    parsed = parse_fortios(text)
    gl = [r for r in parsed["records"] if r["path"] == "system global"]
    host = _val(gl[0], "hostname") if gl else None
    ident = {"vendor": "fortinet", "original_file": orig, **{k: v for k, v in parsed["meta"].items() if k != "build"}}
    if host:
        ident["hostname"] = host
    appliance = ctx.add_asset(make_asset("network_appliance", host or name, None, **ident), "appliance.config")
    if not parsed["records"]:
        ctx.cov.record(appliance.id, "appliance.config", "failed", "no FortiOS 'config ... end' blocks found; file is not a FortiOS configuration export", plane="appliance")
        return appliance
    c = Cfg(ctx, appliance, orig, method="appliance.config")
    n_obs_before = len(ctx.observations)

    def prot_list(raw):
        out = []
        for tok in re.split(r"[\s,]+", raw.lower()):
            n = norm_tls(tok) if tok else None
            if n:
                out.append(n)
        return out

    def min_proto(rec, key, label):
        v = _val(rec, key)
        if not v:
            return
        pv = norm_tls(v)
        if pv:
            c.emit(rec["settings"][key][1], f"set {key} {v}", pv, "protocol", title=f"{label}: minimum TLS version {pv}", api=f"fortios:{rec['path']}:{key}", attrs={"protocol_version": pv, "role": "minimum_allowed"},
                   lim=["this is the MINIMUM accepted version: versions above it are accepted too, and the negotiated version is not observed"])

    for r in gl:
        for key, label in (("admin-https-ssl-versions", "Admin HTTPS"), ("admin-https-ssl-ciphersuites", "Admin HTTPS")):
            v = _val(r, key)
            if v and key.endswith("versions"):
                for pv in prot_list(v):
                    c.emit(r["settings"][key][1], f"set {key} {v}", pv, "protocol", title=f"{label}: {pv} enabled", api=f"fortios:system global:{key}:{pv}", attrs={"protocol_version": pv})
        min_proto(r, "ssl-min-proto-version", "System SSL")
        if _val(r, "admin-telnet") == "enable":
            c.emit(r["settings"]["admin-telnet"][1], "set admin-telnet enable", "PLAINTEXT-TRANSPORT", "protocol", title="Admin telnet enabled (unencrypted management)", api="fortios:admin-telnet")
        if _val(r, "admin-http") == "enable" or _val(r, "admin-port") and _val(r, "admin-https-redirect") == "disable":
            pass
        if _val(r, "strong-crypto") == "disable":
            c.emit(r["settings"]["strong-crypto"][1], "set strong-crypto disable", "WEAK-CIPHER-POLICY", "protocol", title="FortiOS strong-crypto disabled (legacy TLS/ciphers may be offered)", api="fortios:strong-crypto",
                   flags=[("medium", "strong-crypto disabled: weak ciphers and legacy protocol versions can be allowed")], lim=["exact versions offered depend on firmware"])
    for r in _find(parsed, "vpn ssl settings"):
        min_proto(r, "ssl-min-proto-ver", "SSL-VPN")
        min_proto(r, "ssl-min-proto-version", "SSL-VPN")
        alg = _val(r, "algorithm")
        if alg in ("low", "medium"):
            c.emit(r["settings"]["algorithm"][1], f"set algorithm {alg}", "AES-128-CBC" if alg == "medium" else "3DES", "symmetric", "encryption", title=f"SSL-VPN cipher strength '{alg}' permits weaker ciphers",
                   api=f"fortios:vpn ssl settings:algorithm:{alg}", lim=["'low'/'medium' allow a range of ciphers; the exact set depends on firmware"])
    for r in _find(parsed, "vpn ipsec phase1-interface") + _find(parsed, "vpn ipsec phase1"):
        who = r["entry"] or "phase1"
        ike = _val(r, "ike-version", "1")
        for dh in re.split(r"[\s,]+", _val(r, "dhgrp", "") or ""):
            if dh in DH_GROUPS:
                a, p = DH_GROUPS[dh]
                c.emit(r["settings"]["dhgrp"][1], f"set dhgrp {_val(r, 'dhgrp')}", a, "key_establishment", "key_establishment", p, f"IPsec phase1 '{who}': DH group {dh}", f"fortios:{who}:dhgrp:{dh}", attrs={"protocol": "ipsec"})
        for tok in re.split(r"[\s,]+", _val(r, "proposal", "") or ""):
            if not tok:
                continue
            _ike_proposal(c, r, "proposal", tok, who)
        if "ml-kem" in (_val(r, "dhgrp", "") + _val(r, "proposal", "")).lower() or "kyber" in (_val(r, "dhgrp", "") + _val(r, "proposal", "")).lower():
            c.emit(r["settings"].get("dhgrp", r["settings"].get("proposal", ("", r["line"])))[1], "post-quantum KEM referenced", "ML-KEM-768", "key_establishment", "key_establishment", {}, f"IPsec phase1 '{who}': ML-KEM referenced in configuration",
                   f"fortios:{who}:mlkem", attrs={"protocol": "ipsec"}, lim=["referenced in configuration only; negotiation not observed"])
        if ike == "1" and _val(r, "mode") == "aggressive":
            c.emit(r["settings"]["mode"][1], "set mode aggressive", "IKEV1-AGGRESSIVE-MODE", "protocol", title=f"IPsec '{who}': IKEv1 aggressive mode", api=f"fortios:{who}:aggressive",
                   flags=[("medium", "IKEv1 aggressive mode exposes identity and PSK hash material")])
    for r in _find(parsed, "vpn ipsec phase2-interface") + _find(parsed, "vpn ipsec phase2"):
        who = r["entry"] or "phase2"
        for tok in re.split(r"[\s,]+", _val(r, "proposal", "") or ""):
            if tok:
                _ike_proposal(c, r, "proposal", tok, who)
        if _val(r, "pfs") == "disable":
            c.emit(r["settings"]["pfs"][1], "set pfs disable", "WEAK-CIPHER-POLICY", "protocol", title=f"IPsec phase2 '{who}': PFS disabled", api=f"fortios:{who}:nopfs",
                   flags=[("medium", "PFS disabled: compromise of the IKE key exposes recorded ESP traffic")])
    for r in parsed["records"]:
        for key in ("min-allowed-ssl-version", "ssl-min-proto-version"):
            if key in r["settings"] and r["path"] not in ("system global", "vpn ssl settings"):
                min_proto(r, key, f"{r['path']} {r['entry'] or ''}".strip())
    for r in _find(parsed, "user ldap"):
        if not r["entry"]:
            continue
        if _val(r, "secure", "disable") == "disable":
            c.emit(r["settings"].get("secure", ("", r["line"]))[1], "ldap without TLS", "PLAINTEXT-TRANSPORT", "protocol", title=f"LDAP server '{r['entry']}' used without TLS", api=f"fortios:ldap:{r['entry']}")
    n_obs = len(ctx.observations) - n_obs_before
    ctx.cov.record(appliance.id, "appliance.config", "success", f"parsed {len(parsed['records'])} config blocks, {n_obs} cryptographic settings", plane="appliance")
    ctx.cov.record(appliance.id, "appliance.negotiation", "unsupported", "configuration export only: the parameters the device actually negotiates are not observed. Probe its VPN/admin endpoints (authorised active scan) to observe them.", plane="appliance")
    ctx.audit.log("appliance_parsed", name=name, vendor="fortinet", blocks=len(parsed["records"]))
    return appliance


def _ike_proposal(c: Cfg, r: dict, key: str, tok: str, who: str):
    """FortiOS proposals look like 'aes256-sha256', 'aes128gcm-prfsha256', '3des-md5', 'chacha20poly1305-prfsha256'."""
    low = tok.lower()
    parts = low.split("-")
    enc, integ = parts[0], parts[1] if len(parts) > 1 else ""
    line = r["settings"][key][1]
    algo = None
    m = re.match(r"aes(128|192|256)(gcm|ctr)?$", enc)
    if m:
        mode = {"gcm": "GCM", "ctr": "CTR"}.get(m.group(2) or "", "CBC")
        algo = ("AES-%s-%s" % (m.group(1), mode))
    elif enc in ("3des", "des"):
        algo = "3DES" if enc == "3des" else "DES"
    elif enc.startswith("chacha20"):
        algo = "ChaCha20-Poly1305"
    elif enc == "null":
        algo = "NULL-CIPHER"
    if algo:
        c.emit(line, f"set {key} ... {tok}", algo, "symmetric", "encryption", title=f"IPsec '{who}': {algo} proposal", api=f"fortios:{who}:{tok}:enc")
    for hn in (integ.replace("prf", ""),):
        hmap = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
        if hn in hmap:
            c.emit(line, f"set {key} ... {tok}", hmap[hn], "hash", "integrity" if not integ.startswith("prf") else "kdf", title=f"IPsec '{who}': {hmap[hn]} integrity/PRF", api=f"fortios:{who}:{tok}:hash")
