"""Cryptographic configuration parsers (evidence: confirmed_configured; usage: configured, never 'observed')."""
from __future__ import annotations

import os
import re
from pathlib import Path

from .. import kb
from ..model import Asset, Observation
from ..redact import redact_text
from .base import Ctx, read_text_safe
from .netprobe import ssh_algo

WEAK_CIPHER_TOKENS = [("RC4", "RC4", "symmetric"), ("3DES", "3DES", "symmetric"), ("DES-CBC3", "3DES", "symmetric"), ("DES", "DES", "symmetric"),
                      ("MD5", "MD5", "hash"), ("NULL", "NULL-CIPHER", "symmetric"), ("EXPORT", "DES", "symmetric"), ("RC2", "RC2", "symmetric")]


class Cfg:
    def __init__(self, ctx: Ctx, asset: Asset, rel: str, method: str = "host.config"):
        self.ctx, self.asset, self.rel, self.method = ctx, asset, rel, method

    def emit(self, line: int, text: str, algo: str, cat: str, role: str = "", params: dict | None = None, title: str = "", api: str = "",
             attrs: dict | None = None, flags: list | None = None, lim: list | None = None, state: str = "configured"):
        a = dict(attrs or {})
        if flags:
            a["classical_flags"] = flags
        self.ctx.emit(Observation(asset_id=self.asset.id, category=cat, algorithm=algo, method=self.method, evidence_kind="confirmed_configured",
                                  location=f"{self.rel}:{line}", usage_state=state, role=role, params=params or {}, title=title or api,
                                  api=api, snippet=redact_text(text.strip()), attrs=a,
                                  limitations=["configuration states what is allowed/preferred; the algorithm actually negotiated at runtime is not observed"] + (lim or [])))

    def protocols(self, line, text, protos: list[str], api):
        for pv in protos:
            self.emit(line, text, pv, "protocol", params={}, title=f"{pv} enabled by configuration", api=f"{api}:{pv}", attrs={"protocol_version": pv})

    def groups(self, line, text, items: list[str], api):
        for g in items:
            g = g.strip().lstrip("+-!")
            if not g:
                continue
            a, p = kb.normalize(g, "key_establishment")
            m = re.match(r"(?i)ffdhe(\d+)", g)
            if m:
                a, p = "DH", {"key_bits": int(m.group(1))}
            self.emit(line, text, a if a != kb.UNKNOWN else g, "key_establishment", "key_establishment", p, f"Key-exchange group configured: {g}", f"{api}:{g}",
                      attrs={"protocol": "tls"})

    def cipher_string(self, line, text, s: str, api, openssl_syntax=True):
        toks = [t for t in re.split(r"[:,\s]+", s) if t]
        for t in toks:
            if t.startswith(("!", "-")):
                continue
            tt = t.lstrip("+")
            up = tt.upper()
            for needle, algo, cat in WEAK_CIPHER_TOKENS:
                if needle in up and not up.startswith(("HIGH", "@")):
                    if needle == "DES" and ("3DES" in up or "DES-CBC3" in up):
                        continue
                    if needle == "NULL" and up in ("DEFAULT",):
                        continue
                    self.emit(line, text, algo, cat, "encryption" if cat == "symmetric" else "hash", {}, f"Cipher string enables {algo} ({tt})", f"{api}:{tt}")
                    break
            if up in ("ALL", "DEFAULT", "HIGH", "MEDIUM", "LOW", "COMPLEMENTOFDEFAULT") and "ALL" == up:
                pass
        if any(t.upper() in ("ALL", "DEFAULT", "LOW", "MEDIUM") for t in toks):
            self.ctx.note(f"{self.rel}:{line}: cipher string uses keyword expansion ({s}); effective list depends on the OpenSSL version")


def tls_protocol_set(tokens: list[str], style: str) -> tuple[list[str], list[str]]:
    """Return (enabled protocols, limitations) for nginx/apache style specs."""
    lim: list[str] = []
    allp = ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
    norm = {"sslv3": "SSLv3", "sslv2": "SSLv2", "tlsv1": "TLSv1.0", "tlsv1.0": "TLSv1.0", "tlsv1.1": "TLSv1.1", "tlsv1.2": "TLSv1.2", "tlsv1.3": "TLSv1.3"}
    if style == "nginx":
        out = []
        for t in tokens:
            n = norm.get(t.lower())
            if n:
                out.append(n)
        return out, lim
    en: set[str] = set()
    for t in tokens:
        sign = "+"
        if t[0] in "+-":
            sign, t = t[0], t[1:]
        if t.lower() == "all":
            en = set(allp) if sign == "+" else set()
            lim.append("'all' expands according to the Apache/OpenSSL build (SSLv3 is typically excluded by modern OpenSSL)")
            continue
        n = norm.get(t.lower())
        if n:
            (en.add if sign == "+" else en.discard)(n)
    return sorted(en), lim


def parse_sshd(c: Cfg, text: str, client: bool):
    kinds = {"kexalgorithms": "kex", "hostkeyalgorithms": "host_key", "pubkeyacceptedalgorithms": "host_key", "pubkeyacceptedkeytypes": "host_key",
             "ciphers": "enc", "macs": "mac", "casignaturealgorithms": "host_key", "hostbasedacceptedalgorithms": "host_key"}
    seen = set()
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#")[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key in kinds:
            seen.add(key)
            kind = kinds[key]
            modifier = val[0] if val[0] in "+-^" else ""
            names = [n for n in val.lstrip("+-^").split(",") if n]
            if modifier == "-":
                continue
            lim = [f"list is a '{modifier}' modifier of the built-in default list; defaults are version-dependent and not enumerated here"] if modifier else []
            for n in names:
                a, p, flags = ssh_algo(n, kind)
                cat = {"kex": "key_establishment", "host_key": "signature", "enc": "symmetric", "mac": "mac"}[kind]
                c.emit(i, raw, a if a != kb.UNKNOWN else n, cat, "key_establishment" if kind == "kex" else "signature" if kind == "host_key" else "", p,
                       f"SSH {kind} algorithm configured: {n}", f"{key}:{n}", flags=flags, lim=lim, attrs={"protocol": "ssh"})
        elif key == "hostkey" and not client:
            c.ctx.note(f"{c.rel}:{i}: HostKey file {val} (key type read by host.certs scan if present)")
        elif key == "permitrootlogin" or key == "protocol":
            if key == "protocol" and val.strip() == "1":
                c.emit(i, raw, "SSHv1", "protocol", params={}, title="SSH protocol 1 enabled", api="ssh.protocol1", flags=[("critical", "SSH protocol 1 is broken")])
    if not seen:
        c.ctx.note(f"{c.rel}: no explicit SSH algorithm settings; effective algorithms are the software defaults (unknown without probing the daemon)")


def parse_nginx(c: Cfg, text: str):
    """Statement-based: handles `server { ssl_protocols ...; }` written on one line as well as multi-line files."""
    stmts = []
    for i, raw in enumerate(text.splitlines(), 1):
        code = raw.split("#")[0]
        for part in re.split(r"[;{}]", code):
            if part.strip():
                stmts.append((i, raw, part.strip()))
    for i, raw, line in stmts:
        m = re.match(r"(ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_conf_command|ssl_dhparam|ssl_prefer_server_ciphers|proxy_ssl_protocols|proxy_ssl_ciphers|proxy_pass|ssl_certificate|ssl_early_data)\s+(.*)$", line)
        if not m:
            continue
        d, v = m.group(1), m.group(2).strip().strip("'\"")
        if d in ("ssl_protocols", "proxy_ssl_protocols"):
            ps, lim = tls_protocol_set(v.split(), "nginx")
            c.protocols(i, raw, ps, d)
        elif d in ("ssl_ciphers", "proxy_ssl_ciphers"):
            c.cipher_string(i, raw, v, d)
        elif d == "ssl_ecdh_curve":
            c.groups(i, raw, v.split(":"), d)
        elif d == "ssl_conf_command":
            mm = re.match(r"(?i)(Groups|Curves)\s+(\S+)", v)
            if mm:
                c.groups(i, raw, mm.group(2).split(":"), f"{d}:{mm.group(1)}")
            mm = re.match(r"(?i)(MinProtocol)\s+(\S+)", v)
            if mm:
                c.protocols(i, raw, [kb.normalize(mm.group(2))[0]], d)
        elif d == "ssl_dhparam":
            c.ctx.note(f"{c.rel}:{i}: ssl_dhparam {v} (DH parameter size read by host.certs only if the file is scanned)")
        elif d == "proxy_pass":
            term = v.startswith("https://")
            c.ctx.note(f"{c.rel}:{i}: proxy_pass {v.split()[0]} -> TLS {'re-encrypted to upstream' if term else 'TERMINATED here; upstream hop is NOT encrypted by this proxy'}")
            if v.startswith("http://") and not re.match(r"http://(127\.|localhost|unix:)", v):
                c.emit(i, raw, "INTERNAL-PLAINTEXT-HOP", "protocol", "", {}, "TLS terminated at proxy; upstream hop uses plaintext HTTP", "proxy_pass:http",
                       flags=[("medium", "plaintext hop after TLS termination (non-loopback upstream)")], attrs={"tls_termination": True},
                       lim=["whether the upstream path is a trusted/isolated segment is not known"])
        elif d == "ssl_early_data" and v == "on":
            c.ctx.note(f"{c.rel}:{i}: TLS 1.3 early data (0-RTT) enabled: replayable")


def parse_apache(c: Cfg, text: str):
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#")[0].strip()
        m = re.match(r"(?i)(SSLProtocol|SSLProxyProtocol|SSLCipherSuite|SSLProxyCipherSuite|SSLOpenSSLConfCmd)\s+(.*)$", line)
        if not m:
            continue
        d, v = m.group(1).lower(), m.group(2).strip().strip("'\"")
        if d in ("sslprotocol", "sslproxyprotocol"):
            ps, lim = tls_protocol_set(v.split(), "apache")
            for pv in ps:
                c.emit(i, raw, pv, "protocol", title=f"{pv} enabled by configuration", api=f"{d}:{pv}", attrs={"protocol_version": pv}, lim=lim)
        elif "ciphersuite" in d:
            c.cipher_string(i, raw, v, d)
        elif d == "sslopensslconfcmd":
            mm = re.match(r"(?i)(Groups|Curves)\s+(\S+)", v)
            if mm:
                c.groups(i, raw, mm.group(2).split(":"), f"SSLOpenSSLConfCmd:{mm.group(1)}")


def parse_haproxy(c: Cfg, text: str):
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#")[0].strip()
        m = re.match(r"(ssl-default-(?:bind|server)-(?:ciphers|ciphersuites|curves|options)|ssl-min-ver|ssl-max-ver)\s+(.*)$", line)
        if m:
            d, v = m.group(1), m.group(2)
            if d.endswith("curves"):
                c.groups(i, raw, v.split(":"), d)
            elif d.endswith(("ciphers", "ciphersuites")):
                c.cipher_string(i, raw, v, d)
            elif d.endswith("options"):
                for pv in re.findall(r"(?:ssl-min-ver|force-)(sslv3|tlsv1[0-3]?|tlsv1\.\d)", v, re.I):
                    c.protocols(i, raw, [kb.normalize(pv)[0]], d)
            elif d == "ssl-min-ver":
                n = kb.normalize(v.split()[0])[0]
                if n in ("SSLv3", "TLSv1.0", "TLSv1.1"):
                    c.protocols(i, raw, [n], d)
        if re.match(r"(bind|server)\b.*\bssl\b", line):
            for opt, pv in (("ssl-min-ver", None), ("no-tlsv10", None)):
                pass
            mm = re.search(r"ssl-min-ver\s+(\S+)", line)
            if mm:
                n = kb.normalize(mm.group(1))[0]
                if n in ("SSLv3", "TLSv1.0", "TLSv1.1"):
                    c.protocols(i, raw, [n], "bind.ssl-min-ver")
            if line.startswith("server") and "verify none" in line:
                c.emit(i, raw, "TLS-VERIFY-DISABLED", "config", title="Upstream TLS verification disabled (verify none)", api="haproxy.verify_none",
                       flags=[("high", "backend certificate verification disabled")])


def parse_openssl_cnf(c: Cfg, text: str):
    section = ""
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#")[0].strip()
        if not line:
            continue
        ms = re.match(r"\[\s*([\w\-.]+)\s*\]", line)
        if ms:
            section = ms.group(1)
            continue
        m = re.match(r"([\w.]+)\s*=\s*(.+)$", line)
        if not m:
            continue
        k, v = m.group(1).lower(), m.group(2).strip()
        if k in ("minprotocol", "maxprotocol"):
            n = kb.normalize(v)[0]
            if k == "minprotocol" and n in ("SSLv3", "TLSv1.0", "TLSv1.1"):
                c.protocols(i, raw, [n], "openssl.MinProtocol")
        elif k in ("groups", "curves"):
            c.groups(i, raw, v.split(":"), f"openssl.{k}")
        elif k in ("cipherstring", "ciphersuites"):
            c.cipher_string(i, raw, v, f"openssl.{k}")
        elif k in ("default_bits",) and v.isdigit():
            c.emit(i, raw, "RSA", "key_material", "", {"key_bits": int(v)}, f"Default key size {v} for newly generated RSA keys", "openssl.default_bits",
                   lim=["default applies only if the key type is RSA (req section)"])
        elif k == "default_md":
            a, p = kb.normalize(v)
            if a != kb.UNKNOWN:
                c.emit(i, raw, a, "hash", "signature", {}, f"Default signing digest {v}", "openssl.default_md", attrs={"security_context": True})
        elif k == "activate" and v in ("1", "yes"):
            c.ctx.note(f"{c.rel}:{i}: OpenSSL provider section [{section}] activated")
        elif section.endswith("sect") or section in ("providers", "provider_sect"):
            c.emit(i, raw, "openssl-provider:" + k, "library", params={}, title=f"OpenSSL provider configured: {k} = {v}", api=f"provider:{k}",
                   attrs={"pqc_capability": "capable" if "oqs" in k.lower() else "unknown", "pqc_note": "provider named in configuration; algorithms it exposes depend on the provider binary",
                          "classical_flags": []}, state="configured")


def parse_java_security(c: Cfg, text: str):
    cont = ""
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#")[0].rstrip()
        if not line.strip():
            continue
        m = re.match(r"\s*([\w.]+)\s*=\s*(.*)$", line)
        if not m:
            continue
        k, v = m.group(1), m.group(2)
        if k == "jdk.tls.disabledAlgorithms":
            disabled = v.upper()
            for pv, tok in (("SSLv3", "SSLV3"), ("TLSv1.0", "TLSV1,"), ("TLSv1.1", "TLSV1.1")):
                if tok not in disabled and not (tok == "TLSV1," and ("TLSV1," in disabled or disabled.strip().endswith("TLSV1"))):
                    c.emit(i, raw, pv, "protocol", title=f"{pv} not disabled in jdk.tls.disabledAlgorithms", api=f"jdk.tls.disabledAlgorithms:{pv}", attrs={"protocol_version": pv},
                           lim=["list may continue on following lines; multi-line values are not fully joined"])
        elif k == "jdk.tls.namedGroups":
            c.groups(i, raw, [x.strip() for x in v.split(",")], k)
        elif k.startswith("security.provider."):
            c.emit(i, raw, v.strip().split(".")[-1].lower(), "library", title=f"JCA provider: {v.strip()}", api=f"provider:{v.strip()}",
                   attrs={"pqc_capability": "unknown", "pqc_note": "JCA provider; PQC support depends on provider/JDK version", "classical_flags": []})
        elif k == "keystore.type" and v.strip().upper() == "JKS":
            c.ctx.note(f"{c.rel}:{i}: default keystore type JKS (legacy format)")


def parse_crypto_policies(c: Cfg, text: str):
    for i, raw in enumerate(text.splitlines(), 1):
        pol = raw.split("#")[0].strip()
        if pol:
            lvl = {"LEGACY": ("medium", "LEGACY system crypto-policy enables weak algorithms (SHA-1, 1024-bit RSA, TLS 1.0/1.1)"),
                   "DEFAULT": None, "FUTURE": None, "FIPS": None}.get(pol.split(":")[0].upper())
            c.emit(i, raw, "crypto-policy:" + pol, "library", title=f"System-wide crypto policy: {pol}", api="crypto-policies",
                   attrs={"pqc_capability": "unknown", "pqc_note": "policy name only; effective algorithm sets depend on distro policy modules",
                          "classical_flags": [lvl] if lvl else []})
            break


STRONGSWAN_RE = re.compile(r"^\s*(ike|esp|ah|proposals)\s*=\s*(\S+)", re.I)


def parse_ipsec(c: Cfg, text: str):
    for i, raw in enumerate(text.splitlines(), 1):
        m = STRONGSWAN_RE.match(raw.split("#")[0])
        if not m:
            continue
        for prop in m.group(2).strip("!").split(","):
            for tok in prop.split("-"):
                t = tok.lower()
                if re.fullmatch(r"modp(\d+)", t):
                    c.emit(i, raw, "DH", "key_establishment", "key_establishment", {"key_bits": int(t[4:])}, f"IKE/IPsec DH group {t}", f"ipsec:{t}", attrs={"protocol": "ipsec"})
                elif re.fullmatch(r"ecp(\d+)", t):
                    c.emit(i, raw, "ECDH", "key_establishment", "key_establishment", {"curve": f"P-{t[3:]}", "key_bits": int(t[3:])}, f"IKE/IPsec ECDH {t}", f"ipsec:{t}", attrs={"protocol": "ipsec"})
                elif t in ("curve25519", "x25519"):
                    c.emit(i, raw, "X25519", "key_establishment", "key_establishment", {}, "IKE/IPsec X25519", f"ipsec:{t}", attrs={"protocol": "ipsec"})
                elif re.fullmatch(r"(ke\d_)?ml-?kem(512|768|1024)", t):
                    c.emit(i, raw, f"ML-KEM-{re.search(r'(512|768|1024)', t).group(1)}", "key_establishment", "key_establishment", {}, f"IKE/IPsec ML-KEM ({t})", f"ipsec:{t}", attrs={"protocol": "ipsec"})
                elif re.fullmatch(r"aes(128|192|256)(gcm\d*|ccm\d*)?", t):
                    c.emit(i, raw, "AES", "symmetric", "encryption", {"key_bits": int(re.search(r"\d+", t).group(0)), "mode": "GCM" if "gcm" in t else "CCM" if "ccm" in t else "CBC"},
                           f"IPsec cipher {t}", f"ipsec:{t}", attrs={"protocol": "ipsec"})
                elif t in ("3des", "des", "blowfish128", "blowfish256"):
                    c.emit(i, raw, "3DES" if t == "3des" else "DES" if t == "des" else "Blowfish", "symmetric", "encryption", {}, f"IPsec cipher {t}", f"ipsec:{t}", attrs={"protocol": "ipsec"})
                elif t in ("md5", "sha1"):
                    c.emit(i, raw, "MD5" if t == "md5" else "SHA-1", "hash", "hash", {}, f"IPsec integrity/PRF {t}", f"ipsec:{t}", attrs={"protocol": "ipsec", "security_context": True})


def parse_wireguard(c: Cfg, text: str):
    psk = any(re.match(r"\s*PresharedKey\s*=", l) for l in text.splitlines())
    line = next((i for i, l in enumerate(text.splitlines(), 1) if re.match(r"\s*(PrivateKey|PublicKey)\s*=", l)), 1)
    c.emit(line, "[Interface] PrivateKey = [REDACTED]", "X25519", "key_establishment", "key_establishment", {}, "WireGuard Noise_IK handshake: Curve25519 (fixed)", "wireguard.handshake",
           attrs={"protocol": "wireguard", "psk_configured": psk, "stack_pqc_capable": False},
           lim=["WireGuard has no algorithm agility: handshake is X25519 + ChaCha20-Poly1305 + BLAKE2s",
                "a PresharedKey is symmetric and can add post-quantum resistance only if generated and distributed out-of-band; configured: " + str(psk)])


def parse_openvpn(c: Cfg, text: str):
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#")[0].split(";")[0].strip()
        m = re.match(r"(tls-version-min|cipher|data-ciphers|tls-cipher|tls-ciphersuites|tls-groups|ecdh-curve|auth|dh)\s*(.*)$", line)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip()
        if k == "tls-version-min":
            n = kb.normalize("tls" + v.split()[0])[0]
            if n in ("TLSv1.0", "TLSv1.1"):
                c.protocols(i, raw, [n], k)
        elif k in ("cipher", "data-ciphers"):
            for cn in re.split(r"[:,]", v):
                a, p = kb.normalize(cn.strip())
                if a != kb.UNKNOWN:
                    c.emit(i, raw, a, "symmetric", "encryption", p, f"OpenVPN data cipher {cn}", f"{k}:{cn}", attrs={"protocol": "openvpn"})
        elif k in ("tls-groups", "ecdh-curve"):
            c.groups(i, raw, v.split(":"), k)
        elif k in ("tls-cipher", "tls-ciphersuites"):
            c.cipher_string(i, raw, v, k)
        elif k == "auth":
            a, _ = kb.normalize(v)
            if a in ("MD5", "SHA-1"):
                c.emit(i, raw, a, "hash", "mac", {}, f"OpenVPN HMAC digest {v}", f"{k}:{v}", attrs={"protocol": "openvpn", "security_context": True})


def parse_kv_tls(c: Cfg, text: str, kind: str):
    """PostgreSQL / Redis / MySQL / MongoDB / Postfix / Dovecot style key-value TLS settings."""
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#")[0].strip()
        m = re.match(r"([\w.\-]+)\s*[=: ]\s*['\"]?([^'\"]*)['\"]?\s*$", line)
        if not m:
            continue
        k, v = m.group(1).lower(), m.group(2).strip()
        if k in ("ssl_min_protocol_version", "ssl_min_protocol", "tls-version", "tls_version", "smtpd_tls_mandatory_protocols", "smtpd_tls_protocols", "tls-protocols", "tls_protocols"):
            for pv in re.findall(r"(?i)(sslv[23]|tlsv1(?:\.[0-3])?)", v):
                n = kb.normalize(pv)[0]
                if n in ("SSLv3", "TLSv1.0", "TLSv1.1") and not ("!" + pv.lower()) in v.lower():
                    if k.endswith("protocols") and ("!" + pv) in v:
                        continue
                    c.protocols(i, raw, [n], k)
        elif k in ("ssl_ciphers", "tls-ciphers", "smtpd_tls_mandatory_ciphers", "ssl_cipher_list", "tls_cipher_list"):
            c.cipher_string(i, raw, v, k)
        elif k in ("ssl_ecdh_curve", "tls-ecdh-curve", "tls-groups", "ssl_curve_list"):
            c.groups(i, raw, re.split(r"[:,]", v), k)
        elif k == "ssl" and v.lower() in ("off", "no", "false", "disable"):
            c.emit(i, raw, "NULL-CIPHER", "symmetric", "encryption", {}, f"{kind}: TLS disabled", f"{kind}.ssl_off", flags=[("medium", "service configured without TLS")], attrs={"protocol": kind})
        elif k in ("security.enableencryption", "enableencryption") and v.lower() == "true":
            c.emit(i, raw, "AES", "data_at_rest", "encryption", {"key_bits": 256, "mode": "CBC"}, "MongoDB encrypted storage engine enabled", "mongod.enableEncryption",
                   attrs={"key_management": "local keyfile or KMIP (see config)", "key_wrapping": False}, lim=["cipher mode per encryptionCipherMode (default AES256-CBC)"])
        elif k in ("innodb_encrypt_tables", "innodb_redo_log_encrypt") and v.upper() in ("ON", "1", "FORCE"):
            c.emit(i, raw, "AES", "data_at_rest", "encryption", {"key_bits": 256}, f"MySQL InnoDB encryption ({k})", f"mysql.{k}", attrs={"key_management": "keyring plugin (see early-plugin-load)"},
                   lim=["InnoDB uses AES-256; master key is held by the configured keyring plugin"])


def parse_crypttab(c: Cfg, text: str):
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#")[0].strip()
        f = line.split()
        if len(f) < 2:
            continue
        opts = f[3] if len(f) > 3 else ""
        cm = re.search(r"cipher=([\w\-:.]+)", opts)
        sz = re.search(r"size=(\d+)", opts)
        cipher = cm.group(1) if cm else "(default: aes-xts-plain64 per cryptsetup defaults)"
        bits = int(sz.group(1)) if sz else None
        algo = "AES" if (not cm or cm.group(1).startswith("aes")) else kb.normalize(cm.group(1).split("-")[0])[0]
        params = {"mode": "XTS"} if "xts" in cipher else {}
        if bits:
            params["key_bits"] = bits // 2 if "xts" in cipher else bits
        c.emit(i, raw, algo, "data_at_rest", "encryption", params, f"dm-crypt volume {f[0]}: {cipher}", f"crypttab:{f[0]}",
               attrs={"key_management": "keyfile/passphrase/TPM (see crypttab field 3)", "key_wrapping": False},
               lim=["LUKS keyslots are passphrase/keyfile based (symmetric KDF); no public-key wrapping unless clevis/tang or TPM2 policy is configured"])


CONFIG_PATTERNS = [
    (re.compile(r"(^|/)sshd_config(\.d/.*)?$|(^|/)sshd_config\.d/"), "sshd"), (re.compile(r"(^|/)ssh_config(\.d/.*)?$|(^|/)ssh_config\.d/"), "ssh_client"),
    (re.compile(r"(^|/)nginx\.conf$|(^|/)nginx/.*\.conf$|(^|/)sites-(enabled|available)/"), "nginx"),
    (re.compile(r"(^|/)(httpd|apache2)\.conf$|(^|/)(httpd|apache2)/.*\.conf$|(^|/)conf\.d/ssl\.conf$|(^|/)sites-available/.*-ssl.*\.conf$"), "apache"),
    (re.compile(r"(^|/)haproxy\.cfg$"), "haproxy"), (re.compile(r"(^|/)openssl[\w.\-]*\.cnf$"), "openssl_cnf"),
    (re.compile(r"(^|/)java\.security$"), "java_security"), (re.compile(r"(^|/)crypto-policies/config$"), "crypto_policies"),
    (re.compile(r"(^|/)(ipsec\.conf|swanctl\.conf|strongswan\.conf)$|(^|/)swanctl/conf\.d/.*\.conf$"), "ipsec"),
    (re.compile(r"(^|/)(wg\d*|wireguard/.*)\.conf$"), "wireguard"), (re.compile(r"\.ovpn$|(^|/)openvpn/.*\.conf$"), "openvpn"),
    (re.compile(r"(^|/)crypttab$"), "crypttab"), (re.compile(r"(^|/)postgresql\.conf$"), "postgres"), (re.compile(r"(^|/)redis\.conf$"), "redis"), (re.compile(r"(^|/)(my|mysqld)\.cnf$|(^|/)my\.cnf$|mysql\.conf\.d/"), "mysql"),
    (re.compile(r"(^|/)mongod\.conf$"), "mongodb"), (re.compile(r"(^|/)main\.cf$"), "postfix"), (re.compile(r"(^|/)dovecot/.*\.conf(\.ext)?$"), "dovecot"),
]


def config_kind(rel: str) -> str | None:
    r = rel.replace(os.sep, "/")
    for rx, kind in CONFIG_PATTERNS:
        if rx.search(r):
            return kind
    return None


def parse_config(ctx: Ctx, asset: Asset, path: Path, rel: str, kind: str) -> bool:
    text = read_text_safe(path, 2_000_000)
    if text is None:
        return False
    c = Cfg(ctx, asset, rel)
    if kind in ("sshd", "ssh_client"):
        parse_sshd(c, text, kind == "ssh_client")
    elif kind == "nginx":
        parse_nginx(c, text)
    elif kind == "apache":
        parse_apache(c, text)
    elif kind == "haproxy":
        parse_haproxy(c, text)
    elif kind == "openssl_cnf":
        parse_openssl_cnf(c, text)
    elif kind == "java_security":
        parse_java_security(c, text)
    elif kind == "crypto_policies":
        parse_crypto_policies(c, text)
    elif kind == "ipsec":
        parse_ipsec(c, text)
    elif kind == "wireguard":
        parse_wireguard(c, text)
    elif kind == "openvpn":
        parse_openvpn(c, text)
    elif kind == "crypttab":
        parse_crypttab(c, text)
    else:
        parse_kv_tls(c, text, kind)
    return True
