"""Knowledge-base API: deterministic normalisation and classification."""
from __future__ import annotations

import re
from typing import Any

from . import data as D
from .data import ALGORITHMS, KB_VERSION  # noqa: F401

UNKNOWN = "UNKNOWN"

_ALIASES = {
    "rsa": "RSA", "rsaencryption": "RSA", "rsa-oaep": "RSA", "rsassa-pss": "RSA", "ssh-rsa": "RSA", "rsa-sha2-256": "RSA", "rsa-sha2-512": "RSA",
    "ecdsa": "ECDSA", "ecdh": "ECDH", "ecdhe": "ECDH", "ec": "EC-KEYTYPE", "ecc": "EC-KEYTYPE", "ecdsa-sha2-nistp256": "ECDSA",
    "ecdsa-sha2-nistp384": "ECDSA", "ecdsa-sha2-nistp521": "ECDSA", "ecies": "ECIES",
    "x25519": "X25519", "curve25519": "X25519", "curve25519-sha256": "X25519", "curve25519-sha256@libssh.org": "X25519", "x448": "X448",
    "ed25519": "Ed25519", "ssh-ed25519": "Ed25519", "eddsa": "Ed25519", "ed448": "Ed448",
    "dh": "DH", "dhe": "DH", "diffie-hellman": "DH", "ffdhe": "DH", "dsa": "DSA", "ssh-dss": "DSA", "elgamal": "ElGamal",
    "3des": "3DES", "des3": "3DES", "des-ede3": "3DES", "tripledes": "3DES", "des-ede3-cbc": "3DES", "triple-des": "3DES", "desede": "3DES",
    "des": "DES", "rc4": "RC4", "arcfour": "RC4", "arc4": "RC4", "rc2": "RC2", "blowfish": "Blowfish", "bf": "Blowfish", "cast5": "CAST5",
    "camellia": "Camellia", "aria": "ARIA", "seed": "SEED", "null": "NULL-CIPHER",
    "chacha20": "ChaCha20-Poly1305", "chacha20-poly1305": "ChaCha20-Poly1305", "chacha20poly1305": "ChaCha20-Poly1305",
    "chacha20-poly1305@openssh.com": "ChaCha20-Poly1305", "xchacha20poly1305": "ChaCha20-Poly1305",
    "md2": "MD2", "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha-1": "SHA-1", "sha224": "SHA-224", "sha-224": "SHA-224",
    "sha256": "SHA-256", "sha-256": "SHA-256", "sha384": "SHA-384", "sha-384": "SHA-384", "sha512": "SHA-512", "sha-512": "SHA-512",
    "sha3": "SHA3", "blake2": "BLAKE2", "blake2b": "BLAKE2", "blake2s": "BLAKE2", "ripemd160": "RIPEMD-160", "ripemd-160": "RIPEMD-160", "ripemd": "RIPEMD-160",
    "hmac": "HMAC", "cmac": "CMAC", "poly1305": "Poly1305", "hkdf": "HKDF", "pbkdf2": "PBKDF2", "scrypt": "scrypt", "bcrypt": "bcrypt",
    "argon2": "Argon2", "argon2id": "Argon2", "argon2i": "Argon2", "argon2d": "Argon2", "crypt": "CRYPT-LEGACY",
    "xsalsa20poly1305": "XSalsa20-Poly1305", "xsalsa20-poly1305": "XSalsa20-Poly1305", "secretbox": "XSalsa20-Poly1305",
    "xor": "XOR-CUSTOM", "xor-custom": "XOR-CUSTOM",
    "falcon": "Falcon", "fn-dsa": "Falcon", "frodokem": "FrodoKEM", "classic-mceliece": "Classic-McEliece", "mceliece": "Classic-McEliece", "hqc": "HQC",
    "sntrup761": "sntrup761", "lms": "LMS", "hss": "LMS", "xmss": "XMSS", "xmssmt": "XMSS",
    "kyber": "Kyber-prestandard", "kyber512": "Kyber-prestandard", "kyber768": "Kyber-prestandard", "kyber1024": "Kyber-prestandard",
    "dilithium": "Dilithium-prestandard", "dilithium2": "Dilithium-prestandard", "dilithium3": "Dilithium-prestandard", "dilithium5": "Dilithium-prestandard",
    "sphincs+": "SPHINCS+-prestandard", "sphincs": "SPHINCS+-prestandard", "sphincsplus": "SPHINCS+-prestandard",
    "ml-kem": "PQC-UNSPECIFIED", "mlkem": "PQC-UNSPECIFIED", "ml-dsa": "PQC-UNSPECIFIED", "mldsa": "PQC-UNSPECIFIED",
    "slh-dsa": "PQC-UNSPECIFIED", "slhdsa": "PQC-UNSPECIFIED", "pqc": "PQC-UNSPECIFIED",
}
_CURVE_NAMES = {
    "p-256": "P-256", "secp256r1": "P-256", "prime256v1": "P-256", "nistp256": "P-256", "p256": "P-256",
    "p-384": "P-384", "secp384r1": "P-384", "nistp384": "P-384", "p384": "P-384",
    "p-521": "P-521", "secp521r1": "P-521", "nistp521": "P-521", "p521": "P-521",
    "p-224": "P-224", "secp224r1": "P-224", "p-192": "P-192", "secp192r1": "P-192", "prime192v1": "P-192",
    "secp256k1": "secp256k1",
}
_CURVE_BITS = {"P-256": 256, "P-384": 384, "P-521": 521, "P-224": 224, "P-192": 192, "secp256k1": 256,
               "brainpoolP256r1": 256, "brainpoolP384r1": 384, "brainpoolP512r1": 512}

_MLKEM_RE = re.compile(r"^(?:ml[-_ ]?kem|mlkem)[-_ ]?(512|768|1024)$")
_MLDSA_RE = re.compile(r"^(?:ml[-_ ]?dsa|mldsa)[-_ ]?(44|65|87)$")
_SLH_RE = re.compile(r"^slh[-_ ]?dsa[-_ ]?(sha2|shake)[-_ ]?(128|192|256)([sf])$")
_AES_RE = re.compile(r"^aes[-_ ]?(128|192|256)?(?:[-_/ ](gcm|cbc|ctr|ccm|ecb|cfb|ofb|xts|gcm-siv|cfb8|wrap|kw))?(?:[-_/ ].*)?$")
_RSA_BITS_RE = re.compile(r"^rsa[-_ ]?(\d{3,5})(?:[-_ ].*)?$")
_SHA_RE = re.compile(r"^sha[-_ ]?(1|224|256|384|512)(?:[-_/]\d+)?$")
_SHA3_RE = re.compile(r"^sha3[-_ ]?(224|256|384|512)?$")
_HMAC_RE = re.compile(r"^hmac[-_ ]?(?:with[-_ ]?)?(sha[-_]?\d+|md5|sha3.*)?$")
_PROTO_RE = re.compile(r"^(ssl|tls)[v ]?-?(\d)(?:[._](\d))?$")
_EC_PQ_HYBRID = {k.lower(): k for k in D.ALGORITHMS if D.ALGORITHMS[k]["hybrid"]}


def get(algorithm_id: str) -> dict | None:
    return ALGORITHMS.get(algorithm_id)


def normalize(raw: str, role: str = "") -> tuple[str, dict]:
    """Map a raw algorithm string to (canonical KB id, params).

    Returns (UNKNOWN, {}) when the name cannot be classified. We never guess.
    ``role`` disambiguates EC names (key_establishment -> ECDH, signature -> ECDSA).
    """
    if not raw:
        return UNKNOWN, {}
    s = raw.strip().lower().replace("_", "-") if not raw.strip().lower().startswith("rsa_") else raw.strip().lower()
    s = s.replace("_", "-")
    params: dict[str, Any] = {}

    mp = _PROTO_RE.match(s)
    if mp:
        pid = f"{'SSLv' if mp.group(1) == 'ssl' else 'TLSv'}{mp.group(2)}" + (f".{mp.group(3)}" if mp.group(3) else (".0" if mp.group(1) == "tls" and mp.group(2) == "1" else ""))
        if pid in ALGORITHMS:
            return pid, {}
    if s in _EC_PQ_HYBRID:
        return _EC_PQ_HYBRID[s], params
    if s in D.SSH_KEX_CLASSIFY:
        return D.SSH_KEX_CLASSIFY[s], params
    m = _MLKEM_RE.match(s)
    if m:
        return f"ML-KEM-{m.group(1)}", {"parameter_set": m.group(1)}
    m = _MLDSA_RE.match(s)
    if m:
        return f"ML-DSA-{m.group(1)}", {"parameter_set": m.group(1)}
    m = _SLH_RE.match(s)
    if m:
        fam = "SHA2" if m.group(1) == "sha2" else "SHAKE"
        cid = f"SLH-DSA-{fam}-{m.group(2)}{m.group(3)}"
        if cid in ALGORITHMS:
            return cid, {"parameter_set": cid.replace("SLH-DSA-", "")}
    if s in ALGORITHMS_LOWER:
        return ALGORITHMS_LOWER[s], params
    m = re.match(r"^ffdhe(\d{4})$", s)
    if m:
        return "DH", {"key_bits": int(m.group(1)), "group": s}
    m = _RSA_BITS_RE.match(s)
    if m:
        return "RSA", {"key_bits": int(m.group(1))}
    m = _SHA3_RE.match(s)
    if m:
        return "SHA3", ({"output_bits": int(m.group(1))} if m.group(1) else {})
    m = _SHA_RE.match(s)
    if m:
        return ("SHA-1" if m.group(1) == "1" else f"SHA-{m.group(1)}"), params
    m = _HMAC_RE.match(s)
    if m:
        if m.group(1):
            h, _ = normalize(m.group(1).replace("sha-", "sha"))
            if h != UNKNOWN:
                params["hash"] = h
        return "HMAC", params
    m = _AES_RE.match(s)
    if m:
        if m.group(1):
            params["key_bits"] = int(m.group(1))
        if m.group(2):
            params["mode"] = m.group(2).upper()
        return "AES", params
    if s in _CURVE_NAMES:
        c = _CURVE_NAMES[s]
        params = {"curve": c, "key_bits": _CURVE_BITS.get(c)}
        return ("ECDH" if role == "key_establishment" else "ECDSA" if role == "signature" else "EC-KEYTYPE"), params
    if s in _ALIASES:
        return _ALIASES[s], params
    if s in ("rsa1024", "rsa2048", "rsa3072", "rsa4096"):
        return "RSA", {"key_bits": int(s[3:])}
    if s.startswith("ecdsa-with-") or s.startswith("ecdsa-sha"):
        return "ECDSA", {}
    if s.endswith("withrsaencryption") or s.endswith("-with-rsa") or s.endswith("withrsa"):
        h = s.split("with")[0]
        hn, _ = normalize(h)
        return "RSA", ({"hash": hn} if hn != UNKNOWN else {})
    return UNKNOWN, {}


ALGORITHMS_LOWER = {k.lower(): k for k in ALGORITHMS}


def purpose_of(algorithm_id: str, category: str = "", role: str = "") -> str:
    if role:
        return role
    a = ALGORITHMS.get(algorithm_id)
    if not a:
        return role or category or "unknown"
    cands = a["purpose"].split("|")
    if len(cands) == 1:
        return cands[0]
    if category in cands:
        return category
    if category in ("certificate", "trust_store"):
        return "signature" if "signature" in cands else cands[0]
    return "|".join(cands)


# ---- classical parameter assessment ------------------------------------------------------

def readable(algorithm_id: str) -> str:
    """Human name for an algorithm: the KB label for pseudo-findings, else the id itself."""
    a = ALGORITHMS.get(algorithm_id)
    return (a or {}).get("label") or algorithm_id


def classical_assessment(algorithm_id: str, params: dict, purpose: str = "") -> tuple[str, list]:
    """Return (level, reasons) for *current classical* strength only."""
    a = ALGORITHMS.get(algorithm_id)
    reasons: list[str] = []
    if not a:
        return "unknown", ["algorithm not classified by the knowledge base"]
    level = {"acceptable": "none", "legacy": "medium", "deprecated": "high", "broken": "critical"}[a["classical"]]
    if a["classical"] != "acceptable":
        if a.get("label"):
            reasons.append(a["notes"])          # human sentence, never a raw KB id (CERT-*)
        else:
            reasons.append(f"{algorithm_id} is {a['classical']} for classical security")
    bits = params.get("key_bits")
    if algorithm_id == "RSA" and isinstance(bits, int):
        if bits < 1024:
            level, reasons = "critical", reasons + [f"RSA-{bits} is practically factorable"]
        elif bits < 2048:
            level, reasons = _max(level, "high"), reasons + [f"RSA-{bits} is below the 2048-bit minimum"]
        elif bits < 3072:
            reasons.append(f"RSA-{bits}: acceptable today (112-bit), 3072+ preferred for long-lived use")
    if algorithm_id in ("ECDSA", "ECDH", "EC-KEYTYPE") and isinstance(bits, int):
        if bits < 224:
            level, reasons = _max(level, "high"), reasons + [f"EC curve strength {bits} bits is below 224"]
    if params.get("curve") in ("secp256k1",) or str(params.get("curve", "")).startswith("brainpool"):
        reasons.append(f"curve {params['curve']} is non-NIST/non-default; check interoperability policy")
    if algorithm_id == "DH" and isinstance(bits, int) and bits < 2048:
        level, reasons = _max(level, "high"), reasons + [f"finite-field DH {bits} bits is below 2048"]
    if algorithm_id == "AES" and isinstance(bits, int) and bits < 128:
        level, reasons = "critical", reasons + ["AES key below 128 bits"]
    if algorithm_id == "AES" and params.get("mode") == "ECB":
        level, reasons = _max(level, "high"), reasons + ["ECB mode leaks plaintext structure"]
    if algorithm_id == "AES" and params.get("mode") == "CBC" and params.get("integrity") is False:
        level, reasons = _max(level, "medium"), reasons + ["unauthenticated CBC"]
    h = params.get("hash")
    if h and h in ALGORITHMS and ALGORITHMS[h]["classical"] in ("broken", "deprecated") and purpose in ("signature", "certificate", ""):
        lv = "critical" if ALGORITHMS[h]["classical"] == "broken" else "high"
        level, reasons = _max(level, lv), reasons + [f"signature hash {h} is {ALGORITHMS[h]['classical']}"]
    if algorithm_id == "PBKDF2" and isinstance(params.get("iterations"), int) and params["iterations"] < 100_000:
        level, reasons = _max(level, "medium"), reasons + [f"PBKDF2 iterations {params['iterations']} are low"]
    if a["std_status"] == "experimental":
        reasons.append("experimental / pre-standard algorithm")
    return level, reasons


_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": -1}


def _max(a: str, b: str) -> str:
    return a if _ORDER[a] >= _ORDER[b] else b


def max_level(*levels: str) -> str:
    return max(levels, key=lambda l: _ORDER[l])


# ---- TLS helpers --------------------------------------------------------------------

def decompose_cipher_suite(name: str) -> dict:
    """Decompose an IANA or OpenSSL cipher-suite name into kex/auth/enc/mac. Never guesses unknown parts."""
    n = name.strip()
    out: dict[str, Any] = {"name": n, "kex": None, "auth": None, "enc": None, "enc_params": {}, "mac": None, "tls13": False,
                          "export": False}
    if n.startswith("TLS_"):
        body = n[4:]
        if "_WITH_" in body:
            kexauth, rest = body.split("_WITH_", 1)
            if "_EXPORT" in kexauth:
                out["export"] = True
                kexauth = kexauth.replace("_EXPORT", "")
            if kexauth.startswith("ECDHE_"):
                out["kex"], out["auth"] = "ECDHE", kexauth[6:]
            elif kexauth.startswith("DHE_"):
                out["kex"], out["auth"] = "DHE", kexauth[4:]
            elif kexauth == "DH_anon":
                out["kex"] = "DH_anon"           # anonymous: no authentication at all
            elif kexauth == "RSA":
                out["kex"], out["auth"] = "RSA", "RSA"
            else:
                out["kex"] = kexauth
        else:
            out["tls13"] = True
            rest = body
        out["enc"], out["enc_params"], out["mac"] = _parse_enc_mac(rest)
    else:  # OpenSSL style  ECDHE-RSA-AES128-GCM-SHA256
        parts = n.split("-")
        if parts and parts[0] == "EXP":
            out["export"] = True
            parts = parts[1:]
        if parts and parts[0] in ("ECDHE", "DHE", "ECDH", "DH"):
            out["kex"] = parts[0]
            out["auth"] = parts[1] if len(parts) > 1 and parts[1] in ("RSA", "ECDSA", "DSS") else None
            if parts[0] == "DH" and (len(parts) < 2 or parts[1] == "anon"):
                out["kex"] = "DH_anon"
        elif parts and parts[0] == "RSA":
            out["kex"] = out["auth"] = "RSA"
        out["enc"], out["enc_params"], out["mac"] = _parse_enc_mac("_".join(parts))
    return out


def _parse_enc_mac(rest: str) -> tuple[str | None, dict, str | None]:
    r = rest.upper().replace("-", "_")
    enc, p = None, {}
    m = re.search(r"AES_?(128|256)_?(GCM|CCM_8|CCM|CBC)?", r)
    if m:
        enc, p = "AES", {"key_bits": int(m.group(1)), "mode": (m.group(2) or "CBC").replace("_8", "")}
    elif "CHACHA20" in r:
        enc = "ChaCha20-Poly1305"
    elif "3DES" in r or "DES_EDE" in r:
        enc = "3DES"
    elif "DES40" in r or "_DES_" in r or r.endswith("DES"):
        enc, p = "DES", {"key_bits": 40 if "40" in r else 56}
    elif "RC4" in r:
        enc, p = "RC4", {"key_bits": 40 if "40" in r else 128}
    elif "RC2" in r:
        enc, p = "RC2", {"key_bits": 40 if "40" in r else 128}
    elif "NULL" in r:
        enc = "NULL-CIPHER"
    elif "CAMELLIA" in r:
        enc = "Camellia"
    mac = None
    for cand in ("SHA384", "SHA256", "SHA", "MD5"):
        if r.endswith("_" + cand) or r == cand:
            mac = {"SHA384": "SHA-384", "SHA256": "SHA-256", "SHA": "SHA-1", "MD5": "MD5"}[cand]
            break
    return enc, p, mac


# ---- versions & libraries ----------------------------------------------------------------

def parse_version(v: str) -> tuple:
    nums = re.findall(r"\d+", v or "")
    return tuple(int(x) for x in nums[:4])


def version_ge(v: str, minimum: str) -> bool | None:
    a, b = parse_version(v), parse_version(minimum)
    if not a or not b:
        return None
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) >= b + (0,) * (n - len(b))


def library_lookup(name: str) -> tuple[str, dict] | None:
    n = name.lower()
    for key in sorted(D.LIBRARIES, key=len, reverse=True):
        if n == key or n.startswith(key + "-") or n.startswith(key + "_") or n.endswith("/" + key):
            return key, D.LIBRARIES[key]
    return None


def library_pqc_capability(name: str, version: str | None) -> tuple[str, str]:
    """Return (capability, note): capable | not_capable | unknown | no_pqc_known.

    This is *capability only*; callers must not report usage from it.
    """
    hit = library_lookup(name)
    if not hit:
        return "unknown", "library not in knowledge base"
    key, e = hit
    pf = e.get("pqc_from")
    if pf == "always":
        return "capable", e["pqc_notes"]
    if pf is None:
        return "not_capable", e["pqc_notes"]
    if not version:
        return "unknown", f"version unknown; PQC offered from {pf}. {e['pqc_notes']}"
    ge = version_ge(version, pf)
    if ge is None:
        return "unknown", f"cannot parse version {version!r}"
    return ("capable" if ge else "not_capable"), (e["pqc_notes"] + (f" (installed {version}, PQC offered from {pf})"))
