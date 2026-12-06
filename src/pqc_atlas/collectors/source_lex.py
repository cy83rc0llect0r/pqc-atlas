"""Import-aware lexical analysis for non-Python languages (evidence is always 'heuristic').

Why not full ASTs: this platform is stdlib-only and offline. Each analyzer therefore
  1. strips comments while preserving line numbers (string-aware),
  2. requires a language-appropriate import/using/include context where one exists (cuts false positives),
  3. matches API calls and resolves literal arguments (algorithm names, key sizes, curves),
  4. looks a few lines ahead for the parameter calls Java/JS APIs separate from construction.
Everything it reports carries evidence_kind='heuristic' and a limitation saying so.
"""
from __future__ import annotations

import re
from typing import Callable

from .. import kb
from .source_py import Hit, JWT_ALGS, SECRET_CTX_RE

LANG_BY_EXT = {
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java",
    ".go": "go", ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js",
    ".cs": "cs", ".rs": "rust", ".php": "php", ".rb": "ruby", ".swift": "swift",
    ".sh": "shell", ".bash": "shell", ".ps1": "shell",
}
SHELL_NAMES = ("dockerfile", "makefile")


def strip_comments(src: str, lang: str) -> str:
    """Remove comments but keep strings and newlines (so line numbers stay valid)."""
    out = []
    i, n = 0, len(src)
    slash = lang in ("c", "java", "go", "js", "cs", "rust", "php", "swift")
    hash_ = lang in ("php", "ruby", "shell")
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if slash and c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if slash and c == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            out.append("  ")
            i += 2
            continue
        if hash_ and c == "#" and not (lang == "shell" and i > 0 and src[i - 1] in "$"):
            if lang == "shell" and i > 0 and not src[i - 1].isspace() and src[i - 1] not in ";&|(":
                out.append(c)
                i += 1
                continue
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if c in "\"'`":
            if c == "'" and lang in ("rust", "c") and not (i + 2 < n and (src[i + 2] == "'" or src[i + 1] == "\\")):
                out.append(c)
                i += 1
                continue
            q = c
            out.append(c)
            i += 1
            while i < n:
                ch = src[i]
                out.append(ch)
                i += 1
                if ch == "\\" and q != "`" and i < n:
                    out.append(src[i])
                    i += 1
                elif ch == q:
                    break
                elif ch == "\n" and q != "`" and lang not in ("php", "ruby", "shell"):
                    break
            continue
        out.append(c)
        i += 1
    return "".join(out)


Rule = tuple  # (langs, regex, handler, need_regex|None, api)
RULES: list[Rule] = []


def rule(langs, pattern, need=None, api="", flags=re.M):
    def deco(fn):
        RULES.append((tuple(langs.split()), re.compile(pattern, flags), fn, re.compile(need) if need else None, api or fn.__name__))
        return fn
    return deco


def H(algo, cat, role="", params=None, title="", flags=None, lim=None, attrs=None):
    a = dict(attrs or {})
    if flags:
        a["classical_flags"] = flags
    return dict(algo=algo, cat=cat, role=role, params=params or {}, title=title, lim=lim or [], attrs=a)


def window(text: str, pos: int, rx: str, span: int = 600) -> re.Match | None:
    return re.compile(rx).search(text[pos:pos + span])


def norm(name: str, role: str = ""):
    return kb.normalize(name, role)


# ---------------- Java / Kotlin ---------------------------------------------------------------
JAVA_NEED = r"(javax?\.crypto|java\.security|javax\.net\.ssl|org\.bouncycastle|import\s+java\.|KeyPairGenerator|Cipher|MessageDigest)"


@rule("java", r'Cipher\.getInstance\(\s*"([^"]+)"', JAVA_NEED, "java.Cipher.getInstance")
def j_cipher(m, text):
    t = m.group(1)
    parts = t.split("/")
    base = parts[0].upper()
    mode = parts[1].upper() if len(parts) > 1 else None
    pad = parts[2] if len(parts) > 2 else None
    lim = []
    if base in ("RSA",):
        flags = []
        p = {"padding": "OAEP" if pad and "OAEP" in pad.upper() else "PKCS1v1.5" if pad and "PKCS1" in pad.upper() else None}
        if p["padding"] != "OAEP":
            flags.append(("medium", "RSA without OAEP (PKCS#1 v1.5 / unspecified padding)"))
        return H("RSA", "key_establishment", "encryption", {k: v for k, v in p.items() if v}, f"Cipher.getInstance({t})", flags)
    algo = {"AES": "AES", "DESEDE": "3DES", "TRIPLEDES": "3DES", "DES": "DES", "RC4": "RC4", "ARCFOUR": "RC4", "BLOWFISH": "Blowfish",
            "RC2": "RC2", "CHACHA20": "ChaCha20-Poly1305", "CHACHA20-POLY1305": "ChaCha20-Poly1305"}.get(base)
    if not algo:
        a, p = norm(base)
        algo = a
    params = {}
    flags = []
    if algo == "AES":
        if mode is None:
            mode = "ECB"
            flags.append(("high", "Cipher.getInstance(\"AES\") defaults to ECB in the Java providers"))
            lim.append("mode omitted: provider default (ECB) applies")
        params["mode"] = mode
        if mode == "CBC":
            params["integrity"] = False
    elif mode:
        params["mode"] = mode
    return H(algo, "symmetric", "encryption", params, f"Cipher.getInstance({t})", flags, lim)


@rule("java", r'KeyPairGenerator\.getInstance\(\s*"([^"]+)"', JAVA_NEED, "java.KeyPairGenerator")
def j_kpg(m, text):
    name = m.group(1)
    a, p = norm(name)
    if a == kb.UNKNOWN and name.upper() in ("XDH", "EDDSA"):
        a = "X25519" if name.upper() == "XDH" else "Ed25519"
    bits = window(text, m.end(), r"\.initialize\(\s*(\d{3,5})")
    curve = window(text, m.end(), r'ECGenParameterSpec\(\s*"([^"]+)"')
    params = dict(p)
    lim = []
    if bits:
        params["key_bits"] = int(bits.group(1))
    elif a in ("RSA", "DSA", "DH"):
        lim.append("key size not found near the initialize() call (default or computed value)")
    if curve:
        c, pp = norm(curve.group(1), "")
        params.update(pp)
    if a == "EC-KEYTYPE" or name.upper() == "EC":
        a = "EC-KEYTYPE"
    return H(a if a != kb.UNKNOWN else name, "key_material", "", params, f"KeyPairGenerator({name})", lim=lim)


@rule("java", r'Signature\.getInstance\(\s*"([^"]+)"', JAVA_NEED, "java.Signature")
def j_sig(m, text):
    n = m.group(1)
    u = n.upper()
    if "WITH" in u:
        h, _, a = u.partition("WITH")
        hn, _ = norm(h.replace("SHA", "SHA-") if h.startswith("SHA") and not h.startswith("SHA-") and not h.startswith("SHA3") else h)
        algo = "RSA" if a.startswith("RSA") else "ECDSA" if a.startswith("ECDSA") else "DSA" if a.startswith("DSA") else "Ed25519" if a.startswith("ED") else kb.UNKNOWN
        p = {"hash": hn} if hn != kb.UNKNOWN else {}
        if "PSS" in u:
            p["padding"] = "PSS"
        return H(algo if algo != kb.UNKNOWN else n, "signature", "signature", p, f"Signature.getInstance({n})")
    a, p = norm(n, "signature")
    if u in ("ED25519", "EDDSA"):
        a = "Ed25519"
    if u == "RSASSA-PSS":
        a = "RSA"
        p = {"padding": "PSS"}
    return H(a if a != kb.UNKNOWN else n, "signature", "signature", p, f"Signature.getInstance({n})")


@rule("java", r'MessageDigest\.getInstance\(\s*"([^"]+)"', JAVA_NEED, "java.MessageDigest")
def j_md(m, text):
    a, p = norm(m.group(1))
    return H(a if a != kb.UNKNOWN else m.group(1), "hash", "hash", p, f"MessageDigest({m.group(1)})")


@rule("java", r'Mac\.getInstance\(\s*"([^"]+)"', JAVA_NEED, "java.Mac")
def j_mac(m, text):
    n = m.group(1)
    h = re.sub(r"(?i)^hmac", "", n)
    a, p = norm(h.replace("SHA", "SHA-") if re.match(r"(?i)sha\d", h) else h)
    return H("HMAC", "mac", "mac", {"hash": a} if a != kb.UNKNOWN else {}, f"Mac.getInstance({n})")


@rule("java", r'KeyAgreement\.getInstance\(\s*"([^"]+)"', JAVA_NEED, "java.KeyAgreement")
def j_ka(m, text):
    n = m.group(1)
    a = {"ECDH": "ECDH", "DH": "DH", "DIFFIEHELLMAN": "DH", "X25519": "X25519", "X448": "X448", "XDH": "X25519"}.get(n.upper(), None)
    if not a:
        a2, _ = norm(n)
        a = a2 if a2 != kb.UNKNOWN else n
    return H(a, "key_establishment", "key_establishment", {}, f"KeyAgreement.getInstance({n})")


@rule("java", r'KEM\.getInstance\(\s*"([^"]+)"', JAVA_NEED + "|javax\\.crypto\\.KEM", "java.KEM")
def j_kem(m, text):
    a, p = norm(m.group(1))
    return H(a if a != kb.UNKNOWN else m.group(1), "key_establishment", "key_establishment", p, f"javax.crypto.KEM({m.group(1)})")


@rule("java", r'SecretKeyFactory\.getInstance\(\s*"(PBKDF2WithHmac(\w+)|PBEWith[\w]+)"', JAVA_NEED, "java.SecretKeyFactory")
def j_pbkdf(m, text):
    if m.group(1).startswith("PBKDF2"):
        h, _ = norm(m.group(2).replace("SHA", "SHA-") if m.group(2).upper().startswith("SHA") and "-" not in m.group(2) else m.group(2))
        it = window(text, m.end(), r"PBEKeySpec\([^;]*?,[^;]*?,\s*(\d{3,})")
        p = {"hash": h} if h != kb.UNKNOWN else {}
        if it:
            p["iterations"] = int(it.group(1))
        return H("PBKDF2", "kdf", "password_hash", p, m.group(1))
    return H("CRYPT-LEGACY", "kdf", "password_hash", {}, m.group(1), [("high", f"legacy password-based encryption scheme {m.group(1)}")])


@rule("java", r'KeyGenerator\.getInstance\(\s*"([^"]+)"', JAVA_NEED, "java.KeyGenerator")
def j_kg(m, text):
    a, p = norm(m.group(1))
    bits = window(text, m.end(), r"\.init\(\s*(\d{2,4})")
    pp = dict(p)
    if bits:
        pp["key_bits"] = int(bits.group(1))
    return H(a if a != kb.UNKNOWN else m.group(1), "symmetric", "encryption", pp, f"KeyGenerator({m.group(1)})")


@rule("java", r'SSLContext\.getInstance\(\s*"([^"]+)"', JAVA_NEED, "java.SSLContext")
def j_ssl(m, text):
    n = m.group(1)
    mp = {"SSL": "SSLv3", "SSLV3": "SSLv3", "TLSV1": "TLSv1.0", "TLSV1.1": "TLSv1.1"}
    pv = mp.get(n.upper())
    if pv:
        return H(pv, "protocol", "", {}, f"SSLContext.getInstance({n})", attrs={"protocol_version": pv})
    return None


@rule("java", r'(ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|verify\s*\([^)]*\)\s*\{\s*return\s+true\s*;?\s*\}|checkServerTrusted\s*\([^)]*\)[^{;]*\{\s*\})', JAVA_NEED, "java.trust_all")
def j_trustall(m, text):
    return H("TLS-VERIFY-DISABLED", "config", "", {}, "TLS trust/hostname verification disabled", [("high", "certificate/hostname verification disabled")])


# ---------------- Go -----------------------------------------------------------------------------
@rule("go", r'rsa\.GenerateKey\(\s*[\w.]+\s*,\s*(\d+)', r'"crypto/rsa"', "go.rsa.GenerateKey")
def g_rsa(m, text):
    return H("RSA", "key_material", "", {"key_bits": int(m.group(1))}, "rsa.GenerateKey")


@rule("go", r'rsa\.(EncryptPKCS1v15|DecryptPKCS1v15|SignPKCS1v15|VerifyPKCS1v15|EncryptOAEP|DecryptOAEP|SignPSS|VerifyPSS)\(', r'"crypto/rsa"', "go.rsa.op")
def g_rsaop(m, text):
    op = m.group(1)
    enc = "Encrypt" in op or "Decrypt" in op
    return H("RSA", "key_establishment" if enc else "signature", "encryption" if enc else "signature",
             {"padding": "OAEP" if "OAEP" in op else "PSS" if "PSS" in op else "PKCS1v1.5"}, f"rsa.{op}",
             [("medium", "RSA PKCS#1 v1.5 encryption padding")] if op in ("EncryptPKCS1v15", "DecryptPKCS1v15") else None)


@rule("go", r'ecdsa\.GenerateKey\(\s*elliptic\.P(\d+)\(\)', r'"crypto/ecdsa"', "go.ecdsa.GenerateKey")
def g_ecdsa(m, text):
    return H("ECDSA", "key_material", "signature", {"curve": f"P-{m.group(1)}", "key_bits": int(m.group(1))}, "ecdsa.GenerateKey")


@rule("go", r'ed25519\.(GenerateKey|Sign|Verify)\(', r'"crypto/ed25519"', "go.ed25519")
def g_ed(m, text):
    return H("Ed25519", "signature", "signature", {}, f"ed25519.{m.group(1)}")


@rule("go", r'ecdh\.(X25519|P256|P384|P521)\(\)', r'"crypto/ecdh"', "go.ecdh")
def g_ecdh(m, text):
    c = m.group(1)
    if c == "X25519":
        return H("X25519", "key_establishment", "key_establishment", {}, "ecdh.X25519")
    return H("ECDH", "key_establishment", "key_establishment", {"curve": f"P-{c[1:]}", "key_bits": int(c[1:])}, f"ecdh.{c}")


@rule("go", r'mlkem\.(GenerateKey(768|1024)|NewEncapsulationKey(768|1024)|NewDecapsulationKey(768|1024))', r'"crypto/mlkem"', "go.mlkem")
def g_mlkem(m, text):
    n = next(g for g in m.groups()[1:] if g)
    return H(f"ML-KEM-{n}", "key_establishment", "key_establishment", {}, f"mlkem.{m.group(1)}")


@rule("go", r'\b(aes\.NewCipher|des\.NewCipher|des\.NewTripleDESCipher|rc4\.NewCipher|cipher\.NewGCM|cipher\.NewCBC(?:En|De)crypter|cipher\.NewCFB\w+|cipher\.NewCTR|chacha20poly1305\.New\w*)\(', r'"crypto/|golang\.org/x/crypto', "go.symmetric")
def g_sym(m, text):
    n = m.group(1)
    if n.startswith("aes"):
        return H("AES", "symmetric", "encryption", {}, n, lim=["key length determined at runtime"])
    if n == "des.NewCipher":
        return H("DES", "symmetric", "encryption", {}, n)
    if "TripleDES" in n:
        return H("3DES", "symmetric", "encryption", {}, n)
    if n.startswith("rc4"):
        return H("RC4", "symmetric", "encryption", {}, n)
    if n.startswith("chacha"):
        return H("ChaCha20-Poly1305", "symmetric", "encryption", {}, n)
    if "CBC" in n:
        return H("AES", "symmetric", "encryption", {"mode": "CBC", "integrity": False}, n)
    if "GCM" in n:
        return H("AES", "symmetric", "encryption", {"mode": "GCM"}, n)
    return None


@rule("go", r'\b(md5|sha1|sha256|sha512|sha3)\.(New|Sum|Sum224|Sum256|Sum384|Sum512|New224|New256|New384|New512)\(', r'"crypto/(md5|sha1|sha256|sha512)"|"golang\.org/x/crypto/sha3"', "go.hash")
def g_hash(m, text):
    n = m.group(1)
    a = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512", "sha3": "SHA3"}[n]
    return H(a, "hash", "hash", {}, f"{n}.{m.group(2)}")


@rule("go", r'(bcrypt\.GenerateFromPassword|scrypt\.Key|argon2\.(?:IDKey|Key)|pbkdf2\.Key)\(', r'golang\.org/x/crypto', "go.kdf")
def g_kdf(m, text):
    n = m.group(1)
    a = {"bcrypt": "bcrypt", "scrypt": "scrypt", "argon2": "Argon2", "pbkdf2": "PBKDF2"}[n.split(".")[0]]
    return H(a, "kdf", "password_hash", {}, n)


@rule("go", r'MinVersion:\s*tls\.Version(SSL30|TLS10|TLS11)', r'"crypto/tls"', "go.tls.MinVersion")
def g_tlsmin(m, text):
    pv = {"SSL30": "SSLv3", "TLS10": "TLSv1.0", "TLS11": "TLSv1.1"}[m.group(1)]
    return H(pv, "protocol", "", {}, "tls.Config.MinVersion", attrs={"protocol_version": pv})


@rule("go", r'InsecureSkipVerify:\s*true', r'"crypto/tls"', "go.tls.InsecureSkipVerify")
def g_skip(m, text):
    return H("TLS-VERIFY-DISABLED", "config", "", {}, "tls.Config.InsecureSkipVerify", [("high", "certificate verification disabled")])


@rule("go", r'tls\.(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768Draft00)\b', r'"crypto/tls"', "go.tls.curve.pq")
def g_tlspq(m, text):
    return H(m.group(1), "key_establishment", "key_establishment", {"group": m.group(1)}, "tls.Config.CurvePreferences",
             lim=["group named in source; effective only if present in the CurvePreferences of the config actually used"])


@rule("go", r'tls\.(CurveP256|CurveP384|CurveP521|X25519)\b', r'"crypto/tls"', "go.tls.curve")
def g_tlscl(m, text):
    n = m.group(1)
    if n == "X25519":
        return H("X25519", "key_establishment", "key_establishment", {}, "tls.Config.CurvePreferences")
    return H("ECDH", "key_establishment", "key_establishment", {"curve": f"P-{n[6:]}", "key_bits": int(n[6:])}, "tls.Config.CurvePreferences")


@rule("go", r'x509\.(SHA1WithRSA|MD5WithRSA|SHA256WithRSA|SHA384WithRSA|SHA512WithRSA|ECDSAWithSHA1|ECDSAWithSHA256|ECDSAWithSHA384|PureEd25519|SHA256WithRSAPSS)\b', r'"crypto/x509"', "go.x509.SignatureAlgorithm")
def g_x509sig(m, text):
    n = m.group(1)
    if n == "PureEd25519":
        return H("Ed25519", "signature", "signature", {}, "x509.SignatureAlgorithm")
    hs = re.search(r"(MD5|SHA1|SHA256|SHA384|SHA512)", n)
    h, _ = norm(hs.group(1))
    return H("RSA" if "RSA" in n else "ECDSA", "signature", "signature", {"hash": h}, "x509.SignatureAlgorithm")


# ---------------- JavaScript / TypeScript -------------------------------------------------------------
JS_NEED = r"(require\(\s*['\"](node:)?crypto['\"]|from\s+['\"](node:)?crypto['\"]|crypto\.(subtle|create|generate|randomBytes|pbkdf2)|jsonwebtoken|node-forge|crypto-js|CryptoJS|@noble|bcrypt|webcrypto|jose)"


@rule("js", r"createHash\(\s*['\"]([\w-]+)['\"]", JS_NEED, "node.createHash")
def js_hash(m, text):
    a, p = norm(m.group(1))
    return H(a if a != kb.UNKNOWN else m.group(1), "hash", "hash", p, f"createHash({m.group(1)})")


@rule("js", r"createHmac\(\s*['\"]([\w-]+)['\"]", JS_NEED, "node.createHmac")
def js_hmac(m, text):
    a, p = norm(m.group(1))
    return H("HMAC", "mac", "mac", {"hash": a} if a != kb.UNKNOWN else {}, f"createHmac({m.group(1)})")


@rule("js", r"create(?:Cipher|Decipher)(iv)?\(\s*['\"]([\w-]+)['\"]", JS_NEED, "node.createCipher")
def js_cipher(m, text):
    a, p = norm(m.group(2))
    flags = []
    if not m.group(1):
        flags.append(("high", "createCipher() derives key via MD5 without IV (deprecated/removed)"))
    if p.get("mode") == "ECB":
        flags.append(("high", "ECB mode"))
    if p.get("mode") == "CBC":
        p["integrity"] = False
    return H(a if a != kb.UNKNOWN else m.group(2), "symmetric", "encryption", p, f"createCipher({m.group(2)})", flags)


@rule("js", r"generateKeyPair(?:Sync)?\(\s*['\"]([\w-]+)['\"]", JS_NEED, "node.generateKeyPair")
def js_kp(m, text):
    t = m.group(1).lower()
    a = {"rsa": "RSA", "rsa-pss": "RSA", "dsa": "DSA", "ec": "EC-KEYTYPE", "ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519", "x448": "X448", "dh": "DH"}.get(t)
    if not a:
        a2, _ = norm(t)
        a = a2 if a2 != kb.UNKNOWN else t
    p = {}
    b = window(text, m.end(), r"modulusLength:\s*(\d+)")
    c = window(text, m.end(), r"namedCurve:\s*['\"]([\w-]+)['\"]")
    if b:
        p["key_bits"] = int(b.group(1))
    if c:
        _, pp = norm(c.group(1))
        p.update(pp)
    return H(a, "key_material", "", p, f"generateKeyPair({t})")


@rule("js", r"create(?:Sign|Verify)\(\s*['\"]([\w-]+)['\"]", JS_NEED, "node.createSign")
def js_sign(m, text):
    n = m.group(1).upper()
    hm = re.search(r"(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)", n)
    h, _ = norm(hm.group(1)) if hm else (kb.UNKNOWN, {})
    algo = "RSA" if n.startswith("RSA") else "ECDSA" if n.startswith("ECDSA") or "EC" in n else "DSA" if "DSA" in n else "RSA"
    return H(algo, "signature", "signature", {"hash": h} if h != kb.UNKNOWN else {}, f"createSign({m.group(1)})")


@rule("js", r"createECDH\(\s*['\"]([\w-]+)['\"]", JS_NEED, "node.createECDH")
def js_ecdh(m, text):
    a, p = norm(m.group(1), "key_establishment")
    return H("X25519" if "25519" in m.group(1) else "ECDH", "key_establishment", "key_establishment", p, f"createECDH({m.group(1)})")


@rule("js", r"createDiffieHellman\(\s*(\d{3,5})|getDiffieHellman\(\s*['\"]modp(\d+)", JS_NEED, "node.DiffieHellman")
def js_dh(m, text):
    bits = m.group(1) or {"1": 768, "2": 1024, "5": 1536, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}.get(m.group(2))
    return H("DH", "key_establishment", "key_establishment", {"key_bits": int(bits)} if bits else {}, "DiffieHellman")


@rule("js", r"subtle\.(?:generateKey|importKey|deriveKey|deriveBits|sign|encrypt)\([^;]*?name:\s*['\"]([\w-]+)['\"]", JS_NEED, "webcrypto.subtle")
def js_subtle(m, text):
    n = m.group(1)
    seg = text[m.start():m.end() + 300]
    b = re.search(r"modulusLength:\s*(\d+)", seg)
    c = re.search(r"namedCurve:\s*['\"]([\w-]+)['\"]", seg)
    amap = {"RSA-OAEP": ("RSA", "key_establishment", "encryption"), "RSASSA-PKCS1-V1_5": ("RSA", "signature", "signature"),
            "RSA-PSS": ("RSA", "signature", "signature"), "ECDSA": ("ECDSA", "signature", "signature"), "ECDH": ("ECDH", "key_establishment", "key_establishment"),
            "AES-GCM": ("AES", "symmetric", "encryption"), "AES-CBC": ("AES", "symmetric", "encryption"), "AES-CTR": ("AES", "symmetric", "encryption"),
            "HMAC": ("HMAC", "mac", "mac"), "X25519": ("X25519", "key_establishment", "key_establishment"), "ED25519": ("Ed25519", "signature", "signature")}
    hit = amap.get(n.upper())
    if not hit:
        a, p = norm(n)
        if a == kb.UNKNOWN:
            return None
        return H(a, "key_establishment" if "KEM" in a else "signature", "", p, f"subtle({n})")
    p = {}
    if b:
        p["key_bits"] = int(b.group(1))
    if c:
        _, pp = norm(c.group(1))
        p.update(pp)
    if n.upper() == "AES-CBC":
        p.update(mode="CBC", integrity=False)
    elif n.upper() == "AES-GCM":
        p["mode"] = "GCM"
    return H(hit[0], hit[1], hit[2], p, f"subtle({n})")


@rule("js", r"(?:algorithms?|alg)\s*:\s*\[?\s*['\"]([A-Za-z0-9]{4,6})['\"]", r"jsonwebtoken|jose|jwt|jws", "js.jwt.alg")
def js_jwt(m, text):
    u = m.group(1).upper()
    if u == "NONE":
        return H("TLS-VERIFY-DISABLED", "config", "", {}, "jwt.alg_none", [("critical", "JWT alg=none")])
    if u in JWT_ALGS:
        a, p, role = JWT_ALGS[u]
        return H(a, "mac" if role == "mac" else "signature", role, dict(p), f"jwt.{u}", attrs={"protocol": "jwt"})
    return None


@rule("js", r"(rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)", None, "node.tls.verify")
def js_verify(m, text):
    return H("TLS-VERIFY-DISABLED", "config", "", {}, "node.tls.rejectUnauthorized=false", [("high", "certificate verification disabled")])


@rule("js", r"(?:minVersion\s*:\s*|secureProtocol\s*:\s*)['\"](TLSv1(?:\.[01])?|TLSv1_method|TLSv1_1_method|SSLv3_method)['\"]", None, "node.tls.minVersion")
def js_tlsmin(m, text):
    n = m.group(1)
    pv = "TLSv1.1" if n in ("TLSv1.1", "TLSv1_1_method") else "SSLv3" if n.startswith("SSL") else "TLSv1.0"
    return H(pv, "protocol", "", {}, "node.tls.minVersion", attrs={"protocol_version": pv})


@rule("js", r"CryptoJS\.(MD5|SHA1|SHA256|SHA512|AES|DES|TripleDES|RC4|PBKDF2)\b", r"crypto-js|CryptoJS", "cryptojs")
def js_cryptojs(m, text):
    a, p = norm({"TripleDES": "3DES"}.get(m.group(1), m.group(1)))
    cat = "hash" if m.group(1).startswith(("MD5", "SHA")) else "kdf" if m.group(1) == "PBKDF2" else "symmetric"
    p = dict(p)
    if m.group(1) == "AES":
        p["mode"] = "CBC"
        p["integrity"] = False
    return H(a, cat, "hash" if cat == "hash" else "password_hash" if cat == "kdf" else "encryption", p, f"CryptoJS.{m.group(1)}",
             lim=["CryptoJS.AES defaults to CBC with an OpenSSL-style MD5 key derivation when given a passphrase"] if m.group(1) == "AES" else None)


@rule("js", r"forge\.pki\.rsa\.generateKeyPair\(\s*(?:\{\s*bits\s*:\s*)?(\d+)", r"node-forge|forge", "forge.rsa")
def js_forge(m, text):
    return H("RSA", "key_material", "", {"key_bits": int(m.group(1))}, "forge.pki.rsa.generateKeyPair")


@rule("js", r"\b(ml_kem(?:512|768|1024)|ml_dsa(?:44|65|87)|slh_dsa_[a-z0-9_]+)\b", r"@noble/post-quantum", "noble.pq")
def js_noble(m, text):
    n = m.group(1)
    if n.startswith("ml_kem"):
        return H(f"ML-KEM-{n[6:]}", "key_establishment", "key_establishment", {}, f"noble.{n}")
    if n.startswith("ml_dsa"):
        return H(f"ML-DSA-{n[6:]}", "signature", "signature", {}, f"noble.{n}")
    return H(n.replace("slh_dsa_", "SLH-DSA-").replace("_", "-"), "signature", "signature", {}, f"noble.{n}")


# ---------------- C / C++ ---------------------------------------------------------------------------------
C_NEED = r"(openssl/|mbedtls/|gcrypt\.h|wolfssl/|nss\.h|sodium\.h|oqs/|botan/|gnutls/|EVP_|SSL_CTX|OQS_)"


@rule("c", r"(?:RSA_generate_key_ex|RSA_generate_key|DH_generate_parameters_ex|DH_generate_parameters|DSA_generate_parameters_ex)\s*\([^;]*?,\s*(\d{3,5})", C_NEED, "c.openssl.keygen")
def c_keygen(m, text):
    s = m.group(0)
    a = "RSA" if s.startswith("RSA") else "DH" if s.startswith("DH") else "DSA"
    return H(a, "key_material", "", {"key_bits": int(m.group(1))}, s.split("(")[0].strip())


@rule("c", r"EVP_RSA_gen\(\s*(\d+)|EVP_PKEY_CTX_set_rsa_keygen_bits\([^,]+,\s*(\d+)", C_NEED, "c.openssl.rsa_gen")
def c_rsagen(m, text):
    return H("RSA", "key_material", "", {"key_bits": int(m.group(1) or m.group(2))}, "RSA keygen")


@rule("c", r"\bEVP_(aes_(128|192|256)_(ecb|cbc|ctr|gcm|ccm|cfb\d*|ofb|xts|wrap)|des_ede3\w*|des_(?:ecb|cbc|cfb\d*)|rc4(?:_40)?|rc2_\w+|bf_\w+|cast5_\w+|chacha20_poly1305|camellia_\d+_\w+|enc_null)\s*\(", C_NEED, "c.openssl.cipher")
def c_cipher(m, text):
    n = m.group(1)
    if n.startswith("aes_"):
        p = {"key_bits": int(m.group(2)), "mode": m.group(3).upper()}
        flags = [("high", "ECB mode")] if p["mode"] == "ECB" else []
        if p["mode"] in ("CBC", "CTR", "CFB", "OFB"):
            p["integrity"] = False
        return H("AES", "symmetric", "encryption", p, f"EVP_{n}", flags)
    a = "3DES" if n.startswith("des_ede3") else "DES" if n.startswith("des_") else "RC4" if n.startswith("rc4") else "RC2" if n.startswith("rc2") else \
        "Blowfish" if n.startswith("bf_") else "CAST5" if n.startswith("cast5") else "ChaCha20-Poly1305" if n.startswith("chacha") else \
        "Camellia" if n.startswith("camellia") else "NULL-CIPHER"
    return H(a, "symmetric", "encryption", {}, f"EVP_{n}")


@rule("c", r"\bEVP_(md4|md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+|ripemd160)\s*\(|\b(MD5|SHA1|SHA256|SHA512)_Init\b|\b(MD5|SHA1)\s*\(", C_NEED, "c.openssl.hash")
def c_hash(m, text):
    n = next(g for g in m.groups() if g)
    a, p = norm(n)
    return H(a if a != kb.UNKNOWN else n, "hash", "hash", p, f"hash:{n}")


@rule("c", r"EC_KEY_new_by_curve_name\(\s*NID_(\w+)|EVP_EC_gen\(\s*\"([\w-]+)\"", C_NEED, "c.openssl.ec")
def c_ec(m, text):
    n = m.group(1) or m.group(2)
    nm = {"X9_62_prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521", "secp256k1": "secp256k1"}.get(n, n)
    a, p = norm(nm)
    return H("EC-KEYTYPE", "key_material", "", p, f"EC curve {n}")


@rule("c", r"EVP_PKEY_CTX_new_from_name\([^,]+,\s*\"([^\"]+)\"|EVP_PKEY_(?:Q_)?keygen\w*\([^;]*?\"(ML-KEM-\d+|ML-DSA-\d+|SLH-DSA[\w-]+)\"", C_NEED, "c.openssl.provider_name")
def c_pkey_name(m, text):
    n = m.group(1) or m.group(2)
    a, p = norm(n)
    if a == kb.UNKNOWN:
        return H(n, "key_material", "", {}, f"EVP_PKEY_CTX_new_from_name({n})")
    cat = "key_establishment" if "KEM" in a or a in ("DH", "ECDH", "X25519") else "signature" if "DSA" in a or a in ("Ed25519",) else "key_material"
    return H(a, cat, "key_establishment" if cat == "key_establishment" else "signature" if cat == "signature" else "", p, f"EVP_PKEY_CTX_new_from_name({n})")


@rule("c", r"SSL_CTX_set1_groups_list\([^,]+,\s*\"([^\"]+)\"", C_NEED, "c.openssl.groups")
def c_groups(m, text):
    out = []
    for g in m.group(1).replace("?", "").replace("*", "").split(":"):
        a, p = norm(g, "key_establishment")
        if a == kb.UNKNOWN:
            a = {"X25519MLKEM768": "X25519MLKEM768"}.get(g, g)
        out.append(H(a, "key_establishment", "key_establishment", p, "SSL_CTX_set1_groups_list", lim=["configured group list; negotiation outcome not observed"]))
    return out


@rule("c", r"\b(SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method\s*\(|SSL_CTX_set_min_proto_version\([^,]+,\s*(SSL3|TLS1|TLS1_1)_VERSION", C_NEED, "c.openssl.proto")
def c_proto(m, text):
    n = m.group(1) or m.group(2)
    pv = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "SSL3": "SSLv3", "TLSv1": "TLSv1.0", "TLS1": "TLSv1.0", "TLSv1_1": "TLSv1.1", "TLS1_1": "TLSv1.1"}[n]
    return H(pv, "protocol", "", {}, "SSL method/min_proto_version", attrs={"protocol_version": pv})


@rule("c", r"OQS_(KEM|SIG)_new\(\s*OQS_(?:KEM|SIG)_alg_(\w+)", None, "c.liboqs")
def c_oqs(m, text):
    n = m.group(2).replace("_", "-")
    a, p = norm(n)
    kind = "key_establishment" if m.group(1) == "KEM" else "signature"
    return H(a if a != kb.UNKNOWN else n, kind, kind, p, f"OQS_{m.group(1)}_new({n})",
             lim=["liboqs algorithm identifiers may denote pre-standard variants"] if a in ("Kyber-prestandard", "Dilithium-prestandard") else None)


@rule("c", r"\bgcry_cipher_open\([^,]+,\s*GCRY_CIPHER_(\w+)", C_NEED, "c.gcrypt")
def c_gcry(m, text):
    n = m.group(1)
    a, p = norm(re.sub(r"(\d+)$", r"-\1", n.split("_")[0]) if n.startswith("AES") else n.replace("_", "-"))
    return H(a if a != kb.UNKNOWN else n, "symmetric", "encryption", p, f"gcry_cipher_open({n})")


# ---------------- C# ------------------------------------------------------------------------------------------
CS_NEED = r"System\.Security\.Cryptography|using\s+System\.Net\.Security"


@rule("cs", r"new\s+RSACryptoServiceProvider\(\s*(\d+)?|RSA\.Create\(\s*(\d+)?\)|new\s+RSACng\(\s*(\d+)?", CS_NEED, "cs.rsa")
def cs_rsa(m, text):
    b = next((g for g in m.groups() if g), None)
    return H("RSA", "key_material", "", {"key_bits": int(b)} if b else {}, "RSA provider", lim=[] if b else ["key size is the framework default (not specified in code)"])


@rule("cs", r"(MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)?\.(?:Create|HashData)\(|new\s+(MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)\(", CS_NEED, "cs.hash")
def cs_hash(m, text):
    n = next(g for g in m.groups() if g)
    return H("MD5" if n == "MD5" else "SHA-1", "hash", "hash", {}, f"{n}.Create")


@rule("cs", r"\b(SHA256|SHA384|SHA512)\.(?:Create|HashData)\(", CS_NEED, "cs.hash2")
def cs_hash2(m, text):
    a, _ = norm(m.group(1))
    return H(a, "hash", "hash", {}, f"{m.group(1)}.Create")


@rule("cs", r"new\s+(TripleDES|DES|RC2)CryptoServiceProvider|\b(TripleDES|DES|RC2)\.Create\(", CS_NEED, "cs.legacycipher")
def cs_legacy(m, text):
    n = m.group(1) or m.group(2)
    return H({"TripleDES": "3DES", "DES": "DES", "RC2": "RC2"}[n], "symmetric", "encryption", {}, n)


@rule("cs", r"CipherMode\.(ECB)", CS_NEED, "cs.ecb")
def cs_ecb(m, text):
    return H("AES", "symmetric", "encryption", {"mode": "ECB"}, "CipherMode.ECB", [("high", "ECB mode")], lim=["cipher algorithm not tied to this line; AES assumed (could be another block cipher)"])


@rule("cs", r"SslProtocols\.(Ssl2|Ssl3|Tls|Tls11)\b", None, "cs.sslprotocols")
def cs_ssl(m, text):
    pv = {"Ssl2": "SSLv2", "Ssl3": "SSLv3", "Tls": "TLSv1.0", "Tls11": "TLSv1.1"}[m.group(1)]
    return H(pv, "protocol", "", {}, "SslProtocols", attrs={"protocol_version": pv})


@rule("cs", r"ServerCertificateValidationCallback\s*[+=]+[^;]*(?:true|delegate)|DangerousAcceptAnyServerCertificateValidator", None, "cs.trustall")
def cs_trust(m, text):
    return H("TLS-VERIFY-DISABLED", "config", "", {}, "ServerCertificateValidationCallback", [("high", "certificate verification disabled")])


@rule("cs", r"\b(MLKem|MLDsa|SlhDsa|CompositeMLDsa)\.(?:Generate\w*|Import\w*)", CS_NEED, "cs.pqc")
def cs_pqc(m, text):
    n = m.group(1)
    a = "PQC-UNSPECIFIED"
    return H(a, "key_establishment" if n == "MLKem" else "signature", "key_establishment" if n == "MLKem" else "signature", {}, f"{n}.Generate",
             lim=[f"{n} parameter set is chosen via an argument that was not resolved"])


# ---------------- Rust -------------------------------------------------------------------------------------------------------
@rule("rust", r"RsaPrivateKey::new\(\s*[^,]+,\s*(\d+)", None, "rust.rsa")
def rs_rsa(m, text):
    return H("RSA", "key_material", "", {"key_bits": int(m.group(1))}, "RsaPrivateKey::new")


@rule("rust", r"\b(MlKem(512|768|1024)|MlDsa(44|65|87))\b", r"ml_kem|ml_dsa|aws_lc_rs|pqcrypto", "rust.pqc")
def rs_pq(m, text):
    if m.group(1).startswith("MlKem"):
        return H(f"ML-KEM-{m.group(2)}", "key_establishment", "key_establishment", {}, m.group(1))
    return H(f"ML-DSA-{m.group(3)}", "signature", "signature", {}, m.group(1))


@rule("rust", r"\b(x25519_dalek|ed25519_dalek|aes_gcm|chacha20poly1305|md5::|sha1::|p256::|p384::|k256::)", None, "rust.crates")
def rs_crates(m, text):
    n = m.group(1)
    mp = {"x25519_dalek": ("X25519", "key_establishment", "key_establishment"), "ed25519_dalek": ("Ed25519", "signature", "signature"),
          "aes_gcm": ("AES", "symmetric", "encryption"), "chacha20poly1305": ("ChaCha20-Poly1305", "symmetric", "encryption"),
          "md5::": ("MD5", "hash", "hash"), "sha1::": ("SHA-1", "hash", "hash"), "p256::": ("EC-KEYTYPE", "key_material", ""),
          "p384::": ("EC-KEYTYPE", "key_material", ""), "k256::": ("EC-KEYTYPE", "key_material", "")}[n]
    p = {"mode": "GCM"} if n == "aes_gcm" else {"curve": {"p256::": "P-256", "p384::": "P-384", "k256::": "secp256k1"}[n]} if n in ("p256::", "p384::", "k256::") else {}
    return H(mp[0], mp[1], mp[2], p, n.rstrip(":"))


@rule("rust", r"danger_accept_invalid_(?:certs|hostnames)\(\s*true\s*\)", None, "rust.trustall")
def rs_trust(m, text):
    return H("TLS-VERIFY-DISABLED", "config", "", {}, "danger_accept_invalid_certs", [("high", "certificate verification disabled")])


# ---------------- PHP -------------------------------------------------------------------------------------------------------------
@rule("php", r"openssl_pkey_new\(", None, "php.openssl_pkey_new")
def php_pkey(m, text):
    b = window(text, m.end(), r"['\"]private_key_bits['\"]\s*=>\s*(\d+)")
    t = window(text, m.end(), r"OPENSSL_KEYTYPE_(RSA|EC|DSA|DH)")
    a = (t.group(1) if t else "RSA")
    return H({"RSA": "RSA", "EC": "EC-KEYTYPE", "DSA": "DSA", "DH": "DH"}[a], "key_material", "", {"key_bits": int(b.group(1))} if b else {}, "openssl_pkey_new",
             lim=[] if t else ["key type not specified near the call; RSA is the PHP default"])


@rule("php", r"openssl_(?:en|de)crypt\(\s*[^,]+,\s*['\"]([\w-]+)['\"]", None, "php.openssl_encrypt")
def php_enc(m, text):
    a, p = norm(m.group(1))
    flags = [("high", "ECB mode")] if p.get("mode") == "ECB" else []
    if p.get("mode") == "CBC":
        p["integrity"] = False
    return H(a if a != kb.UNKNOWN else m.group(1), "symmetric", "encryption", p, f"openssl_encrypt({m.group(1)})", flags)


@rule("php", r"(?<![\w>$:])(md5|sha1)\s*\(|\bhash\(\s*['\"](md5|sha1|sha256|sha512|crc32)['\"]", None, "php.hash")
def php_hash(m, text):
    n = m.group(1) or m.group(2)
    if n == "crc32":
        return None
    a, _ = norm(n)
    return H(a, "hash", "hash", {}, f"php.{n}")


@rule("php", r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)", None, "php.curl_verify")
def php_curl(m, text):
    return H("TLS-VERIFY-DISABLED", "config", "", {}, "CURLOPT_SSL_VERIFYPEER=false", [("high", "certificate verification disabled")])


@rule("php", r"\bmcrypt_\w+\(", None, "php.mcrypt")
def php_mcrypt(m, text):
    return H("CRYPT-LEGACY", "symmetric", "encryption", {}, "mcrypt (removed extension)", [("high", "mcrypt is unmaintained and removed from PHP")])


# ---------------- Ruby ------------------------------------------------------------------------------------------------------------------
@rule("ruby", r"OpenSSL::PKey::RSA\.(?:new|generate)\(\s*(\d+)", None, "ruby.rsa")
def rb_rsa(m, text):
    return H("RSA", "key_material", "", {"key_bits": int(m.group(1))}, "OpenSSL::PKey::RSA")


@rule("ruby", r"OpenSSL::Cipher(?:::\w+)?\.new\(\s*['\"]([\w-]+)['\"]", None, "ruby.cipher")
def rb_cipher(m, text):
    a, p = norm(m.group(1))
    flags = [("high", "ECB mode")] if p.get("mode") == "ECB" else []
    if p.get("mode") == "CBC":
        p["integrity"] = False
    return H(a if a != kb.UNKNOWN else m.group(1), "symmetric", "encryption", p, f"OpenSSL::Cipher({m.group(1)})", flags)


@rule("ruby", r"Digest::(MD5|SHA1|SHA256|SHA512)\b", None, "ruby.digest")
def rb_digest(m, text):
    a, _ = norm(m.group(1))
    return H(a, "hash", "hash", {}, f"Digest::{m.group(1)}")


@rule("ruby", r"OpenSSL::SSL::VERIFY_NONE", None, "ruby.verify_none")
def rb_none(m, text):
    return H("TLS-VERIFY-DISABLED", "config", "", {}, "VERIFY_NONE", [("high", "certificate verification disabled")])


# ---------------- Swift -------------------------------------------------------------------------------------------------------------------
@rule("swift", r"\b(Insecure\.(?:MD5|SHA1)|Curve25519\.(?:KeyAgreement|Signing)|P(?:256|384|521)\.(?:Signing|KeyAgreement)|MLKEM(?:768|1024)|MLDSA(?:65|87)|XWingMLKEM768X25519|AES\.GCM|ChaChaPoly|SHA(?:256|384|512)\.hash)", r"import\s+(CryptoKit|Security|CommonCrypto)", "swift.cryptokit")
def sw_ck(m, text):
    n = m.group(1)
    if n == "Insecure.MD5":
        return H("MD5", "hash", "hash", {}, n)
    if n == "Insecure.SHA1":
        return H("SHA-1", "hash", "hash", {}, n)
    if n.startswith("Curve25519.KeyAgreement"):
        return H("X25519", "key_establishment", "key_establishment", {}, n)
    if n.startswith("Curve25519.Signing"):
        return H("Ed25519", "signature", "signature", {}, n)
    if n.startswith("P"):
        c = n[:4]
        return (H("ECDSA", "signature", "signature", {"curve": f"P-{c[1:]}", "key_bits": int(c[1:])}, n) if "Signing" in n
                else H("ECDH", "key_establishment", "key_establishment", {"curve": f"P-{c[1:]}", "key_bits": int(c[1:])}, n))
    if n.startswith("MLKEM"):
        return H(f"ML-KEM-{n[5:]}", "key_establishment", "key_establishment", {}, n)
    if n.startswith("MLDSA"):
        return H(f"ML-DSA-{n[5:]}", "signature", "signature", {}, n)
    if n.startswith("XWing"):
        return H("HYBRID-UNSPECIFIED", "key_establishment", "key_establishment", {}, n, lim=["X-Wing hybrid KEM (ML-KEM-768 + X25519); IETF draft"])
    if n.startswith("AES"):
        return H("AES", "symmetric", "encryption", {"mode": "GCM"}, n)
    if n.startswith("ChaCha"):
        return H("ChaCha20-Poly1305", "symmetric", "encryption", {}, n)
    a, _ = norm(n.split(".")[0])
    return H(a, "hash", "hash", {}, n)


@rule("swift", r"kSecAttrKeyTypeRSA", r"import\s+Security", "swift.sec.rsa")
def sw_rsa(m, text):
    b = window(text, max(0, m.start() - 300), r"kSecAttrKeySizeInBits[^\n]*?(\d{3,5})", 800)
    return H("RSA", "key_material", "", {"key_bits": int(b.group(1))} if b else {}, "kSecAttrKeyTypeRSA")


# ---------------- Shell / Dockerfile / Makefile -----------------------------------------------------------------------------------------------
@rule("shell", r"openssl\s+genrsa\b[^\n|;&]*?\s(\d{3,5})\b|openssl\s+req\b[^\n]*?-newkey\s+rsa:(\d+)|ssh-keygen\b[^\n]*?-b\s+(\d+)[^\n]*?-t\s+rsa|ssh-keygen\b[^\n]*?-t\s+rsa[^\n]*?-b\s+(\d+)", None, "shell.rsa")
def sh_rsa(m, text):
    b = next(g for g in m.groups() if g)
    return H("RSA", "key_material", "", {"key_bits": int(b)}, "shell RSA keygen")


@rule("shell", r"ssh-keygen\b[^\n]*?-t\s+(dsa|ecdsa|ed25519)\b", None, "shell.sshkeygen")
def sh_ssh(m, text):
    return H({"dsa": "DSA", "ecdsa": "ECDSA", "ed25519": "Ed25519"}[m.group(1)], "key_material", "signature", {}, "ssh-keygen")


@rule("shell", r"openssl\s+(?:enc|dgst)\b[^\n]*?\s-(des3|des|rc4|rc2|md5|sha1|aes-(?:128|192|256)-(?:ecb|cbc))\b", None, "shell.opensslenc")
def sh_enc(m, text):
    n = m.group(1)
    if n in ("md5", "sha1"):
        a, _ = norm(n)
        return H(a, "hash", "hash", {}, f"openssl -{n}")
    a, p = norm({"des3": "3DES"}.get(n, n))
    return H(a, "symmetric", "encryption", p, f"openssl enc -{n}", [("high", "ECB mode")] if p.get("mode") == "ECB" else None)


@rule("shell", r"keytool\b[^\n]*?-keyalg\s+(\w+)(?:[^\n]*?-keysize\s+(\d+))?", None, "shell.keytool")
def sh_keytool(m, text):
    a, p = norm(m.group(1))
    if m.group(2):
        p = dict(p, key_bits=int(m.group(2)))
    return H(a if a != kb.UNKNOWN else m.group(1), "key_material", "", p, "keytool -genkeypair")


@rule("shell", r"\b(curl|wget)\b[^\n]*?\s(-k|--insecure|--no-check-certificate)\b", None, "shell.insecure")
def sh_insecure(m, text):
    return H("TLS-VERIFY-DISABLED", "config", "", {}, f"{m.group(1)} {m.group(2)}", [("high", "certificate verification disabled")])


# ---------------- generic cross-language detectors ----------------------------------------------------------------------------------------------------
CONSTANT_SIGNATURES = [
    ("AES", r"0x63\s*,\s*0x7c\s*,\s*0x77\s*,\s*0x7b\s*,\s*0xf2\s*,\s*0x6b|99\s*,\s*124\s*,\s*119\s*,\s*123\s*,\s*242\s*,\s*107", "AES S-box"),
    ("SHA-256", r"0x428a2f98\s*,?\s*(?:0x)?71374491|0x6a09e667\s*,\s*0xbb67ae85", "SHA-256 constants"),
    ("MD5", r"0xd76aa478\s*,?\s*(?:0x)?e8c7b756", "MD5 constants"),
    ("SHA-1", r"0x67452301[^;]{0,80}0xefcdab89[^;]{0,120}0x5a827999|0x5a827999[^;]{0,60}0x6ed9eba1", "SHA-1 constants"),
    ("ChaCha20-Poly1305", r"expand 32-byte k", "ChaCha20 constant"),
    ("Blowfish", r"0x243f6a88\s*,?\s*(?:0x)?85a308d3", "Blowfish P-array"),
    ("SHA3", r"0x0000000000008082\s*,?\s*(?:0x)?800000000000808a", "Keccak round constants"),
    ("DES", r"0x0e\s*,\s*0x04\s*,\s*0x0d\s*,\s*0x01\s*,\s*0x02\s*,\s*0x0f", "DES S-box"),
]
CONSTANT_RES = [(a, re.compile(r, re.I), d) for a, r, d in CONSTANT_SIGNATURES]


def constant_hits(text: str) -> list[Hit]:
    out = []
    for algo, rx, desc in CONSTANT_RES:
        m = rx.search(text)
        if m:
            line = text.count("\n", 0, m.start()) + 1
            out.append(Hit(algo, "custom_crypto", "", line, f"embedded_constants:{desc}", title=f"Embedded {desc}: probable in-tree {algo} implementation",
                           evidence_kind="heuristic", snippet=f"[{desc} matched]", attrs={"custom_implementation": True}, usage_hint="declared_only",
                           limitations=["algorithm constants found in source: implementation is bundled/custom, not provided by a managed library",
                                        "presence does not prove the implementation is called"]))
    return out


HARDCODED_KEY_RE = re.compile(r"""(?P<name>[A-Za-z_][A-Za-z0-9_]*(?:aes|enc|crypt|hmac|signing|secret|master|private|shared|session)[_]?key[A-Za-z0-9_]*|(?:^|_)(?:key|iv|nonce|seed)\b)\s*[:=]\s*(?:new\s+byte\[\]\s*\{[^}]{20,}\}|\[?\s*(?:byte\[\]\s*)?["'](?P<val>[0-9a-fA-F]{32,64})["'])""", re.I | re.M)
PEM_IN_SOURCE_RE = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----")


def generic_hits(raw_text: str, lang: str) -> list[Hit]:
    out = []
    for m in PEM_IN_SOURCE_RE.finditer(raw_text):
        line = raw_text.count("\n", 0, m.start()) + 1
        label = m.group(1)
        algo = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC-KEYTYPE", "DSA PRIVATE KEY": "DSA"}.get(label)
        out.append(Hit(algo or f"pem-private-key:{label}", "key_material", "signature" if algo else "", line, "hardcoded_private_key_pem",
                       title=f"Private key embedded in source/config ({label})", evidence_kind="confirmed_observed", snippet=f"[{label} block REDACTED]",
                       attrs={"hardcoded": True, "private_key_on_disk": True, "classical_flags": [("critical", "private key committed in plain text")], "ambiguous": algo is None},
                       limitations=["key body is never read or stored"]))
    for m in HARDCODED_KEY_RE.finditer(raw_text):
        v = m.group("val")
        if v and re.fullmatch(r"(.)\1+", v):
            continue
        line = raw_text.count("\n", 0, m.start()) + 1
        n = (len(v) // 2) if v else None
        out.append(Hit("AES" if n in (16, 24, 32) else "HMAC", "key_material", "", line, "hardcoded_key_literal",
                       params={"key_bits": n * 8} if n in (16, 24, 32) else {}, title=f"Hard-coded key material assigned to '{m.group('name')}'",
                       evidence_kind="heuristic", snippet=f"{m.group('name')} = [REDACTED literal]",
                       attrs={"hardcoded": True, "classical_flags": [("high", "key material embedded in source")], "value_stored": False},
                       limitations=["variable-name + literal-shape heuristic; value is never stored"]))
    return out


WEAK_RNG_RULES = {
    "js": r"Math\.random\(\)",
    "java": r"new\s+(?:java\.util\.)?Random\s*\(",
    "go": r"\brand\.(?:Int|Intn|Int63|Read)\(",
    "php": r"\b(?:rand|mt_rand)\s*\(",
    "c": r"\brand\s*\(\s*\)",
    "cs": r"new\s+Random\s*\(",
    "ruby": r"\brand\(|Random\.rand",
}


def rng_hits(lines: list[str], lang: str, text: str) -> list[Hit]:
    rx = WEAK_RNG_RULES.get(lang)
    out = []
    if not rx:
        return out
    if lang == "go" and not re.search(r'"math/rand"', text):
        return out
    r = re.compile(rx)
    for i, ln in enumerate(lines, 1):
        if r.search(ln) and SECRET_CTX_RE.search(ln):
            out.append(Hit("RNG-WEAK", "rng", "", i, "weak_rng_secret_context", title="Non-cryptographic RNG used in a security-sensitive context",
                           evidence_kind="heuristic", snippet=ln.strip()[:160], attrs={"classical_flags": [("high", "predictable PRNG in a security-sensitive context")]},
                           limitations=["context inferred from identifiers on the same line"]))
    return out


def analyze(raw: str, path: str, lang: str) -> list[Hit]:
    text = strip_comments(raw, lang)
    hits: list[Hit] = []
    lines = text.splitlines()
    for langs, rx, fn, need, api in RULES:
        if lang not in langs:
            continue
        if need is not None and not need.search(raw):
            continue
        for m in rx.finditer(text):
            try:
                res = fn(m, text)
            except Exception:  # noqa: BLE001
                continue
            if res is None:
                continue
            for r in (res if isinstance(res, list) else [res]):
                line = text.count("\n", 0, m.start()) + 1
                lim = ["lexical, import-aware analysis (no AST); matched API call literally present in source"] + r["lim"]
                hits_title = r["title"] or api
                hits.append(Hit(r["algo"], r["cat"], r["role"], line, api, params=r["params"], limitations=lim,
                                attrs=r["attrs"], title=hits_title, evidence_kind="heuristic",
                                snippet=(raw.splitlines()[line - 1].strip()[:200] if line - 1 < len(raw.splitlines()) else "")))
    hits += rng_hits(lines, lang, text)
    hits += constant_hits(text)
    hits += generic_hits(raw, lang)
    return hits
