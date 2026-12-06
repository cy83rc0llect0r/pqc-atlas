"""Python source analysis using the real AST.

Capabilities (and honest limits)
  * resolves import aliases (`import hashlib as h`, `from Crypto.Cipher import AES as A`);
  * intra-file constant propagation (module- and function-level int/str/bytes constants), so
    `KEY_BITS = 1024; rsa.generate_private_key(65537, KEY_BITS)` is resolved;
  * distinguishes: imported-only, called, inside a statically disabled branch, test/dev path;
  * records wrapper functions and in-file call-site counts;
  * does NOT build a whole-program call graph: reachability from production entry points is 'unknown'.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

from .. import kb

SECRET_CTX_RE = re.compile(r"(key|token|secret|passw|nonce|salt|iv|session|csrf|otp|seed|reset|api_?key)", re.I)

# ---- rule tables: qualified-name suffix -> handler ---------------------------------------------
# (suffix, algorithm, category, role, param_extractor_name)
RULES: list[tuple[str, str, str, str, str]] = [
    ("asymmetric.rsa.generate_private_key", "RSA", "key_material", "", "rsa_cryptography"),
    ("asymmetric.ec.generate_private_key", "EC-KEYTYPE", "key_material", "", "ec_curve_arg0"),
    ("asymmetric.ec.ECDH", "ECDH", "key_establishment", "key_establishment", "none"),
    ("asymmetric.ec.ECDSA", "ECDSA", "signature", "signature", "ecdsa_hash"),
    ("asymmetric.x25519.X25519PrivateKey.generate", "X25519", "key_establishment", "key_establishment", "none"),
    ("asymmetric.x448.X448PrivateKey.generate", "X448", "key_establishment", "key_establishment", "none"),
    ("asymmetric.ed25519.Ed25519PrivateKey.generate", "Ed25519", "signature", "signature", "none"),
    ("asymmetric.ed448.Ed448PrivateKey.generate", "Ed448", "signature", "signature", "none"),
    ("asymmetric.dsa.generate_private_key", "DSA", "key_material", "signature", "key_size_kw"),
    ("asymmetric.dh.generate_parameters", "DH", "key_establishment", "key_establishment", "dh_params"),
    ("asymmetric.padding.OAEP", "RSA", "key_establishment", "encryption", "oaep"),
    ("asymmetric.padding.PSS", "RSA", "signature", "signature", "pss"),
    ("asymmetric.padding.PKCS1v15", "RSA", "key_material", "", "pkcs1v15"),
    ("ciphers.algorithms.AES", "AES", "symmetric", "encryption", "aes_key"),
    ("ciphers.algorithms.AES128", "AES", "symmetric", "encryption", "aes128"),
    ("ciphers.algorithms.AES256", "AES", "symmetric", "encryption", "aes256"),
    ("ciphers.algorithms.TripleDES", "3DES", "symmetric", "encryption", "none"),
    ("ciphers.algorithms.ARC4", "RC4", "symmetric", "encryption", "none"),
    ("ciphers.algorithms.Blowfish", "Blowfish", "symmetric", "encryption", "none"),
    ("ciphers.algorithms.CAST5", "CAST5", "symmetric", "encryption", "none"),
    ("ciphers.algorithms.Camellia", "Camellia", "symmetric", "encryption", "none"),
    ("ciphers.algorithms.ChaCha20", "ChaCha20-Poly1305", "symmetric", "encryption", "none"),
    ("ciphers.aead.ChaCha20Poly1305", "ChaCha20-Poly1305", "symmetric", "encryption", "none"),
    ("ciphers.aead.AESGCM", "AES", "symmetric", "encryption", "aesgcm"),
    ("ciphers.aead.AESCCM", "AES", "symmetric", "encryption", "aesccm"),
    ("ciphers.modes.ECB", "AES", "symmetric", "encryption", "mode_ecb"),
    ("ciphers.modes.CBC", "AES", "symmetric", "encryption", "mode_cbc"),
    ("fernet.Fernet", "AES", "symmetric", "encryption", "fernet"),
    ("hashes.MD5", "MD5", "hash", "hash", "none"), ("hashes.SHA1", "SHA-1", "hash", "hash", "none"),
    ("hashes.SHA224", "SHA-224", "hash", "hash", "none"), ("hashes.SHA256", "SHA-256", "hash", "hash", "none"),
    ("hashes.SHA384", "SHA-384", "hash", "hash", "none"), ("hashes.SHA512", "SHA-512", "hash", "hash", "none"),
    ("hashes.SHA3_256", "SHA3", "hash", "hash", "none"), ("hashes.BLAKE2b", "BLAKE2", "hash", "hash", "none"),
    ("kdf.pbkdf2.PBKDF2HMAC", "PBKDF2", "kdf", "password_hash", "pbkdf2_cryptography"),
    ("kdf.scrypt.Scrypt", "scrypt", "kdf", "password_hash", "none"),
    ("kdf.hkdf.HKDF", "HKDF", "kdf", "kdf", "none"),
    ("hashlib.md5", "MD5", "hash", "hash", "none"), ("hashlib.sha1", "SHA-1", "hash", "hash", "none"),
    ("hashlib.sha224", "SHA-224", "hash", "hash", "none"), ("hashlib.sha256", "SHA-256", "hash", "hash", "none"),
    ("hashlib.sha384", "SHA-384", "hash", "hash", "none"), ("hashlib.sha512", "SHA-512", "hash", "hash", "none"),
    ("hashlib.sha3_256", "SHA3", "hash", "hash", "none"), ("hashlib.sha3_512", "SHA3", "hash", "hash", "none"),
    ("hashlib.blake2b", "BLAKE2", "hash", "hash", "none"), ("hashlib.blake2s", "BLAKE2", "hash", "hash", "none"),
    ("hashlib.new", "", "hash", "hash", "hashlib_new"),
    ("hashlib.pbkdf2_hmac", "PBKDF2", "kdf", "password_hash", "pbkdf2_hashlib"),
    ("hashlib.scrypt", "scrypt", "kdf", "password_hash", "none"),
    ("hmac.new", "HMAC", "mac", "mac", "hmac_new"), ("hmac.digest", "HMAC", "mac", "mac", "hmac_digest"),
    # PyCryptodome
    ("PublicKey.RSA.generate", "RSA", "key_material", "", "rsa_pycryptodome"),
    ("PublicKey.RSA.import_key", "RSA", "key_material", "", "none"),
    ("PublicKey.ECC.generate", "EC-KEYTYPE", "key_material", "", "ecc_pycryptodome"),
    ("PublicKey.DSA.generate", "DSA", "key_material", "signature", "rsa_pycryptodome"),
    ("Cipher.AES.new", "AES", "symmetric", "encryption", "pycryptodome_aes"),
    ("Cipher.DES.new", "DES", "symmetric", "encryption", "none"), ("Cipher.DES3.new", "3DES", "symmetric", "encryption", "none"),
    ("Cipher.ARC4.new", "RC4", "symmetric", "encryption", "none"), ("Cipher.ARC2.new", "RC2", "symmetric", "encryption", "none"),
    ("Cipher.Blowfish.new", "Blowfish", "symmetric", "encryption", "none"), ("Cipher.ChaCha20.new", "ChaCha20-Poly1305", "symmetric", "encryption", "none"),
    ("Cipher.PKCS1_OAEP.new", "RSA", "key_establishment", "encryption", "none"),
    ("Cipher.PKCS1_v1_5.new", "RSA", "key_establishment", "encryption", "pkcs1v15"),
    ("Signature.pkcs1_15.new", "RSA", "signature", "signature", "none"), ("Signature.pss.new", "RSA", "signature", "signature", "none"),
    ("Hash.MD5.new", "MD5", "hash", "hash", "none"), ("Hash.SHA1.new", "SHA-1", "hash", "hash", "none"),
    ("Hash.SHA256.new", "SHA-256", "hash", "hash", "none"),
    # PyOpenSSL / ssl / paramiko
    ("paramiko.RSAKey.generate", "RSA", "key_material", "signature", "rsa_pycryptodome"),
    ("paramiko.DSSKey.generate", "DSA", "key_material", "signature", "none"),
    ("paramiko.ECDSAKey.generate", "ECDSA", "key_material", "signature", "none"),
    ("bcrypt.hashpw", "bcrypt", "kdf", "password_hash", "none"), ("bcrypt.gensalt", "bcrypt", "kdf", "password_hash", "none"),
    ("argon2.PasswordHasher", "Argon2", "kdf", "password_hash", "none"),
    ("crypt.crypt", "CRYPT-LEGACY", "kdf", "password_hash", "none"),
    # PQC
    ("oqs.KeyEncapsulation", "", "key_establishment", "key_establishment", "pq_name_arg0"),
    ("oqs.Signature", "", "signature", "signature", "pq_name_arg0"),
    ("liboqs.KeyEncapsulation", "", "key_establishment", "key_establishment", "pq_name_arg0"),
    ("kyber_py.kyber.Kyber512", "ML-KEM-512", "key_establishment", "key_establishment", "none"),
    ("kyber_py.kyber.Kyber768", "ML-KEM-768", "key_establishment", "key_establishment", "none"),
    ("kyber_py.ml_kem.ML_KEM_768", "ML-KEM-768", "key_establishment", "key_establishment", "none"),
    ("kyber_py.ml_kem.ML_KEM_512", "ML-KEM-512", "key_establishment", "key_establishment", "none"),
    ("kyber_py.ml_kem.ML_KEM_1024", "ML-KEM-1024", "key_establishment", "key_establishment", "none"),
    ("dilithium_py.ml_dsa.ML_DSA_65", "ML-DSA-65", "signature", "signature", "none"),
    ("dilithium_py.ml_dsa.ML_DSA_44", "ML-DSA-44", "signature", "signature", "none"),
    ("dilithium_py.ml_dsa.ML_DSA_87", "ML-DSA-87", "signature", "signature", "none"),
]
RULES.sort(key=lambda r: -len(r[0]))

SSL_PROTO_WEAK = {"PROTOCOL_SSLv2": "SSLv2", "PROTOCOL_SSLv3": "SSLv3", "PROTOCOL_TLSv1": "TLSv1.0", "PROTOCOL_TLSv1_1": "TLSv1.1"}
TLSVERSION_WEAK = {"SSLv3": "SSLv3", "TLSv1": "TLSv1.0", "TLSv1_1": "TLSv1.1"}
JWT_ALGS = {"HS256": ("HMAC", {"hash": "SHA-256"}, "mac"), "HS384": ("HMAC", {"hash": "SHA-384"}, "mac"), "HS512": ("HMAC", {"hash": "SHA-512"}, "mac"),
            "RS256": ("RSA", {"hash": "SHA-256", "padding": "PKCS1v1.5"}, "signature"), "RS384": ("RSA", {"hash": "SHA-384", "padding": "PKCS1v1.5"}, "signature"),
            "RS512": ("RSA", {"hash": "SHA-512", "padding": "PKCS1v1.5"}, "signature"), "PS256": ("RSA", {"hash": "SHA-256", "padding": "PSS"}, "signature"),
            "PS384": ("RSA", {"hash": "SHA-384", "padding": "PSS"}, "signature"), "PS512": ("RSA", {"hash": "SHA-512", "padding": "PSS"}, "signature"),
            "ES256": ("ECDSA", {"curve": "P-256", "key_bits": 256}, "signature"), "ES384": ("ECDSA", {"curve": "P-384", "key_bits": 384}, "signature"),
            "ES512": ("ECDSA", {"curve": "P-521", "key_bits": 521}, "signature"), "EDDSA": ("Ed25519", {}, "signature"),
            "ES256K": ("ECDSA", {"curve": "secp256k1", "key_bits": 256}, "signature")}

CURVE_CLASS = {"SECP256R1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521", "SECP256K1": "secp256k1", "SECP224R1": "P-224",
               "SECP192R1": "P-192", "BrainpoolP256R1": "brainpoolP256r1"}


@dataclass
class Hit:
    algorithm: str
    category: str
    role: str
    line: int
    api: str
    params: dict = field(default_factory=dict)
    limitations: list = field(default_factory=list)
    attrs: dict = field(default_factory=dict)
    title: str = ""
    evidence_kind: str = "confirmed_observed"   # API call literally present in the AST
    snippet: str = ""
    usage_hint: str = "used_in_code"


class Analyzer(ast.NodeVisitor):
    def __init__(self, src: str, path: str):
        self.src = src
        self.lines = src.splitlines()
        self.path = path
        self.names: dict[str, str] = {}          # local name -> dotted qualified name
        self.consts: dict[str, Any] = {}
        self.hits: list[Hit] = []
        self.imports: list[tuple[str, int]] = []
        self.func_stack: list[str] = []
        self.disabled_depth = 0
        self.refs: dict[str, int] = {}
        self.wrapper_funcs: dict[str, list[int]] = {}
        self.has_crypto_import = False

    # --- helpers
    def snippet(self, node) -> str:
        ln = getattr(node, "lineno", 0)
        return self.lines[ln - 1].strip() if 0 < ln <= len(self.lines) else ""

    def dotted(self, node) -> str | None:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Call):   # e.g. hashlib.sha256().digest -> not a call target we resolve
            return None
        if isinstance(node, ast.Name):
            base = self.names.get(node.id, node.id)
            return ".".join([base] + list(reversed(parts)))
        return None

    def const(self, node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.consts:
            return self.consts[node.id]
        if isinstance(node, ast.BinOp):
            l, r = self.const(node.left), self.const(node.right)
            if isinstance(l, (int, float)) and isinstance(r, (int, float)):
                try:
                    return {ast.Add: l + r, ast.Mult: l * r, ast.Sub: l - r, ast.Pow: l ** r if r < 64 else None,
                            ast.LShift: l << r if r < 64 else None, ast.FloorDiv: l // r if r else None}.get(type(node.op))
                except Exception:  # noqa: BLE001
                    return None
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            v = self.const(node.operand)
            return -v if isinstance(v, (int, float)) else None
        return None

    def arg(self, call: ast.Call, idx: int, kw: str):
        for k in call.keywords:
            if k.arg == kw:
                return self.const(k.value), k.value
        if idx is not None and idx < len(call.args):
            return self.const(call.args[idx]), call.args[idx]
        return None, None

    # --- visitors
    def visit_Import(self, node):
        for a in node.names:
            self.names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            if a.asname is None and "." in a.name:
                self.names[a.name.split(".")[0]] = a.name.split(".")[0]
            self.imports.append((a.name, node.lineno))
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        mod = ("." * node.level) + (node.module or "")
        for a in node.names:
            self.names[a.asname or a.name] = f"{mod}.{a.name}"
            self.imports.append((f"{mod}.{a.name}", node.lineno))
        self.generic_visit(node)

    def visit_Assign(self, node):
        v = self.const(node.value)
        for t in node.targets:
            if isinstance(t, ast.Name) and isinstance(v, (int, str, bytes, float)) and not isinstance(v, bool):
                self.consts[t.id] = v
            elif isinstance(t, ast.Attribute):
                self._ssl_attr_assign(t, node)
        self._check_hardcoded_assign(node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None and isinstance(node.target, ast.Name):
            v = self.const(node.value)
            if isinstance(v, (int, str, bytes, float)) and not isinstance(v, bool):
                self.consts[node.target.id] = v
        self.generic_visit(node)

    def _ssl_attr_assign(self, target: ast.Attribute, node: ast.Assign):
        attr = target.attr
        v = node.value
        if attr == "check_hostname" and isinstance(v, ast.Constant) and v.value is False:
            self.hits.append(Hit("TLS-VERIFY-DISABLED", "config", "", node.lineno, "ssl.check_hostname=False", title="TLS hostname verification disabled",
                                 attrs={"classical_flags": [("high", "hostname verification disabled")]}, snippet=self.snippet(node)))
        elif attr == "verify_mode":
            d = self.dotted(v) or ""
            if d.endswith("CERT_NONE"):
                self.hits.append(Hit("TLS-VERIFY-DISABLED", "config", "", node.lineno, "ssl.verify_mode=CERT_NONE", title="TLS certificate verification disabled",
                                     attrs={"classical_flags": [("high", "certificate verification disabled")]}, snippet=self.snippet(node)))
        elif attr in ("minimum_version", "maximum_version"):
            d = (self.dotted(v) or "").split(".")[-1]
            if d in TLSVERSION_WEAK and attr == "minimum_version":
                pv = TLSVERSION_WEAK[d]
                self.hits.append(Hit(pv, "protocol", "", node.lineno, "ssl.minimum_version", title=f"Minimum TLS version permits {pv}",
                                     attrs={"protocol_version": pv}, snippet=self.snippet(node)))

    def _decoded_literal(self, call: ast.Call):
        """bytes.fromhex('..'), binascii.unhexlify('..'), base64.b64decode('..') of a string literal -> the decoded bytes (length used only; never stored)."""
        q = self.dotted(call.func) or ""
        if not call.args:
            return None
        lit = self.const(call.args[0])
        if not isinstance(lit, (str, bytes)):
            return None
        try:
            if q.endswith(("fromhex", "unhexlify", "a2b_hex")):
                return bytes.fromhex(lit.decode() if isinstance(lit, bytes) else lit)
            if q.endswith(("b64decode", "decodebytes", "a2b_base64")):
                import base64
                raw = lit.encode() if isinstance(lit, str) else lit
                return base64.b64decode(raw + b"=" * (-len(raw) % 4))
        except Exception:  # noqa: BLE001
            return None
        return None

    def _check_hardcoded_assign(self, node: ast.Assign):
        v = node.value
        names = [t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else "" for t in node.targets]
        nm = next((n for n in names if n), "")
        if not nm:
            return
        if not re.search(r"(aes|enc|crypt|hmac|signing|secret|master|private|shared|session)[_]?key|(^|_)(key|iv|nonce|salt|seed)$", nm, re.I):
            return
        val = self.const(v)
        if val is None and isinstance(v, ast.Call):
            val = self._decoded_literal(v)
        n = None
        if isinstance(val, bytes) and len(val) in (16, 24, 32, 64):
            n = len(val)
        elif isinstance(val, str) and re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{48}|[0-9a-fA-F]{64}", val) and not re.fullmatch(r"(.)\1+", val):
            n = len(val) // 2
        elif isinstance(val, str) and re.fullmatch(r"[A-Za-z0-9+/]{22,44}={0,2}", val) and len(set(val)) > 8 and not val.lower().startswith(("change", "your", "xxxx")):
            n = None
            import base64
            try:
                n = len(base64.b64decode(val + "=" * (-len(val) % 4)))
                n = n if n in (16, 24, 32, 64) else None
            except Exception:  # noqa: BLE001
                n = None
        if n:
            self.hits.append(Hit("AES" if n in (16, 24, 32) else "HMAC", "key_material", "", node.lineno, "hardcoded_key_literal",
                                 params={"key_bits": n * 8} if n in (16, 24, 32) else {}, title=f"Hard-coded {n * 8}-bit key material assigned to '{nm}'",
                                 evidence_kind="heuristic", snippet=f"{nm} = [REDACTED {n}-byte literal]",
                                 attrs={"hardcoded": True, "classical_flags": [("high", "key material embedded in source")], "value_stored": False},
                                 limitations=["name+length heuristic; the literal is never recorded"]))

    def visit_If(self, node):
        dead = isinstance(node.test, ast.Constant) and not node.test.value
        dead = dead or (isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING")
        if dead:
            self.disabled_depth += 1
            for n in node.body:
                self.visit(n)
            self.disabled_depth -= 1
            for n in node.orelse:
                self.visit(n)
        else:
            self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.func_stack.append(node.name)
        before = len(self.hits)
        self._check_xor_cipher(node)
        self.generic_visit(node)
        if len(self.hits) > before:
            self.wrapper_funcs[node.name] = [h.line for h in self.hits[before:]]
        self.func_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            self.refs[node.id] = self.refs.get(node.id, 0) + 1

    def _check_xor_cipher(self, node):
        if not re.search(r"(encrypt|decrypt|cipher|obfuscat|scramble)", node.name, re.I) or self.has_crypto_import:
            return
        for n in ast.walk(node):
            if isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitXor):
                operands = [ast.dump(n.left), ast.dump(n.right)]
                if any(("key" in o.lower() or "Subscript" in o) for o in operands):
                    self.hits.append(Hit("XOR-CUSTOM", "custom_crypto", "encryption", n.lineno, "xor_cipher_function",
                                         title=f"Home-grown XOR-style cipher in function {node.name}()", evidence_kind="heuristic",
                                         snippet=self.snippet(n), attrs={"custom_implementation": True},
                                         limitations=["structural heuristic: function named encrypt/decrypt XORs data with a key and imports no crypto library"]))
                    return

    def visit_Call(self, node: ast.Call):
        q = self.dotted(node.func)
        for k in node.keywords:
            if k.arg in ("verify", "check_hostname", "ssl_verify", "verify_ssl") and isinstance(k.value, ast.Constant) and k.value.value is False:
                self._emit(Hit("TLS-VERIFY-DISABLED", "config", "", node.lineno, f"{q or 'call'}({k.arg}=False)", title=f"TLS certificate verification disabled ({k.arg}=False)",
                               attrs={"classical_flags": [("high", "certificate verification disabled")]}), node)
        if q and (q.endswith("_create_unverified_context") or q.endswith("ssl._create_unverified_context")):
            self._emit(Hit("TLS-VERIFY-DISABLED", "config", "", node.lineno, "ssl._create_unverified_context", title="Unverified SSL context created",
                           attrs={"classical_flags": [("high", "certificate verification disabled")]}), node)
        if q:
            self._handle_call(node, q)
        self.generic_visit(node)

    def _emit(self, h: Hit, node):
        if self.disabled_depth:
            h.usage_hint = "declared_only"
            h.limitations.append("located inside a statically disabled branch (if False / TYPE_CHECKING)")
        if self.func_stack:
            h.attrs["enclosing_function"] = self.func_stack[-1]
        if not h.snippet:
            h.snippet = self.snippet(node)
        self.hits.append(h)

    def _handle_call(self, node: ast.Call, q: str):
        # weak-RNG in secret context handled by parent assignment inspection
        if q.startswith("random.") and q.split(".")[1] in ("random", "randint", "choice", "choices", "getrandbits", "randrange", "sample"):
            ctxname = self._assign_target_name(node)
            fname = self.func_stack[-1] if self.func_stack else ""
            if (ctxname and SECRET_CTX_RE.search(ctxname)) or (fname and re.search(r"(token|secret|password|key|nonce|salt|otp)", fname, re.I)):
                self._emit(Hit("RNG-WEAK", "rng", "", node.lineno, q, title=f"Non-cryptographic RNG ({q}) used for '{ctxname or fname}'", evidence_kind="heuristic",
                               attrs={"classical_flags": [("high", "predictable PRNG in a security-sensitive context")]},
                               limitations=["context inferred from variable/function name"]), node)
            return
        if q.endswith("SSLContext") and q.startswith("ssl."):
            a, n = self.arg(node, 0, "protocol")
            d = (self.dotted(n) or "").split(".")[-1] if n is not None else ""
            if d in SSL_PROTO_WEAK:
                self._emit(Hit(SSL_PROTO_WEAK[d], "protocol", "", node.lineno, f"ssl.SSLContext({d})", title=f"SSL context pinned to {SSL_PROTO_WEAK[d]}",
                               attrs={"protocol_version": SSL_PROTO_WEAK[d]}), node)
            return
        if q in ("ssl.wrap_socket",):
            self._emit(Hit("TLSv1.0", "protocol", "", node.lineno, "ssl.wrap_socket", title="ssl.wrap_socket() (deprecated; legacy defaults, no hostname check)",
                           evidence_kind="heuristic", attrs={"protocol_version": "TLSv1.0", "classical_flags": [("medium", "deprecated ssl.wrap_socket: no certificate/hostname verification by default")]},
                           limitations=["removed in Python 3.12; effective protocol depends on interpreter version"]), node)
            return
        if q.endswith(".set_ciphers") and node.args:
            s = self.const(node.args[0])
            if isinstance(s, str):
                for w, algo in (("RC4", "RC4"), ("3DES", "3DES"), ("DES-CBC3", "3DES"), ("MD5", "MD5"), ("NULL", "NULL-CIPHER"), ("EXPORT", "DES")):
                    if w in s.upper():
                        self._emit(Hit(algo, "symmetric" if algo not in ("MD5",) else "hash", "encryption" if algo != "MD5" else "hash", node.lineno, "ssl.set_ciphers",
                                       title=f"Cipher string enables {algo}", snippet=f"set_ciphers({s!r})", attrs={}), node)
            return
        if q.endswith(("jwt.encode", "jwt.decode", "jws.sign", "jws.verify")) or q in ("jwt.encode", "jwt.decode"):
            for k in node.keywords:
                if k.arg in ("algorithm", "algorithms"):
                    vals = []
                    if isinstance(k.value, (ast.List, ast.Tuple)):
                        vals = [self.const(e) for e in k.value.elts]
                    else:
                        vals = [self.const(k.value)]
                    for v in vals:
                        if isinstance(v, str):
                            self._jwt(v, node)
            return
        # rule table
        for suffix, algo, cat, role, ext in RULES:
            if q == suffix or q.endswith("." + suffix):
                params, lim = self._params(ext, node)
                a = algo
                if ext in ("pq_name_arg0", "hashlib_new"):
                    nm = params.pop("_name", None)
                    if not nm:
                        self._emit(Hit(kb.UNKNOWN, cat, role, node.lineno, q, title=f"{q}: algorithm chosen dynamically (not resolvable statically)",
                                       attrs={"ambiguous": True}, limitations=["algorithm name is not a compile-time constant"], evidence_kind="confirmed_observed"), node)
                        return
                    a = nm
                    if ext == "hashlib_new":
                        a, p2 = kb.normalize(nm)
                        params.update(p2)
                h = Hit(a, cat, role, node.lineno, q, params=params, limitations=lim, title=f"{q}")
                h.title = self._title(h)
                if ext == "mode_ecb":
                    h.attrs["classical_flags"] = [("high", "ECB mode")]
                    h.params["mode"] = "ECB"
                if ext == "pkcs1v15" and cat != "signature":
                    h.attrs["classical_flags"] = [("medium", "RSA PKCS#1 v1.5 padding (padding-oracle class)")]
                self._emit(h, node)
                return
        # constructors for curves e.g. ec.SECP256R1() -> attach to nearby keygen via curve_arg0; also standalone signal
        # unknown crypto-looking API -> note only if it is from a crypto package
        root = q.split(".")[0]
        if root in ("Crypto", "Cryptodome", "cryptography", "OpenSSL", "nacl", "paramiko") and not self._known_noise(q):
            self.refs.setdefault("__unmapped__", 0)

    def _known_noise(self, q: str) -> bool:
        return q.endswith((".update", ".finalize", ".encrypt", ".decrypt", ".digest", ".hexdigest", ".encryptor", ".decryptor", ".verify", ".sign", ".public_key",
                           ".private_bytes", ".public_bytes", ".exchange", ".derive", "default_backend", ".encode", ".decode"))

    def _assign_target_name(self, node) -> str:
        # find the enclosing Assign by line re-parse (cheap): look at the source line
        ln = self.lines[node.lineno - 1] if node.lineno - 1 < len(self.lines) else ""
        m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_\.]*)\s*(?::[^=]+)?=", ln)
        return m.group(1) if m else ""

    def _jwt(self, alg: str, node):
        u = alg.upper()
        if u == "NONE":
            self._emit(Hit("TLS-VERIFY-DISABLED", "config", "", node.lineno, "jwt.alg_none", title="JWT 'none' algorithm accepted/used (no signature)",
                           attrs={"classical_flags": [("critical", "JWT alg=none disables signature verification")]}), node)
        elif u in JWT_ALGS:
            a, p, role = JWT_ALGS[u]
            self._emit(Hit(a, "mac" if role == "mac" else "signature", role, node.lineno, f"jwt.{u}", params=dict(p), title=f"JWT algorithm {alg}",
                           attrs={"protocol": "jwt"}), node)

    def _title(self, h: Hit) -> str:
        bits = h.params.get("key_bits")
        return f"{h.api.split('.')[-1] if '.' in h.api else h.api}: {h.algorithm}{' ' + str(bits) + '-bit' if bits else ''}"

    def _params(self, ext: str, node: ast.Call) -> tuple[dict, list]:
        p: dict = {}
        lim: list = []
        if ext == "none":
            return p, lim
        if ext == "rsa_cryptography":
            v, n = self.arg(node, 1, "key_size")
            self._set_bits(p, lim, v, n, "RSA key size")
        elif ext == "rsa_pycryptodome":
            v, n = self.arg(node, 0, "bits")
            self._set_bits(p, lim, v, n, "RSA key size")
        elif ext == "key_size_kw":
            v, n = self.arg(node, 0, "key_size")
            self._set_bits(p, lim, v, n, "key size")
        elif ext == "dh_params":
            v, n = self.arg(node, 1, "key_size")
            self._set_bits(p, lim, v, n, "DH group size")
        elif ext == "ec_curve_arg0":
            if node.args:
                d = self.dotted(node.args[0].func) if isinstance(node.args[0], ast.Call) else self.dotted(node.args[0])
                c = CURVE_CLASS.get((d or "").split(".")[-1])
                if c:
                    p["curve"] = c
                    p["key_bits"] = int("".join(ch for ch in c if ch.isdigit()) or 0) or None
                else:
                    lim.append("curve not statically resolvable")
            for k in node.keywords:
                if k.arg == "curve":
                    d = self.dotted(k.value.func) if isinstance(k.value, ast.Call) else self.dotted(k.value)
                    c = CURVE_CLASS.get((d or "").split(".")[-1])
                    if c:
                        p["curve"] = c
        elif ext == "ecc_pycryptodome":
            v, n = self.arg(node, None, "curve")
            if isinstance(v, str):
                a, pp = kb.normalize(v)
                p.update(pp)
        elif ext == "aes_key":
            v, n = self.arg(node, 0, "key")
            if isinstance(v, (bytes, str)):
                p["key_bits"] = len(v) * 8
            else:
                lim.append("AES key length not statically resolvable")
        elif ext == "aes128":
            p["key_bits"] = 128
        elif ext == "aes256":
            p["key_bits"] = 256
        elif ext == "aesgcm":
            p["mode"] = "GCM"
        elif ext == "aesccm":
            p["mode"] = "CCM"
        elif ext == "mode_ecb":
            p["mode"] = "ECB"
        elif ext == "mode_cbc":
            p["mode"] = "CBC"
            p["integrity"] = False
        elif ext == "fernet":
            p.update(key_bits=128, mode="CBC")
            lim.append("Fernet = AES-128-CBC + HMAC-SHA256 (authenticated)")
            p["integrity"] = True
        elif ext == "pycryptodome_aes":
            for a_ in list(node.args[1:2]) + [k.value for k in node.keywords if k.arg == "mode"]:
                d = (self.dotted(a_) or "").split(".")[-1]
                if d.startswith("MODE_"):
                    p["mode"] = d[5:]
            v, n = self.arg(node, 0, "key")
            if isinstance(v, (bytes, str)):
                p["key_bits"] = len(v) * 8
            if p.get("mode") == "CBC":
                p["integrity"] = False
        elif ext in ("oaep", "pss"):
            p["padding"] = "OAEP" if ext == "oaep" else "PSS"
        elif ext == "pkcs1v15":
            p["padding"] = "PKCS1v1.5"
        elif ext == "ecdsa_hash":
            if node.args:
                d = self.dotted(node.args[0].func) if isinstance(node.args[0], ast.Call) else self.dotted(node.args[0])
                if d:
                    h, _ = kb.normalize(d.split(".")[-1])
                    if h != kb.UNKNOWN:
                        p["hash"] = h
        elif ext == "pbkdf2_cryptography":
            v, n = self.arg(node, None, "iterations")
            if isinstance(v, int):
                p["iterations"] = v
            else:
                lim.append("iteration count not statically resolvable")
        elif ext == "pbkdf2_hashlib":
            v, n = self.arg(node, 3, "iterations")
            if isinstance(v, int):
                p["iterations"] = v
            hv, _ = self.arg(node, 0, "hash_name")
            if isinstance(hv, str):
                h, _ = kb.normalize(hv)
                p["hash"] = h
        elif ext == "hashlib_new":
            v, n = self.arg(node, 0, "name")
            if isinstance(v, str):
                p["_name"] = v
        elif ext == "pq_name_arg0":
            v, n = self.arg(node, 0, "alg_name")
            if isinstance(v, str):
                p["_name"] = v
        elif ext in ("hmac_new", "hmac_digest"):
            v, n = self.arg(node, 2, "digestmod")
            if v is None and n is not None:
                d = (self.dotted(n) or "").split(".")[-1]
                v = d if d else None
            if isinstance(v, str):
                h, _ = kb.normalize(v)
                if h != kb.UNKNOWN:
                    p["hash"] = h
        return {k: v for k, v in p.items() if v is not None}, lim

    def _set_bits(self, p, lim, v, n, what):
        if isinstance(v, int) and not isinstance(v, bool):
            p["key_bits"] = v
        else:
            lim.append(f"{what} not statically resolvable" + (" (derived from a variable/parameter)" if n is not None else ""))


def analyze(src: str, path: str) -> tuple[list[Hit], dict]:
    tree = ast.parse(src)
    an = Analyzer(src, path)
    an.has_crypto_import = bool(re.search(r"^\s*(?:import|from)\s+(?:cryptography|Crypto|Cryptodome|nacl|hashlib|hmac|ssl|OpenSSL|paramiko)\b", src, re.M))
    an.visit(tree)
    meta = {"wrappers": {}, "imports": an.imports}
    for fn, lines in an.wrapper_funcs.items():
        meta["wrappers"][fn] = {"crypto_lines": lines, "in_file_references": an.refs.get(fn, 0)}
    for h in an.hits:
        fn = h.attrs.get("enclosing_function")
        if fn and fn in meta["wrappers"]:
            refs = meta["wrappers"][fn]["in_file_references"]
            h.attrs["wrapper_in_file_refs"] = refs
            if refs == 0 and not fn.startswith("_"):
                h.limitations.append(f"enclosing function {fn}() is not referenced in this file (may be an exported entry point or dead code)")
            elif refs == 0:
                h.limitations.append(f"enclosing private function {fn}() has no references in this file: possibly dead code")
    return an.hits, meta
