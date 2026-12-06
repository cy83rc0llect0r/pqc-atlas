"""Binary analysis without source: ELF / PE / Mach-O headers, dynamic dependencies, imported symbols,
embedded version strings, algorithm constants (static linking) and JAR contents.

What each evidence type means (kept explicit in the findings):
  * dynamic dependency / imported crypto symbol  -> the binary links/calls the library API  (confirmed_observed; usage 'used_in_code')
  * version string or PQC algorithm strings inside a library binary -> build capability     (confirmed_observed for presence)
  * algorithm constants / crate paths in an executable -> statically linked or bundled code  (heuristic)
No disassembly is performed: whether a linked function is *executed* is unknown.
"""
from __future__ import annotations

import hashlib
import mmap
import os
import re
import struct
import zipfile
from pathlib import Path

from .. import kb
from ..model import Asset, Observation, make_asset
from .base import Ctx, WalkStats, read_head, walk_files
from .source_lex import CONSTANT_SIGNATURES

CRYPTO_LIB_RE = re.compile(r"(libssl|libcrypto|libgnutls|libnss3|libnspr|libwolfssl|libmbed(?:crypto|tls|x509)|libgcrypt|libsodium|liboqs|libbotan|libcurl|libssh2?|"
                           r"libsasl|libkrb5|libgssapi|libgpg-error|libcryptsetup|libp11|libpkcs11|bcrypt\.dll|ncrypt\.dll|crypt32\.dll|libeay32|ssleay32|"
                           r"libcrypto-\d|libssl-\d|oqsprovider|libjvm|Security\.framework|CommonCrypto|libcorecrypto|CryptoKit|libgnutls-openssl|libhogweed|libnettle)", re.I)
SYMBOL_RE = re.compile(rb"\b(RSA_[a-z_0-9]+|DSA_[a-z_0-9]+|DH_[a-z_0-9]+|ECDSA_[a-z_0-9]+|ECDH_[a-z_0-9]+|EC_KEY_[a-z_0-9]+|EVP_[A-Za-z_0-9]+|SSL_CTX_[a-z0-9_]+|"
                       rb"SSL_[a-z_0-9]+|MD5_[A-Za-z]+|SHA1_[A-Za-z]+|SHA256_[A-Za-z]+|OQS_[A-Za-z_0-9]+|gnutls_[a-z_0-9]+|gcry_[a-z_0-9]+|wc_[A-Za-z0-9_]+|mbedtls_[a-z0-9_]+|"
                       rb"crypto_[a-z0-9_]+|PK11_[A-Za-z]+|NSS_[A-Za-z]+|CCCrypt|SecKey[A-Za-z]+|BCrypt[A-Za-z]+|NCrypt[A-Za-z]+)")
PQ_STRINGS = [(rb"X25519MLKEM768", "X25519MLKEM768"), (rb"SecP256r1MLKEM768", "SecP256r1MLKEM768"), (rb"ML-KEM-768", "ML-KEM-768"), (rb"ML-KEM-1024", "ML-KEM-1024"),
              (rb"ML-DSA-65", "ML-DSA-65"), (rb"ML-DSA-87", "ML-DSA-87"), (rb"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"), (rb"X25519Kyber768Draft00", "X25519Kyber768Draft00"),
              (rb"mlkem768x25519-sha256", "mlkem768x25519-sha256"), (rb"sntrup761x25519-sha512", "sntrup761x25519-sha512"), (rb"kyber768|Kyber768", "Kyber-prestandard"),
              (rb"crypto/mlkem", "ML-KEM-768")]
VERSION_RES = [("openssl", re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)[ \x00]")), ("libressl", re.compile(rb"LibreSSL (\d+\.\d+\.\d+)")),
               ("gnutls", re.compile(rb"GnuTLS[ /](\d+\.\d+\.\d+)")), ("wolfssl", re.compile(rb"wolfSSL[ /](\d+\.\d+\.\d+)")),
               ("mbedtls", re.compile(rb"(?:mbed TLS|Mbed TLS) (\d+\.\d+\.\d+)")), ("libgcrypt", re.compile(rb"Libgcrypt (\d+\.\d+\.\d+)")),
               ("openssh", re.compile(rb"OpenSSH_(\d+\.\d+)")), ("liboqs", re.compile(rb"liboqs (\d+\.\d+\.\d+)")), ("libsodium", re.compile(rb"libsodium (\d+\.\d+\.\d+)")),
               ("go-stdlib", re.compile(rb"go(1\.\d+(?:\.\d+)?)[\x00 ]"))]
RUST_CRATE_RE = re.compile(rb"registry/src/[^/]+/([A-Za-z0-9_\-]+)-(\d+\.\d+\.\d+)")


def sniff(head: bytes) -> str | None:
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe"):
        return "macho"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    return None


def elf_needed(data: bytes) -> tuple[list[str], dict]:
    info: dict = {}
    if len(data) < 64:
        return [], info
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return [], info
    e = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    info["class"] = 64 if is64 else 32
    info["machine"] = struct.unpack(e + "H", data[18:20])[0]
    if is64:
        phoff, = struct.unpack(e + "Q", data[32:40])
        phentsize, phnum = struct.unpack(e + "HH", data[54:58])
    else:
        phoff, = struct.unpack(e + "I", data[28:32])
        phentsize, phnum = struct.unpack(e + "HH", data[42:46])
    loads, dyn = [], None
    for i in range(min(phnum, 128)):
        o = phoff + i * phentsize
        if o + phentsize > len(data):
            break
        if is64:
            p_type, _, p_off, p_vaddr, _, p_filesz, _, _ = struct.unpack(e + "IIQQQQQQ", data[o:o + 56])
        else:
            p_type, p_off, p_vaddr, _, p_filesz, _, _, _ = struct.unpack(e + "IIIIIIII", data[o:o + 32])
        if p_type == 1:
            loads.append((p_vaddr, p_off, p_filesz))
        elif p_type == 2:
            dyn = (p_off, p_filesz)
    info["has_dynamic"] = dyn is not None
    if not dyn:
        return [], info
    needed, strtab = [], None
    off, size = dyn
    step = 16 if is64 else 8
    for o in range(off, min(off + size, len(data)), step):
        tag, val = struct.unpack(e + ("qQ" if is64 else "iI"), data[o:o + step])
        if tag == 0:
            break
        if tag == 1:
            needed.append(val)
        elif tag == 5:
            strtab = val
    names = []
    if strtab is not None:
        so = next((po + (strtab - pv) for pv, po, fs in loads if pv <= strtab < pv + fs), None)
        if so is not None:
            for n in needed:
                s = data[so + n:so + n + 256].split(b"\x00")[0]
                names.append(s.decode("ascii", "replace"))
    return names, info


def pe_imports(data: bytes) -> list[str]:
    try:
        pe = struct.unpack("<I", data[0x3C:0x40])[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return []
        nsec = struct.unpack("<H", data[pe + 6:pe + 8])[0]
        optsz = struct.unpack("<H", data[pe + 20:pe + 22])[0]
        opt = pe + 24
        magic = struct.unpack("<H", data[opt:opt + 2])[0]
        dd = opt + (112 if magic == 0x20B else 96)
        imp_rva = struct.unpack("<I", data[dd + 8:dd + 12])[0]
        secs = []
        so = opt + optsz
        for i in range(min(nsec, 96)):
            s = data[so + i * 40:so + i * 40 + 40]
            vsz, va, rsz, rptr = struct.unpack("<IIII", s[8:24])
            secs.append((va, max(vsz, rsz), rptr))

        def rva2off(r):
            return next((p + (r - va) for va, sz, p in secs if va <= r < va + sz), None)
        o = rva2off(imp_rva)
        out = []
        while o is not None and o + 20 <= len(data) and len(out) < 512:
            name_rva = struct.unpack("<I", data[o + 12:o + 16])[0]
            if name_rva == 0:
                break
            no = rva2off(name_rva)
            if no is None:
                break
            out.append(data[no:no + 128].split(b"\0")[0].decode("ascii", "replace"))
            o += 20
        return out
    except (struct.error, IndexError):
        return []


def macho_libs(data: bytes) -> list[str]:
    try:
        magic = data[:4]
        if magic == b"\xca\xfe\xba\xbe":
            off = struct.unpack(">I", data[16:20])[0]
            data = data[off:]
            magic = data[:4]
        le = magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe")
        e = "<" if le else ">"
        is64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
        hdr = 32 if is64 else 28
        ncmds = struct.unpack(e + "I", data[16:20])[0]
        o = hdr
        out = []
        for _ in range(min(ncmds, 512)):
            cmd, size = struct.unpack(e + "II", data[o:o + 8])
            if cmd in (0xC, 0x8000001C, 0x18, 0x8000001F):
                nameoff = struct.unpack(e + "I", data[o + 8:o + 12])[0]
                out.append(data[o + nameoff:o + size].split(b"\0")[0].decode("ascii", "replace"))
            o += size
        return out
    except (struct.error, IndexError):
        return []


def lib_key(name: str) -> str | None:
    n = name.lower()
    for pat, key in (("libssl", "openssl"), ("libcrypto", "openssl"), ("libeay32", "openssl"), ("ssleay32", "openssl"), ("oqsprovider", "oqs-provider"), ("liboqs", "liboqs"),
                     ("libgnutls", "gnutls"), ("libnss3", "nss"), ("libwolfssl", "wolfssl"), ("libmbed", "mbedtls"), ("libgcrypt", "libgcrypt"),
                     ("libsodium", "libsodium"), ("libbotan", "botan"), ("libssh", "openssh"), ("libjvm", "jdk")):
        if pat in n:
            return key
    return None


def scan_strings(data: bytes) -> dict:
    out: dict = {"versions": {}, "pq": [], "constants": [], "crates": {}, "symbols": set()}
    for key, rx in VERSION_RES:
        m = rx.search(data)
        if m:
            out["versions"][key] = m.group(1).decode()
    for rx, name in PQ_STRINGS:
        if re.search(rx, data):
            out["pq"].append(name)
    if b"expand 32-byte k" in data:
        out["constants"].append(("ChaCha20-Poly1305", "ChaCha20 constant"))
    for m in RUST_CRATE_RE.finditer(data):
        out["crates"][m.group(1).decode()] = m.group(2).decode()
    for m in SYMBOL_RE.finditer(data[: min(len(data), 8_000_000)]):
        if len(out["symbols"]) < 4000:
            out["symbols"].add(m.group(1).decode())
    return out


def binary_constants(data: bytes) -> list[tuple[str, str]]:
    found = []
    sigs = [("AES", bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B]), "AES S-box (forward)"),
            ("SHA-256", struct.pack("<II", 0x428A2F98, 0x71374491), "SHA-256 round constants (LE)"), ("SHA-256", struct.pack(">II", 0x428A2F98, 0x71374491), "SHA-256 round constants (BE)"),
            ("MD5", struct.pack("<II", 0xD76AA478, 0xE8C7B756), "MD5 table"), ("SHA-1", struct.pack("<I", 0x5A827999) + struct.pack("<I", 0x6ED9EBA1), "SHA-1 constants"),
            ("SHA-512", struct.pack(">Q", 0x428A2F98D728AE22), "SHA-512 constants"), ("Blowfish", struct.pack(">I", 0x243F6A88) + struct.pack(">I", 0x85A308D3), "Blowfish P-array")]
    for algo, pat, desc in sigs:
        if pat in data:
            found.append((algo, desc))
    return found


SYM_CLASSIFY = [
    (re.compile(r"^(RSA_generate_key|RSA_generate_key_ex|EVP_RSA_gen|RSA_new|RSA_public_encrypt|RSA_private_decrypt|RSA_sign|RSA_verify)"), "RSA", "key_material", ""),
    (re.compile(r"^(EC_KEY_|ECDSA_|ECDH_|EC_GROUP_new_by_curve_name|EVP_EC_gen)"), "EC-KEYTYPE", "key_material", ""),
    (re.compile(r"^(DH_|DSA_)"), "DH", "key_establishment", "key_establishment"),
    (re.compile(r"^(MD5_|EVP_md5)"), "MD5", "hash", "hash"), (re.compile(r"^(SHA1_|EVP_sha1)"), "SHA-1", "hash", "hash"),
    (re.compile(r"^(EVP_rc4|RC4_)"), "RC4", "symmetric", "encryption"), (re.compile(r"^(EVP_des_|DES_)"), "DES", "symmetric", "encryption"),
    (re.compile(r"^(OQS_KEM_new|OQS_SIG_new)"), "PQC-UNSPECIFIED", "key_establishment", "key_establishment"),
    (re.compile(r"^SSL_CTX_set1_groups"), "HYBRID-UNSPECIFIED", "key_establishment", "key_establishment"),
]


def scan_binary(ctx: Ctx, host: Asset, path: Path, rel: str, method: str = "host.binaries") -> bool:
    head = read_head(path, 64)
    if not head:
        return False
    fmt = sniff(head)
    if fmt is None:
        return False
    if fmt == "zip":
        return scan_jar(ctx, host, path, rel, method)
    try:
        size = path.stat().st_size
        if size > 120_000_000:
            ctx.note(f"binary too large to analyse: {rel}")
            return False
        with open(path, "rb") as fh:
            data = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) if size else b""
            raw = bytes(data[:min(size, 64_000_000)]) if size else b""
            if size:
                data.close()
    except (OSError, ValueError):
        return False
    deps: list[str] = []
    info: dict = {}
    if fmt == "elf":
        deps, info = elf_needed(raw)
    elif fmt == "pe":
        deps = pe_imports(raw)
    elif fmt == "macho":
        deps = macho_libs(raw)
    crypto_deps = [d for d in deps if CRYPTO_LIB_RE.search(d)]
    strs = scan_strings(raw)
    consts = binary_constants(raw)
    name = path.name
    is_library = bool(re.match(r"lib.*\.so|.*\.dll$|.*\.dylib$|.*\.so\.", name, re.I))
    own_key = lib_key(name)
    relevant = bool(crypto_deps or consts or strs["crates"] and any(c in kb.D.LIBRARIES or kb.library_lookup(c) for c in strs["crates"]) or (own_key and is_library)
                    or any(s.startswith(("EVP_", "SSL_", "OQS_")) for s in strs["symbols"]))
    if not relevant:
        return True
    bin_asset = ctx.add_asset(make_asset("binary", rel, host.id, path=rel, format=fmt, size=size, **{"sha256": hashlib.sha256(raw).hexdigest()[:32]}), method)
    # 1) library presence/version/capability for crypto libraries *themselves*
    if own_key and is_library:
        ver = strs["versions"].get(own_key) or (strs["versions"].get("openssl") if own_key == "openssl" else None)
        cap, note = kb.library_pqc_capability(own_key, ver)
        build_pq = strs["pq"]
        if build_pq and cap in ("not_capable", "unknown") and own_key not in ("libressl",):
            cap, note = "capable", note + f" | PQC algorithm identifiers present in the library binary: {', '.join(build_pq[:6])}"
        elif not build_pq and cap == "capable" and own_key in ("openssl", "wolfssl", "gnutls", "nss"):
            cap, note = "unknown", note + " | version suggests PQC but no PQC algorithm identifiers found in this build (may be compiled out)"
        ctx.emit(Observation(asset_id=bin_asset.id, category="library", algorithm=own_key, method=method, evidence_kind="confirmed_observed", location=rel,
                             usage_state="supported_not_enabled" if cap == "capable" else "declared_only", api=f"library:{rel}",
                             title=f"Crypto library {own_key} {ver or '(version not found)'} at {rel}",
                             attrs={"pqc_capability": cap, "pqc_note": note, "version": ver, "build_pq_identifiers": build_pq[:10], "format": fmt,
                                    "third_party_controlled": True, "vendor": own_key},
                             limitations=["capability only: no evidence the PQC algorithms are enabled or negotiated by any application"]))
    # 2) what the executable links / calls
    for d in crypto_deps:
        k = lib_key(d)
        if not k:
            continue
        ctx.emit(Observation(asset_id=bin_asset.id, category="library", algorithm=k, method=method, evidence_kind="confirmed_observed", location=rel,
                             usage_state="used_in_code", api=f"needed:{d}", title=f"{name} dynamically depends on {d}",
                             attrs={"pqc_capability": "unknown", "pqc_note": "linked library; capability depends on the installed version (see library finding)", "linked_as": d,
                                    "vendor": k, "third_party_controlled": True},
                             limitations=["DT_NEEDED/import table proves linkage, not that crypto functions are executed or which algorithms are used"]))
    seen_api = set()
    for sym in sorted(strs["symbols"]):
        for rx, algo, cat, role in SYM_CLASSIFY:
            if rx.search(sym) and (algo, cat) not in seen_api:
                seen_api.add((algo, cat))
                ctx.emit(Observation(asset_id=bin_asset.id, category=cat, algorithm=algo, method=method, evidence_kind="confirmed_observed" if fmt != "zip" else "heuristic",
                                     location=rel, usage_state="used_in_code", role=role, api=f"symbol:{sym}", title=f"{name} references {sym}",
                                     params={}, attrs={"reachability": "unknown"},
                                     limitations=["symbol/string present in the binary; whether it is called at runtime is not determined (no disassembly)"]))
    # 3) statically bundled implementations
    for algo, desc in consts:
        ctx.emit(Observation(asset_id=bin_asset.id, category="custom_crypto", algorithm=algo, method=method, evidence_kind="heuristic", location=rel,
                             usage_state="declared_only", api=f"constants:{desc}", title=f"{name} contains {desc}: statically linked or bundled {algo} implementation",
                             attrs={"custom_implementation": True},
                             limitations=["algorithm constants found in the binary; origin (library vs custom) and use are unknown"]))
    for crate, ver in strs["crates"].items():
        hit = kb.library_lookup(crate)
        if hit:
            cap, note = kb.library_pqc_capability(crate, ver)
            ctx.emit(Observation(asset_id=bin_asset.id, category="library", algorithm=hit[0], method=method, evidence_kind="confirmed_observed", location=rel,
                                 usage_state="supported_not_enabled" if cap == "capable" else "declared_only", api=f"crate:{crate}", title=f"Rust crate {crate} {ver} statically linked into {name}",
                                 attrs={"pqc_capability": cap, "pqc_note": note, "version": ver, "ecosystem": "cargo", "third_party_controlled": True, "vendor": crate},
                                 limitations=["crate path embedded in panic/debug strings; confirms inclusion in the build"]))
    gv = strs["versions"].get("go-stdlib")
    if gv and (b"Go buildinf:" in raw or b"runtime.main" in raw):
        cap, note = kb.library_pqc_capability("go-stdlib", gv)
        ctx.emit(Observation(asset_id=bin_asset.id, category="library", algorithm="go-stdlib", method=method, evidence_kind="confirmed_observed", location=rel,
                             usage_state="supported_not_enabled" if cap == "capable" else "declared_only", api="go.buildinfo", title=f"Go {gv} binary ({name}): crypto/tls statically compiled in",
                             attrs={"pqc_capability": cap, "pqc_note": note, "version": gv, "third_party_controlled": False, "vendor": "golang"},
                             limitations=["Go toolchain version from embedded build info; GODEBUG or tls.Config may disable hybrid groups (tlsmlkem=0)"]))
    return True


def scan_jar(ctx: Ctx, host: Asset, path: Path, rel: str, method: str) -> bool:
    if not path.name.lower().endswith((".jar", ".war", ".ear", ".zip", ".aar")):
        return False
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            hit = any(n.startswith("org/bouncycastle/") for n in names)
            props = [n for n in names if n.endswith("pom.properties") and "META-INF/maven/" in n]
            found: list[tuple[str, str | None]] = []
            for n in props[:400]:
                t = z.read(n)[:2000].decode("utf-8", "replace")
                a = re.search(r"artifactId=(.+)", t)
                v = re.search(r"version=(.+)", t)
                if a and kb.library_lookup(a.group(1).strip()):
                    found.append((a.group(1).strip(), v.group(1).strip() if v else None))
            if hit and not any(a.startswith(("bcprov", "bouncycastle")) for a, _ in found):
                mf = z.read("META-INF/MANIFEST.MF").decode("utf-8", "replace") if "META-INF/MANIFEST.MF" in names else ""
                v = re.search(r"Bundle-Version:\s*([\d.]+)", mf)
                found.append(("bcprov", v.group(1) if v else None))
            if not found:
                return True
            bin_asset = ctx.add_asset(make_asset("binary", rel, host.id, path=rel, format="jar"), method)
            for a, v in found:
                cap, note = kb.library_pqc_capability(a, v)
                ctx.emit(Observation(asset_id=bin_asset.id, category="library", algorithm=kb.library_lookup(a)[0], method=method, evidence_kind="confirmed_observed", location=rel,
                                     usage_state="supported_not_enabled" if cap == "capable" else "declared_only", api=f"jar:{a}", title=f"{a} {v or ''} bundled in {path.name}",
                                     attrs={"pqc_capability": cap, "pqc_note": note, "version": v, "ecosystem": "maven", "third_party_controlled": True, "vendor": a},
                                     limitations=["bundled library (incl. shaded copies): presence is not use"]))
    except (zipfile.BadZipFile, KeyError, OSError):
        return False
    return True
