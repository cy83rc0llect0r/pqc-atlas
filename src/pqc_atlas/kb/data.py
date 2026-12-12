"""Versioned cryptographic knowledge base (data only).

Every statement here is a *classification fact* used by the deterministic risk
engine. The scanner never infers standardisation status from similar names:
only entries listed here with an explicit ``std_status`` are treated as such.

Update procedure: edit this file, bump ``KB_VERSION``, run ``pqc-atlas kb export``
and the KB unit tests (they enforce internal consistency).
"""
from __future__ import annotations

KB_VERSION = "2026.12.0"
KB_REVIEWED = "2026-12-06"

REFERENCES = {
    "FIPS203": "NIST FIPS 203 (Aug 2024): Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)",
    "FIPS204": "NIST FIPS 204 (Aug 2024): Module-Lattice-Based Digital Signature Standard (ML-DSA)",
    "FIPS205": "NIST FIPS 205 (Aug 2024): Stateless Hash-Based Digital Signature Standard (SLH-DSA)",
    "SP800-208": "NIST SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes (LMS, XMSS)",
    "NISTIR8547": "NIST IR 8547 (initial public draft, Nov 2024): Transition to Post-Quantum Cryptography Standards",
    "SP800-131A": "NIST SP 800-131A Rev.2: Transitioning the Use of Cryptographic Algorithms and Key Lengths",
    "IETF-TLS-HYBRID": "draft-ietf-tls-ecdhe-mlkem / draft-ietf-tls-hybrid-design (IETF drafts; codepoints per IANA TLS Supported Groups registry)",
    "IETF-TLS-MLKEM": "draft-ietf-tls-mlkem (pure ML-KEM in TLS; IETF draft)",
    "OPENSSH-PQ": "OpenSSH release notes: 9.0 sntrup761x25519-sha512 default; 9.9 mlkem768x25519-sha256 added; 10.0 mlkem768x25519-sha256 default",
    "RFC8446": "RFC 8446: TLS 1.3",
    "RFC5280": "RFC 5280: X.509 PKI certificate profile",
    "RFC9180": "RFC 9180: HPKE",
    "NIST-HQC": "NIST selected HQC (Mar 2025) as an additional KEM; a draft standard was announced, not final as of KB review",
    "CNSA2": "NSA CNSA 2.0 advisory (ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512)",
}

# Fields: purpose, kind, quantum (shor|grover|none_known|n/a), classical (acceptable|legacy|deprecated|broken),
#         std (name,status), pqc (bool), hybrid (bool), qlevel (NIST PQ security category or None)
ALGORITHMS: dict[str, dict] = {}


def _a(id_, family, purpose, kind, quantum, classical, std_name="", std_status="none", pqc=False,
       hybrid=False, qlevel=None, notes="", refs=(), migration="", maturity="mature", label=""):
    ALGORITHMS[id_] = dict(
        id=id_, family=family, purpose=purpose, kind=kind, quantum=quantum, classical=classical,
        std_name=std_name, std_status=std_status, pqc=pqc, hybrid=hybrid, nist_pq_category=qlevel,
        notes=notes, refs=list(refs), migration=migration, maturity=maturity, label=label,
    )


# ---- classical public-key (Shor-vulnerable) ------------------------------------
_a("RSA", "RSA", "key_establishment|signature|encryption", "asymmetric", "shor", "acceptable",
   "FIPS 186-5 / SP 800-56B", "standardized", notes="Broken by Shor's algorithm on a sufficiently capable quantum computer. Classical strength depends on modulus size (>=2048 acceptable today).",
   refs=["SP800-131A", "NISTIR8547"], migration="Signatures -> ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); key transport/encryption -> ML-KEM (FIPS 203) based KEM/HPKE.")
_a("ECDSA", "EC", "signature", "asymmetric", "shor", "acceptable", "FIPS 186-5", "standardized",
   notes="Shor-vulnerable. Curves below 224 bits are classically weak.", refs=["NISTIR8547"], migration="ML-DSA (or SLH-DSA for conservative hash-based assurance); hybrid/composite during transition where supported.")
_a("ECDH", "EC", "key_establishment", "asymmetric", "shor", "acceptable", "SP 800-56A", "standardized",
   notes="Shor-vulnerable; traffic recorded today can be decrypted later (HNDL).", refs=["NISTIR8547"], migration="Hybrid X25519MLKEM768 / SecP256r1MLKEM768 (TLS), mlkem768x25519-sha256 (SSH), then ML-KEM.")
_a("X25519", "EC", "key_establishment", "asymmetric", "shor", "acceptable", "RFC 7748", "standardized",
   notes="Shor-vulnerable.", migration="Hybrid X25519MLKEM768 keeps X25519 as the classical component.")
_a("X448", "EC", "key_establishment", "asymmetric", "shor", "acceptable", "RFC 7748", "standardized", notes="Shor-vulnerable.", migration="ML-KEM-1024 based hybrid where available.")
_a("Ed25519", "EC", "signature", "asymmetric", "shor", "acceptable", "FIPS 186-5 / RFC 8032", "standardized", notes="Shor-vulnerable.", migration="ML-DSA / SLH-DSA.")
_a("Ed448", "EC", "signature", "asymmetric", "shor", "acceptable", "FIPS 186-5 / RFC 8032", "standardized", notes="Shor-vulnerable.", migration="ML-DSA-87 / SLH-DSA.")
_a("DH", "FFDH", "key_establishment", "asymmetric", "shor", "acceptable", "SP 800-56A", "standardized",
   notes="Finite-field Diffie-Hellman; Shor-vulnerable. Groups < 2048 bits (and non-RFC7919 custom groups) are classically weak.", migration="Hybrid ML-KEM key establishment.")
_a("DSA", "DSA", "signature", "asymmetric", "shor", "deprecated", "FIPS 186-4 (removed from 186-5 for generation)", "deprecated",
   notes="Deprecated; Shor-vulnerable.", migration="ML-DSA / ECDSA transitional / SLH-DSA.")
_a("ElGamal", "DLP", "encryption", "asymmetric", "shor", "legacy", notes="Shor-vulnerable legacy public-key encryption.", migration="ML-KEM based HPKE.")
_a("ECIES", "EC", "encryption", "asymmetric", "shor", "acceptable", notes="EC-based hybrid public-key encryption; Shor-vulnerable.", migration="HPKE with ML-KEM or X-Wing hybrid KEM.")
_a("EC-KEYTYPE", "EC", "key_establishment|signature", "asymmetric", "shor", "acceptable", notes="Elliptic-curve key of undetermined use (ECDSA/ECDH); Shor-vulnerable.", migration="See ECDSA / ECDH.")

# ---- NIST-standardised PQC --------------------------------------------------
for n, lvl, ref in (("512", 1, "FIPS203"), ("768", 3, "FIPS203"), ("1024", 5, "FIPS203")):
    _a(f"ML-KEM-{n}", "ML-KEM", "key_establishment", "asymmetric", "none_known", "acceptable",
       "FIPS 203", "standardized", pqc=True, qlevel=lvl, refs=[ref, "CNSA2"] if n == "1024" else [ref],
       notes="Lattice-based KEM (Module-LWE). No known practical quantum attack; implementation maturity/side-channel hardening varies by library.")
for n, lvl in (("44", 2), ("65", 3), ("87", 5)):
    _a(f"ML-DSA-{n}", "ML-DSA", "signature", "asymmetric", "none_known", "acceptable",
       "FIPS 204", "standardized", pqc=True, qlevel=lvl, refs=["FIPS204"] + (["CNSA2"] if n == "87" else []),
       notes="Lattice-based signature. Large keys/signatures: check certificate, protocol-record and HSM size limits.")
for ps in ("SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
           "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"):
    bits = int(ps.split("-")[1][:3])
    _a(f"SLH-DSA-{ps}", "SLH-DSA", "signature", "asymmetric", "none_known", "acceptable",
       "FIPS 205", "standardized", pqc=True, qlevel={128: 1, 192: 3, 256: 5}[bits], refs=["FIPS205"],
       notes="Stateless hash-based signature; security relies only on hash function properties. Signatures are large and slow ('s' = small, 'f' = fast variants).")
_a("LMS", "HBS", "signature", "asymmetric", "none_known", "acceptable", "SP 800-208", "standardized", pqc=True,
   notes="Stateful hash-based signature: state management is operationally critical (reuse breaks security). Suitable mainly for firmware/code signing.", refs=["SP800-208", "CNSA2"])
_a("XMSS", "HBS", "signature", "asymmetric", "none_known", "acceptable", "SP 800-208", "standardized", pqc=True,
   notes="Stateful hash-based signature; same state-management caveat as LMS.", refs=["SP800-208"])

# ---- non-NIST-final / pre-standard / experimental PQC ------------------------------
_a("Kyber-prestandard", "ML-KEM", "key_establishment", "asymmetric", "none_known", "acceptable", "none (pre-standard Round-3 Kyber)", "experimental", pqc=True,
   notes="Pre-standard CRYSTALS-Kyber (round 3 / draft codepoints). NOT interoperable with FIPS 203 ML-KEM; must be replaced.", maturity="experimental",
   migration="Replace with FIPS 203 ML-KEM (final) based groups.")
_a("Dilithium-prestandard", "ML-DSA", "signature", "asymmetric", "none_known", "acceptable", "none (pre-standard Round-3 Dilithium)", "experimental", pqc=True,
   notes="Pre-standard Dilithium; NOT interoperable with FIPS 204 ML-DSA.", maturity="experimental", migration="Replace with FIPS 204 ML-DSA.")
_a("SPHINCS+-prestandard", "SLH-DSA", "signature", "asymmetric", "none_known", "acceptable", "none (pre-standard SPHINCS+)", "experimental", pqc=True,
   notes="Pre-standard SPHINCS+; NOT interoperable with FIPS 205.", maturity="experimental", migration="Replace with FIPS 205 SLH-DSA.")
_a("sntrup761", "NTRU-Prime", "key_establishment", "asymmetric", "none_known", "acceptable", "none (not a NIST standard)", "non_nist",
   pqc=True, notes="NTRU Prime KEM. Deployed in OpenSSH since 9.0 as sntrup761x25519-sha512; not a NIST FIPS standard.", maturity="deployed_non_nist",
   migration="Prefer mlkem768x25519-sha256 (OpenSSH >= 9.9) for NIST-aligned deployments.")
_a("FrodoKEM", "FrodoKEM", "key_establishment", "asymmetric", "none_known", "acceptable", "none (ISO track / not NIST FIPS)", "non_nist", pqc=True, maturity="experimental",
   notes="Conservative lattice KEM; not a NIST FIPS standard.")
_a("Classic-McEliece", "McEliece", "key_establishment", "asymmetric", "none_known", "acceptable", "none (not a NIST FIPS yet)", "non_nist", pqc=True, maturity="experimental",
   notes="Code-based KEM; very large public keys.")
_a("HQC", "HQC", "key_establishment", "asymmetric", "none_known", "acceptable", "none (NIST selected; draft pending)", "draft", pqc=True, maturity="experimental",
   notes="Selected by NIST in 2025 as a backup KEM; no final FIPS at KB review.", refs=["NIST-HQC"])
_a("Falcon", "Falcon", "signature", "asymmetric", "none_known", "acceptable", "none (FN-DSA draft pending)", "draft", pqc=True, maturity="experimental",
   notes="Selected by NIST; FN-DSA (FIPS 206) was not final at KB review.")
_a("PQC-UNSPECIFIED", "PQC", "key_establishment|signature", "asymmetric", "none_known", "acceptable", "unknown", "unknown", pqc=True, maturity="unknown",
   notes="A post-quantum algorithm name was seen but its exact variant/parameter set could not be determined. Not counted as standardized.")

# ---- hybrids -----------------------------------------------------------------------
_a("X25519MLKEM768", "Hybrid-KEM", "key_establishment", "hybrid", "none_known", "acceptable", "IETF draft (draft-ietf-tls-ecdhe-mlkem); components FIPS 203 + RFC 7748", "draft",
   pqc=True, hybrid=True, qlevel=3, refs=["IETF-TLS-HYBRID", "FIPS203"], maturity="widely_deployed",
   notes="TLS 1.3 hybrid group 0x11EC. Protects key establishment against HNDL if both client and server use it. Does NOT make certificates/authentication post-quantum.")
_a("SecP256r1MLKEM768", "Hybrid-KEM", "key_establishment", "hybrid", "none_known", "acceptable", "IETF draft", "draft", pqc=True, hybrid=True, qlevel=3,
   refs=["IETF-TLS-HYBRID", "FIPS203"], maturity="deployed", notes="TLS 1.3 hybrid group 0x11EB (P-256 + ML-KEM-768).")
_a("SecP384r1MLKEM1024", "Hybrid-KEM", "key_establishment", "hybrid", "none_known", "acceptable", "IETF draft", "draft", pqc=True, hybrid=True, qlevel=5,
   refs=["IETF-TLS-HYBRID", "FIPS203", "CNSA2"], maturity="deployed", notes="TLS 1.3 hybrid group 0x11ED (P-384 + ML-KEM-1024).")
_a("X25519Kyber768Draft00", "Hybrid-KEM", "key_establishment", "hybrid", "none_known", "acceptable", "none (pre-standard draft codepoint 0x6399)", "experimental",
   pqc=True, hybrid=True, maturity="deprecated_experimental",
   notes="Pre-standard Kyber draft hybrid; superseded by X25519MLKEM768. Not interoperable with FIPS 203.", migration="Migrate to X25519MLKEM768 (0x11EC).")
_a("SecP256r1Kyber768Draft00", "Hybrid-KEM", "key_establishment", "hybrid", "none_known", "acceptable", "none (pre-standard draft codepoint 0x639A)", "experimental",
   pqc=True, hybrid=True, maturity="deprecated_experimental", notes="Pre-standard Kyber draft hybrid.", migration="Migrate to SecP256r1MLKEM768 (0x11EB).")
_a("mlkem768x25519-sha256", "Hybrid-KEM", "key_establishment", "hybrid", "none_known", "acceptable", "OpenSSH (ML-KEM per FIPS 203 + X25519)", "implementation_defined",
   pqc=True, hybrid=True, qlevel=3, refs=["OPENSSH-PQ", "FIPS203"], maturity="deployed", notes="SSH hybrid key exchange (OpenSSH >= 9.9).")
_a("sntrup761x25519-sha512", "Hybrid-KEM", "key_establishment", "hybrid", "none_known", "acceptable", "OpenSSH (NTRU Prime + X25519); not NIST", "non_nist",
   pqc=True, hybrid=True, refs=["OPENSSH-PQ"], maturity="deployed_non_nist", notes="SSH hybrid KEX (OpenSSH >= 9.0 default, until mlkem768x25519 became default in 10.0).",
   migration="Prefer mlkem768x25519-sha256.")
_a("HYBRID-UNSPECIFIED", "Hybrid-KEM", "key_establishment", "hybrid", "none_known", "acceptable", "unknown", "unknown", pqc=True, hybrid=True, maturity="unknown",
   notes="A hybrid/PQ key-exchange name was seen but could not be classified.")

# ---- symmetric --------------------------------------------------------------------
_a("AES", "AES", "encryption", "symmetric", "grover", "acceptable", "FIPS 197", "standardized",
   notes="Quantum: Grover's algorithm reduces effective key strength roughly by half (AES-128 -> ~64-bit idealised search; AES-256 retains wide margin). AES-128 is still NIST category 1; AES-256 recommended for long-lived data (CNSA 2.0). Not 'PQC' and not a replacement target.", refs=["CNSA2"])
_a("ChaCha20-Poly1305", "ChaCha", "encryption", "symmetric", "grover", "acceptable", "RFC 8439", "standardized", notes="256-bit key; adequate Grover margin.")
_a("3DES", "DES", "encryption", "symmetric", "grover", "deprecated", "SP 800-131A (disallowed for encryption after 2023)", "deprecated", notes="64-bit block (Sweet32); deprecated for classical reasons independent of quantum.", migration="Disable 3DES cipher suites; prefer AES-GCM suites.")
_a("DES", "DES", "encryption", "symmetric", "grover", "broken", "withdrawn", "withdrawn", notes="56-bit key; classically broken.", migration="AES-256-GCM.")
_a("RC4", "RC4", "encryption", "symmetric", "grover", "broken", "prohibited (RFC 7465)", "prohibited", notes="Classically broken.", migration="AES-GCM / ChaCha20-Poly1305.")
_a("RC2", "RC2", "encryption", "symmetric", "grover", "broken", "none", "withdrawn", notes="Weak legacy cipher.", migration="AES-256-GCM.")
_a("Blowfish", "Blowfish", "encryption", "symmetric", "grover", "legacy", "none", "none", notes="64-bit block; legacy.", migration="AES-256-GCM.")
_a("CAST5", "CAST", "encryption", "symmetric", "grover", "legacy", "none", "none", notes="64-bit block; legacy.", migration="AES-256-GCM.")
_a("Camellia", "Camellia", "encryption", "symmetric", "grover", "acceptable", "ISO/IEC 18033-3", "standardized", notes="Grover considerations as AES.")
_a("ARIA", "ARIA", "encryption", "symmetric", "grover", "acceptable", "KS X 1213", "standardized")
_a("SEED", "SEED", "encryption", "symmetric", "grover", "legacy", "KISA", "standardized", notes="128-bit block, 128-bit key; legacy regional cipher.")
_a("XSalsa20-Poly1305", "Salsa", "encryption", "symmetric", "grover", "acceptable", "NaCl secretbox (non-NIST)", "none", notes="256-bit key; Kubernetes 'secretbox' provider and NaCl.")
_a("NULL-CIPHER", "NULL", "encryption", "symmetric", "n/a", "broken",
   label="a NULL cipher suite (no encryption)",
   notes="No encryption.", migration="Enable authenticated encryption.")
_a("XOR-CUSTOM", "custom", "encryption", "symmetric", "n/a", "broken", notes="Home-grown / XOR 'encryption'.", migration="Replace with a vetted AEAD such as AES-256-GCM.")

# ---- hashes -----------------------------------------------------------------------
_a("MD2", "MD", "hash", "hash", "grover", "broken", notes="Broken.", migration="SHA-256 or stronger.")
_a("MD4", "MD", "hash", "hash", "grover", "broken", notes="Broken.", migration="SHA-256 or stronger.")
_a("MD5", "MD", "hash", "hash", "grover", "broken", notes="Collision-broken; unacceptable for signatures/certs.", migration="SHA-256 or stronger.")
_a("SHA-1", "SHA", "hash", "hash", "grover", "broken", "FIPS 180-4 (deprecated for signatures)", "deprecated", notes="Practical collisions; deprecated for signatures. HMAC-SHA1 and non-collision uses are weaker concern.", migration="SHA-256/SHA-384.")
_a("SHA-224", "SHA", "hash", "hash", "grover", "acceptable", "FIPS 180-4", "standardized")
_a("SHA-256", "SHA", "hash", "hash", "grover", "acceptable", "FIPS 180-4", "standardized", notes="No known practical quantum attack beyond Grover pre-image margin; adequate.")
_a("SHA-384", "SHA", "hash", "hash", "grover", "acceptable", "FIPS 180-4", "standardized", refs=["CNSA2"])
_a("SHA-512", "SHA", "hash", "hash", "grover", "acceptable", "FIPS 180-4", "standardized")
_a("SHA3", "SHA3", "hash", "hash", "grover", "acceptable", "FIPS 202", "standardized")
_a("BLAKE2", "BLAKE", "hash", "hash", "grover", "acceptable", "RFC 7693", "standardized")
_a("RIPEMD-160", "RIPEMD", "hash", "hash", "grover", "legacy", "ISO/IEC 10118-3", "standardized", notes="Legacy 160-bit hash.")

# ---- MAC / KDF / password hashing / RNG ----------------------------------------------
_a("HMAC", "HMAC", "mac", "mac", "grover", "acceptable", "FIPS 198-1", "standardized", notes="Security depends on underlying hash and key length.")
_a("CMAC", "CMAC", "mac", "mac", "grover", "acceptable", "SP 800-38B", "standardized")
_a("Poly1305", "Poly1305", "mac", "mac", "grover", "acceptable", "RFC 8439", "standardized")
_a("HKDF", "KDF", "kdf", "kdf", "grover", "acceptable", "RFC 5869 / SP 800-56C", "standardized")
_a("PBKDF2", "KDF", "password_hash", "kdf", "grover", "acceptable", "SP 800-132", "standardized", notes="Iteration count matters (classical).")
_a("scrypt", "KDF", "password_hash", "kdf", "grover", "acceptable", "RFC 7914", "standardized")
_a("bcrypt", "KDF", "password_hash", "kdf", "grover", "acceptable", "none", "none")
_a("Argon2", "KDF", "password_hash", "kdf", "grover", "acceptable", "RFC 9106", "standardized")
_a("CRYPT-LEGACY", "KDF", "password_hash", "kdf", "grover", "broken", notes="Legacy crypt(3)/unsalted hash password storage.", migration="Argon2id / scrypt / bcrypt / PBKDF2 with high iteration count.")
_a("RNG-WEAK", "RNG", "rng", "rng", "n/a", "broken", notes="Non-cryptographic RNG used in a security context.", migration="Use the OS CSPRNG (secrets, SecureRandom, crypto/rand).")

# ---- protocol versions (classical assessment only; quantum relevance lives in kex/signature findings) ----
for _pv, _cl in (("SSLv2", "broken"), ("SSLv3", "broken"), ("TLSv1.0", "deprecated"), ("TLSv1.1", "deprecated"),
                 ("TLSv1.2", "acceptable"), ("TLSv1.3", "acceptable")):
    _a(_pv, "TLS", "protocol", "protocol", "n/a", _cl, "RFC 8446 / RFC 8996" if _pv.startswith("TLS") else "prohibited (RFC 6176/7568)",
       "standardized" if _cl == "acceptable" else "deprecated", notes="Protocol version. Says nothing about key-exchange quantum safety.",
       migration=("Set the minimum TLS version to 1.2 (prefer 1.3); disable TLS 1.0 and TLS 1.1.") if _cl in ("broken", "deprecated") else "")

_a("TLS-VERIFY-DISABLED", "TLS", "protocol", "protocol", "n/a", "deprecated", "n/a", "none",
   notes="Certificate / hostname / token-signature verification disabled: authentication is not enforced.", migration="Enable verification; pin or trust the correct CA.")

_a("CERT-HOSTNAME-MISMATCH", "TLS", "protocol", "protocol", "n/a", "deprecated", "n/a", "none",
   label="a certificate that does not cover the requested hostname",
   notes="The presented leaf certificate does not cover the scanned hostname: a client that verifies names (every browser) fails the handshake. "
         "The endpoint is misconfigured, or the scan reached a default vhost or CDN edge, or the target is out of scope.",
   migration="Check DNS/CDN configuration and confirm the target is in scope; serve a certificate that covers the scanned hostname.")

_a("CERT-DEFAULT-FAKE", "TLS", "protocol", "protocol", "n/a", "deprecated", "n/a", "none",
   label="a default/self-signed placeholder certificate",
   notes="A self-signed or default placeholder certificate (for example an ingress controller's fake certificate) is served: "
         "clients get certificate errors and the endpoint's identity is not authenticated.",
   migration="Serve a proper TLS certificate or secret for this endpoint.")

_a("CERT-EXPIRED", "TLS", "protocol", "protocol", "n/a", "broken", "n/a", "none",
   label="an expired certificate",
   notes="The certificate's validity window ended before the scan date: every verifying client rejects the handshake, "
         "so the endpoint is effectively unavailable over verified TLS.",
   migration="Renew the certificate now and automate renewal before expiry.")
_a("CERT-NOT-YET-VALID", "TLS", "protocol", "protocol", "n/a", "broken", "n/a", "none",
   label="a certificate that is not yet valid",
   notes="The certificate's validity window starts after the scan date: every verifying client rejects the handshake "
         "until the start date (often a clock-skew or rollover mistake).",
   migration="Check the issuing host's clock and reissue with correct validity dates.")
_a("CERT-EXPIRING-SOON", "TLS", "protocol", "protocol", "n/a", "deprecated", "n/a", "none",
   label="a certificate expiring soon",
   notes="The certificate expires within the next 30 days: renewal is urgent (within 14 days it is High severity).",
   migration="Renew the certificate now and automate renewal before expiry.")
_a("CERT-UNTRUSTED-CHAIN", "TLS", "protocol", "protocol", "n/a", "deprecated", "n/a", "none",
   label="an untrusted or incomplete certificate chain",
   notes="The presented chain failed validation against the trust store (or the scope's ca_bundle): clients reject the "
         "handshake. The recorded verify_error states the exact reason (expired, not yet valid, unknown issuer, incomplete chain).",
   migration="Serve the full chain from a CA that relying parties trust; fix the stated verification error.")

_a("WEAK-CIPHER-POLICY", "TLS", "protocol", "protocol", "n/a", "acceptable", "n/a", "none",
   notes="A configuration setting that widens the accepted cipher suites/protocol versions to include weak ones (the exact set is device/firmware dependent).",
   migration="Enable the strict/strong-crypto profile and verify the resulting offered set with an authorised probe.")
_a("IKEV1-AGGRESSIVE-MODE", "IPSEC", "protocol", "protocol", "n/a", "acceptable", "n/a", "none",
   notes="IKEv1 aggressive mode exposes peer identity and PSK-derived hash material to passive/active attackers.", migration="Use IKEv2 or IKEv1 main mode with certificates or strong PSKs.")
_a("PLAINTEXT-TRANSPORT", "PLAINTEXT", "protocol", "protocol", "n/a", "deprecated", "n/a", "none",
   notes="A network path that carries data with no transport encryption (no TLS/SSH/IPsec).", migration="Enable TLS (or equivalent) on this path.")
_a("HSTS", "TLS", "protocol", "protocol", "n/a", "acceptable", "RFC 6797", "standardized",
   notes="HTTP Strict Transport Security: a response-header policy that pins clients to HTTPS. Not a cryptographic primitive; the risk of disabling it is downgrade and session stripping on first contact.",
   migration="Enable the Strict-Transport-Security header with an explicit long max-age; consider includeSubDomains and preload.")
_a("INTERNAL-PLAINTEXT-HOP", "PLAINTEXT", "protocol", "protocol", "n/a", "acceptable", "n/a", "none",
   notes="An intra-environment hop that is not encrypted by the component itself (e.g. TLS terminated at an ingress, no overlay encryption). May be protected by a mesh/CNI/network controls that were not observed.",
   migration="Re-encrypt to the backend or enable mesh/overlay encryption where the threat model requires it.")

_a("SSHv1", "SSH", "protocol", "protocol", "n/a", "broken", "obsolete", "withdrawn", notes="SSH protocol version 1 is cryptographically broken.", migration="Use SSH protocol 2.")

PROTOCOLS = {
    "SSLv2": dict(classical="broken"), "SSLv3": dict(classical="broken"),
    "TLSv1.0": dict(classical="deprecated"), "TLSv1.1": dict(classical="deprecated"),
    "TLSv1.2": dict(classical="acceptable"), "TLSv1.3": dict(classical="acceptable"),
}

# ---- TLS code points -------------------------------------------------------------
TLS_GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00", 0x639A: "SecP256r1Kyber768Draft00",
}
TLS_GROUP_TO_ALGO = {
    "secp256r1": "ECDH", "secp384r1": "ECDH", "secp521r1": "ECDH", "x25519": "X25519", "x448": "X448",
    "ffdhe2048": "DH", "ffdhe3072": "DH", "ffdhe4096": "DH", "ffdhe6144": "DH", "ffdhe8192": "DH",
    "SecP256r1MLKEM768": "SecP256r1MLKEM768", "X25519MLKEM768": "X25519MLKEM768", "SecP384r1MLKEM1024": "SecP384r1MLKEM1024",
    "MLKEM512": "ML-KEM-512", "MLKEM768": "ML-KEM-768", "MLKEM1024": "ML-KEM-1024",
    "X25519Kyber768Draft00": "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00": "SecP256r1Kyber768Draft00",
}
TLS_VERSIONS = {0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}

TLS_CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256", 0x1305: "TLS_AES_128_CCM_8_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", 0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", 0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    # NULL (no encryption), anonymous (no authentication) and EXPORT-grade suites: never offered by
    # mainstream servers, but a probe that does not ASK cannot report acceptance.
    0x0001: "TLS_RSA_WITH_NULL_MD5", 0x0002: "TLS_RSA_WITH_NULL_SHA", 0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA", 0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
    0x006B: "TLS_DH_anon_WITH_AES_128_CBC_SHA256", 0x00A6: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
    0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5", 0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", 0x000B: "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x000E: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
}

TLS_SIG_SCHEMES = {
    0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1", 0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384",
    0x0601: "rsa_pkcs1_sha512", 0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512", 0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512", 0x0807: "ed25519", 0x0808: "ed448", 0x0809: "rsa_pss_pss_sha256",
    0x080A: "rsa_pss_pss_sha384", 0x080B: "rsa_pss_pss_sha512",
    0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
}

# ---- SSH algorithm names -------------------------------------------------------------
SSH_KEX_CLASSIFY = {
    "mlkem768x25519-sha256": "mlkem768x25519-sha256",
    "sntrup761x25519-sha512": "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512",
}

# ---- X.509 / PKCS OIDs ---------------------------------------------------------------
OID_NAMES = {
    # public key algs
    "1.2.840.113549.1.1.1": ("RSA", {}), "1.2.840.113549.1.1.10": ("RSA", {"padding": "PSS"}),
    "1.2.840.10045.2.1": ("EC-KEYTYPE", {}), "1.3.101.112": ("Ed25519", {}), "1.3.101.113": ("Ed448", {}),
    "1.3.101.110": ("X25519", {}), "1.3.101.111": ("X448", {}), "1.2.840.10040.4.1": ("DSA", {}),
    "1.2.840.113549.1.3.1": ("DH", {}),
    # signature algs (algorithm, hash)
    "1.2.840.113549.1.1.4": ("RSA", {"hash": "MD5", "padding": "PKCS1v1.5"}),
    "1.2.840.113549.1.1.5": ("RSA", {"hash": "SHA-1", "padding": "PKCS1v1.5"}),
    "1.2.840.113549.1.1.14": ("RSA", {"hash": "SHA-224", "padding": "PKCS1v1.5"}),
    "1.2.840.113549.1.1.11": ("RSA", {"hash": "SHA-256", "padding": "PKCS1v1.5"}),
    "1.2.840.113549.1.1.12": ("RSA", {"hash": "SHA-384", "padding": "PKCS1v1.5"}),
    "1.2.840.113549.1.1.13": ("RSA", {"hash": "SHA-512", "padding": "PKCS1v1.5"}),
    "1.2.840.113549.1.1.2": ("RSA", {"hash": "MD2", "padding": "PKCS1v1.5"}),
    "1.2.840.10045.4.1": ("ECDSA", {"hash": "SHA-1"}), "1.2.840.10045.4.3.1": ("ECDSA", {"hash": "SHA-224"}),
    "1.2.840.10045.4.3.2": ("ECDSA", {"hash": "SHA-256"}), "1.2.840.10045.4.3.3": ("ECDSA", {"hash": "SHA-384"}),
    "1.2.840.10045.4.3.4": ("ECDSA", {"hash": "SHA-512"}),
    "1.2.840.10040.4.3": ("DSA", {"hash": "SHA-1"}), "2.16.840.1.101.3.4.3.2": ("DSA", {"hash": "SHA-256"}),
    # NIST PQC
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", {}), "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", {}), "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", {}),
    "2.16.840.1.101.3.4.3.20": ("SLH-DSA-SHA2-128s", {}), "2.16.840.1.101.3.4.3.21": ("SLH-DSA-SHA2-128f", {}),
    "2.16.840.1.101.3.4.3.22": ("SLH-DSA-SHA2-192s", {}), "2.16.840.1.101.3.4.3.23": ("SLH-DSA-SHA2-192f", {}),
    "2.16.840.1.101.3.4.3.24": ("SLH-DSA-SHA2-256s", {}), "2.16.840.1.101.3.4.3.25": ("SLH-DSA-SHA2-256f", {}),
    "2.16.840.1.101.3.4.3.26": ("SLH-DSA-SHAKE-128s", {}), "2.16.840.1.101.3.4.3.27": ("SLH-DSA-SHAKE-128f", {}),
    "2.16.840.1.101.3.4.3.28": ("SLH-DSA-SHAKE-192s", {}), "2.16.840.1.101.3.4.3.29": ("SLH-DSA-SHAKE-192f", {}),
    "2.16.840.1.101.3.4.3.30": ("SLH-DSA-SHAKE-256s", {}), "2.16.840.1.101.3.4.3.31": ("SLH-DSA-SHAKE-256f", {}),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", {}), "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", {}), "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", {}),
}
CURVE_OIDS = {
    "1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384), "1.3.132.0.35": ("P-521", 521),
    "1.3.132.0.33": ("P-224", 224), "1.3.132.0.10": ("secp256k1", 256), "1.2.840.10045.3.1.1": ("P-192", 192),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256), "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
}
HASH_OIDS = {
    "2.16.840.1.101.3.4.2.1": "SHA-256", "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512",
    "1.3.14.3.2.26": "SHA-1",
}

# ---- Library capability knowledge ----------------------------------------------------
# 'pqc_capable_from' = first release line in which the library *offers* NIST-standard PQC.
# Capability is NEVER treated as usage. 'None' => no PQC offering known (as of KB review).
# 'always_pqc' => library exists for PQC. Versions are compared numerically (dotted).
LIBRARIES: dict[str, dict] = {
    "openssl": dict(kind="tls_crypto", pqc_from="3.5.0", pqc_notes="ML-KEM/ML-DSA/SLH-DSA in default provider; hybrid X25519MLKEM768 in TLS 1.3 default groups from 3.5. Providers: oqs-provider adds earlier support.", eol_below="3.0.0"),
    "libressl": dict(kind="tls_crypto", pqc_from=None, pqc_notes="No ML-KEM/ML-DSA offering known at KB review."),
    "boringssl": dict(kind="tls_crypto", pqc_from="always", pqc_notes="X25519MLKEM768 supported; version string is not meaningful (rolling)."),
    "aws-lc": dict(kind="tls_crypto", pqc_from="always", pqc_notes="ML-KEM/ML-DSA available; hybrid TLS groups available."),
    "gnutls": dict(kind="tls_crypto", pqc_from="3.8.9", pqc_notes="Hybrid/ML-KEM support arrived in the 3.8.x line (verify exact release for your build)."),
    "nss": dict(kind="tls_crypto", pqc_from="3.108", pqc_notes="mlkem768x25519 hybrid support in recent NSS (verify against your distro build)."),
    "wolfssl": dict(kind="tls_crypto", pqc_from="5.7.0", pqc_notes="ML-KEM/ML-DSA offered in 5.7+ builds, often a build-time option (--enable-mlkem); verify build flags."),
    "mbedtls": dict(kind="tls_crypto", pqc_from=None, pqc_notes="No ML-KEM offering known at KB review."),
    "liboqs": dict(kind="pqc_library", pqc_from="always", pqc_notes="Open Quantum Safe library; algorithm list is build-dependent and may include non-standard algorithms."),
    "oqs-provider": dict(kind="pqc_library", pqc_from="always", pqc_notes="OpenSSL 3 provider exposing liboqs algorithms; may enable pre-standard variants."),
    "bouncycastle": dict(kind="java_crypto", pqc_from="1.79", pqc_notes="ML-KEM/ML-DSA/SLH-DSA in the bcprov line; older releases only expose pre-standard Kyber/Dilithium variants."),
    "bcprov": dict(kind="java_crypto", pqc_from="1.79", pqc_notes="See bouncycastle."),
    "go-stdlib": dict(kind="runtime_crypto", pqc_from="1.24", pqc_notes="crypto/mlkem; crypto/tls enables X25519MLKEM768 by default from Go 1.24."),
    "jdk": dict(kind="runtime_crypto", pqc_from="24", pqc_notes="ML-KEM and ML-DSA in the JDK from 24 (JEP 496/497); TLS hybrid groups need a later release - verify."),
    "openssh": dict(kind="ssh", pqc_from="9.0", pqc_notes="9.0 sntrup761x25519-sha512 (non-NIST); 9.9 adds mlkem768x25519-sha256; default in 10.0."),
    "cryptography": dict(kind="python_crypto", pqc_from=None, pqc_notes="PQC support depends on the linked OpenSSL; check build."),
    "pycryptodome": dict(kind="python_crypto", pqc_from=None, pqc_notes="No PQC offering known."),
    "pyopenssl": dict(kind="python_crypto", pqc_from=None, pqc_notes="Depends on linked OpenSSL."),
    "pqcrypto": dict(kind="pqc_library", pqc_from="always", pqc_notes="PQC bindings; verify parameter sets."),
    "liboqs-python": dict(kind="pqc_library", pqc_from="always", pqc_notes="Bindings for liboqs."),
    "pqc": dict(kind="pqc_library", pqc_from="always", pqc_notes="Generic PQC library."),
    "crypto-js": dict(kind="js_crypto", pqc_from=None, pqc_notes="Pure-JS symmetric/hash; no public-key PQC; legacy/unmaintained."),
    "node-forge": dict(kind="js_crypto", pqc_from=None, pqc_notes="RSA/X.509 in JS; no PQC."),
    "jsonwebtoken": dict(kind="js_crypto", pqc_from=None, pqc_notes="JWT signing with RSA/ECDSA/HMAC; no PQC algorithms."),
    "@noble/post-quantum": dict(kind="pqc_library", pqc_from="always", pqc_notes="JS PQC implementations (ML-KEM/ML-DSA/SLH-DSA)."),
    "ml-kem": dict(kind="pqc_library", pqc_from="always", pqc_notes="RustCrypto ML-KEM crate."),
    "ml-dsa": dict(kind="pqc_library", pqc_from="always", pqc_notes="RustCrypto ML-DSA crate."),
    "pqcrypto-kyber": dict(kind="pqc_library", pqc_from="always", pqc_notes="Pre-standard Kyber bindings (not FIPS 203)."),
    "aws-lc-rs": dict(kind="rust_crypto", pqc_from="always", pqc_notes="aws-lc based; PQC availability depends on version/features."),
    "ring": dict(kind="rust_crypto", pqc_from=None, pqc_notes="No PQC offering."),
    "rustls": dict(kind="tls_crypto", pqc_from="0.23", pqc_notes="Hybrid X25519MLKEM768 available with aws-lc-rs provider (verify feature flags)."),
    "libgcrypt": dict(kind="crypto", pqc_from="1.11", pqc_notes="Kyber/ML-KEM support appeared in 1.11 (verify)."),
    "libsodium": dict(kind="crypto", pqc_from=None, pqc_notes="No standardized PQC offering (X-Wing not in stable releases at KB review)."),
    "botan": dict(kind="crypto", pqc_from="3.0", pqc_notes="Botan 3 offers ML-KEM/ML-DSA/SLH-DSA (verify exact release)."),
    "strongswan": dict(kind="ipsec", pqc_from="6.0", pqc_notes="ML-KEM key exchange via IKEv2 additional key exchanges (RFC 9370) in 6.x; verify build."),
    "libreswan": dict(kind="ipsec", pqc_from=None, pqc_notes="No ML-KEM offering confirmed at KB review."),
    "wireguard": dict(kind="vpn", pqc_from=None, pqc_notes="Fixed Curve25519 handshake; optional PSK is symmetric. PQC requires a protocol change or overlay (e.g. Rosenpass)."),
    "openvpn": dict(kind="vpn", pqc_from=None, pqc_notes="TLS-based; PQC depends on the linked TLS library and OpenVPN release (verify)."),
    "rosenpass": dict(kind="vpn", pqc_from="always", pqc_notes="PQ key exchange for WireGuard PSK."),
}
