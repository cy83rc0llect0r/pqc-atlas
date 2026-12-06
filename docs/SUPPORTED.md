# Supported platforms, protocols and formats

## Analysis host
Python 3.11+. **Tested on Linux only** (CI-style run of the 139-test suite). The analysis code is pure Python and path-handling uses `pathlib`, so macOS/Windows should work but are unverified; live-runtime host inspection (`/proc`, listening sockets) is Linux-only.

## Network protocols (active, authorised only)
| Protocol | Status |
|---|---|
| TLS (direct): versions, cipher suites, negotiated named group, certificate chain, wire-level ServerHello/HelloRetryRequest parsing; classical vs hybrid ML-KEM key shares | Implemented |
| STARTTLS: SMTP (25/587), IMAP (143), POP3 (110) | Implemented |
| PostgreSQL SSLRequest | Implemented |
| SSH: KEX/host-key/cipher/MAC algorithm advertisement incl. PQ KEX names; SSHv1 | Implemented (advertised ≠ negotiated is labelled) |
| RDP, LDAP StartTLS, MySQL, MSSQL, Oracle, IKE/IPsec, QUIC/HTTP3, DTLS | **Not implemented** → reported as `unsupported_protocol` gaps |
| Passive PCAP | **Not implemented** |

## Files and artefacts analysed
- **Certificates/keys:** PEM/DER X.509 (RSA, EC, Ed25519/Ed448, DSA, ML-DSA, SLH-DSA OIDs), SSH keys/known_hosts, private-key file headers (recognised and reported; key bytes are never stored). **PKCS#12 / JKS keystores are not parsed** (password-protected containers) — they are not reported as clean.
- **Configuration:** sshd/ssh_config, nginx, Apache httpd/mod_ssl, HAProxy, OpenSSL config, `java.security`, RHEL crypto-policies, strongSwan/Libreswan, WireGuard, OpenVPN, `crypttab`, generic TLS key/value config.
- **Packages:** dpkg and apk databases. **RPM databases are not parsed** (recorded as a gap; library files are inspected instead).
- **Binaries:** ELF, PE, Mach-O imports/symbols/constants/strings; JAR/WAR contents; Rust crate paths. No disassembly.
- **Source:** Python (AST); C/C++, Java/Kotlin/Scala, Go, JS/TS, C#, Rust, PHP, Ruby, Swift, shell/Dockerfile/Makefile (import-aware lexical; always `heuristic`).
- **Manifests/SBOM:** requirements*.txt, Pipfile.lock, poetry.lock, pyproject.toml, package.json/package-lock.json, go.mod, Cargo.toml/Cargo.lock, pom.xml, Gradle build files, Gemfile.lock, composer.json, .csproj, NuGet packages.lock.json; CycloneDX and SPDX JSON. Recognised but **not parsed** (reported as a partial-coverage gap): yarn.lock, pnpm-lock.yaml, Pipfile, setup.py/setup.cfg, conan, vcpkg, mix.lock, pubspec.lock, Package.resolved, Podfile.lock, gradle.lockfile, sbt/clojure/haskell project files.
- **At rest:** LUKS1/LUKS2 headers, age, OpenPGP public-key-encrypted packets, `openssl enc` (`Salted__`; cipher unknowable → unresolved).
- **Images:** `docker save` and OCI image tarballs (traversal-, link-, device- and size-safe).
- **CI/CD:** signing steps (cosign, gpg, minisign, jarsigner, signtool, notation, checksum tools) in pipeline files.
- **Cloud exports:** AWS KMS, AWS ACM, GCP KMS, Azure Key Vault (JSON).

## Kubernetes / OpenShift
Developed against Kubernetes 1.30-style and OpenShift 4.15-style object shapes (synthetic fixtures; not validated against live clusters of every version); EKS/GKE/AKS recognised (managed control plane reported unavailable). Sources: export directory (JSON; YAML with PyYAML) or live `kubectl`/`oc`. Add-ons parsed when present: cert-manager, Istio, Cilium/Calico/OVN-Kubernetes, SPIRE, Kyverno, sigstore policy-controller, Gateway API, CSI/StorageClass key attributes.

## Outputs
JSON (lossless), CSV, Markdown, offline HTML, SARIF 2.1.0, CycloneDX 1.6 CBOM, SIEM JSONL, CMDB CSV.
