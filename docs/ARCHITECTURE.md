# Architecture

pqc_atlas is a Python 3.11+ package with a **standard-library-only core** (PyYAML is optional). It has no database server, no web framework and no network dependency: every analysis step works offline and air-gapped. The history store is a single SQLite file.

## Principles (enforced in code and tests)

1. **Read-only.** No code path modifies a target. `read_only = false` is rejected at scope load. Live Kubernetes access is limited to `kubectl get`, `version` and `get --raw` (an assertion in the loader rejects every other verb). Active network probes need `authorization.active_scan` **and** `authorized_by`, and are limited to allow-listed networks/hosts/ports.
2. **Deterministic core.** Detection and risk rules are plain code plus a versioned knowledge base. There is no LLM anywhere in the pipeline.
3. **Evidence over assumption.** Every finding carries an evidence kind (`confirmed_observed`, `confirmed_configured`, `inferred`, `heuristic`, `declared`) and a usage state (`observed_in_use`, `configured`, `supported_not_enabled`, `declared_only`, `test_or_dev`, `used_in_code`, `unknown`). Package installation, TLS 1.3 or AES-256 are never PQC evidence.
4. **No silent omissions.** Every asset ends with an explicit status; every collector crash, skipped file, oversized binary, RBAC denial or unsupported protocol becomes a coverage record.
5. **Absence of evidence is not safety.** No asset is ever classified "ready". `no_public_key_crypto_observed` is a deliberate non-conclusion.

## Pipeline

```
 scope.toml ──► engine.run_scan ──► collectors (thread pool, failure-isolated)
                                        │  emit Observation + CoverageRecord + Asset
                                        ▼
                        pipeline.build_findings
                          1. KB normalisation (raw name → canonical algorithm + params)
                          2. merge by stable fingerprint  (same fact via 2 methods = 1 finding, 2 evidences)
                          3. risk.assess  → separate dimensions, readiness class, priority tier
                          4. risk.recommend → non-binding migration actions
                                        │
                      coverage.CoverageTracker.asset_status  → per-asset status
                                        ▼
                                   RunResult  ──► reports (core / render / exports / diff) ──► store (SQLite)
```

| Module | Responsibility |
|---|---|
| `model.py` | Common data model: `Asset`, `Observation`, `Evidence`, `Finding`, `Rating`. Controlled vocabularies. |
| `kb/` | Versioned algorithm knowledge base (94 entries): kind, quantum class, PQC/hybrid flags, parameters, aliases. |
| `collectors/` | Discovery. One module per method family (below). Collectors never decide risk. |
| `pipeline.py` | Normalise → correlate → assess. Business context rules (`[[context]]`). |
| `risk.py` | Risk dimensions, readiness classes, priority tiers, recommendations. |
| `coverage.py` | Required methods per asset type, status derivation, permanent blind spots. |
| `scope.py` | Scope parsing, authorization, allow-lists, rate limiter. |
| `audit.py` | Hash-chained JSONL audit log (tamper-evident; `pqc-atlas audit-verify`). |
| `redact.py` | Secret redaction applied to every snippet/detail before it enters a finding. |
| `run.py` | `RunResult`, `merge_runs` (distributed shards), `update_run` (incremental). |
| `store.py` | Append-only SQLite history, trends, finding/asset history, run comparison. |
| `reports/` | Inventory, readiness, risk, coverage, K8s per-cluster report, roadmap, Markdown/HTML, JSON/CSV/SARIF/CycloneDX CBOM/SIEM/CMDB, run diff. |
| `cli.py` | `scan`, `report`, `export`, `query`, `diff`, `merge`, `history`, `kb`, `audit-verify`. |

## Discovery methods (independent, cross-correlated)

| Method | Collector | Evidence it can produce |
|---|---|---|
| Active TLS/STARTTLS/PostgreSQL/SSH probing, wire-level ServerHello/HelloRetryRequest parsing | `netprobe`, `tlswire` | `confirmed_observed` negotiated version/cipher/**named group** (a hybrid ML-KEM share is distinguished from a classical one), leaf-cert-derived signature (inferred for TLS 1.3 CertificateVerify) |
| Certificate and key-file parsing (own DER parser, PQ OIDs incl. ML-DSA/SLH-DSA) | `x509`, `certs` | key type/size/curve, signature algorithm, validity, trust-store membership |
| Host config parsing (sshd, nginx, Apache, HAProxy, OpenSSL, java.security, crypto-policies, IPsec, WireGuard, OpenVPN, crypttab, generic TLS key/value) | `config` | `confirmed_configured` — never `observed_in_use` |
| Host packages and binaries (dpkg, apk; ELF/PE/Mach-O imports, symbols, algorithm constants, JARs) | `host`, `binary` | library capability/version; `heuristic` for constants |
| Source analysis (Python AST; lexical import-aware for C/C++/Java/Kotlin/Scala/Go/JS/TS/C#/Rust/PHP/Ruby/Swift/shell) | `source_py`, `source_lex`, `source` | `used_in_code` / `heuristic`; hardcoded keys, custom crypto, `verify=False` |
| Dependency manifests, lockfiles, SBOM (CycloneDX/SPDX) | `deps`, engine `_sbom` | `declared` only |
| Data at rest (LUKS1/2 headers, age, OpenPGP, `openssl enc`) | `atrest` | key-wrapping vs data encryption; **never decrypts** |
| Container images (docker-save / OCI tarballs, safe extraction) | `image` | reuses host collectors on the rootfs |
| CI/CD and signing (cosign, gpg, minisign, jarsigner, signtool, notation) | `cicd` | signing algorithm per pipeline step |
| Cloud key inventories (AWS KMS/ACM, GCP KMS, Azure Key Vault; offline exports) | `cloud` | key specs; usage attribution unknown → always `partially_assessed` |
| Kubernetes / OpenShift | `k8s_load`, `k8s` | see below |

## Kubernetes and OpenShift

First-class target, two interchangeable sources behind one interface: an **export directory** (air-gapped; JSON/YAML from `examples/collect_k8s_export.sh`, with `<key>.status` markers for forbidden / not-served resources) and **live** (`kubectl get` only, needs `authorization.kubernetes_api`).

Sanitisation happens **at the load boundary**, so no analyser can leak: Secrets keep only metadata, type, key *names* and public-certificate keys; Route `spec.tls.key` and `last-applied-configuration` are dropped; container env values are kept only for a crypto-relevant allow-list (`GODEBUG`, `JAVA_TOOL_OPTIONS`, …).

Each cluster is assessed across **four visibility planes**, tracked separately and never merged into one "assessed" claim: `control_plane`, `workload`, `node`, `underlying_infrastructure`. Findings are tagged by *what kind of fact* they are: configuration, runtime behaviour, or managed-service-implementation (unavailable). A cluster is `partially_assessed` at best, because `k8s.runtime` cannot succeed without runtime instrumentation (not implemented, by design — see LIMITATIONS).

Covered: API server / etcd / controller-manager / scheduler / kubelet flags (from mirror pods, OpenShift rendered ConfigMaps, static manifests under authorised node roots, KubeletConfig CRs, opt-in configz); secrets encryption at rest (EncryptionConfiguration provider order — identity-first means unencrypted writes — and OpenShift `apiserver.spec.encryption`); service-account signing (JWKS); cluster and workload CAs; cert-manager; SPIRE; workload-identity federation; Ingress / Route / Gateway termination points (edge vs re-encrypt vs passthrough vs plaintext hop); CNI encryption (Cilium/Calico/OVN); Istio mTLS; StorageClasses (who controls the keys); image-verification keys (Kyverno, sigstore, OpenShift policies); OpenShift TLS security profiles and OAuth; image tarballs.

## Scale and distribution

Collectors run in a thread pool; probes are parallel with per-job failure isolation and a global rate limiter. `--shard i/n` partitions targets deterministically so several workers can scan in parallel; `pqc-atlas merge` unions the shards without duplicating findings. `--baseline` runs an incremental update: re-assessed assets replace their old state, everything else is carried over and labelled `carried_over_from_run`. `diff` never reports a finding as "resolved" for an asset that was not re-assessed.

## Integration surface

`export --format` produces JSON, CSV (formula-injection neutralised), SARIF 2.1.0, CycloneDX 1.6 CBOM, SIEM JSONL (one event per finding) and CMDB CSV (one row per asset). Integrations are file-based by design (offline-capable, no vendor lock-in); push connectors are on the roadmap.
