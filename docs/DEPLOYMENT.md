# Installation and deployment

## Requirements

- Python **3.11+**; `paramiko` is the one runtime dependency. Optional: `pyyaml` (YAML exports/EncryptionConfiguration; if absent, YAML inputs are recorded as a coverage gap, not skipped), `pytest` for the tests.
- No kubectl or oc is needed. The hub reads clusters directly over the API with a token. `paramiko` (installed with the package) is used for the read-only SSH inspection option.
- For a hybrid/PQ TLS probe to *negotiate* ML-KEM, the Python interpreter running the scanner must be linked to OpenSSL ≥ 3.5; otherwise hybrid endpoints are probed with classical offers and the result says what was offered. (Check: `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"`.)
- Tested on Linux. macOS/Windows are unverified for the analysis; live-runtime host inspection is Linux-only.

## Install

```bash
pip install .                    # or: pip install -e .[yaml,test]
pqc-atlas --version
python3 -m pytest               # needs the [test] extra; takes several minutes
```

Air-gapped: build a wheel (`pip wheel . --no-deps`) and copy it with PyYAML's wheel if you want YAML. Nothing is downloaded at runtime.

## Run

```bash
pqc-atlas scan --scope examples/scope.toml --out out/2026-12-06 --store history.db
pqc-atlas query  --run out/2026-12-06/run.json --text md5 --filter priority=P0,P1
pqc-atlas export --run out/2026-12-06/run.json --format sarif > findings.sarif
pqc-atlas diff   out/2026-11-01/run.json out/2026-12-06/run.json
pqc-atlas history --store history.db --compare
```

Outputs in `--out`: `run.json` (complete, lossless), `report.md`, `report.html` (offline, searchable), `readiness.json`, `risk.json`, `coverage.json`, `roadmap.json`, `k8s_clusters.json`, `inventory.csv`, `coverage.csv`, `findings.sarif`, `cbom.cdx.json`, `findings.siem.jsonl`, `cmdb.csv`, `audit.jsonl`.

### Rescans, incremental runs, shards

- **Incremental:** `scan --only repositories --baseline out/prev/run.json` re-assesses just those assets; the rest are carried over and labelled.
- **Distributed:** run `scan --shard 1/4 … --shard 4/4` on different workers/zones, then `pqc-atlas merge a/run.json b/run.json … --out merged.json`, then `report --run merged.json --out …`.
- **History:** `--store history.db` appends each run (append-only; reusing a run ID is an error). `history`, `history --finding ID`, `history --asset NAME`, `history --compare`.

### Multiple zones / segmented networks

Run one scanner per network zone with an `allowed_networks` for that zone only, then merge. Probes never leave the allow-list.

## Containers and Kubernetes

```bash
docker build -t registry.example.internal/pqc-atlas:1.1.0 .
# live-K8s mode needs a pinned, verified kubectl:  --build-arg KUBECTL=build-ctx/kubectl
kubectl apply -f deploy/kubernetes/rbac-readonly.yaml
kubectl apply -f deploy/kubernetes/cronjob.yaml        # edit image + scope first
```

The CronJob is API-only, unprivileged, non-root, read-only root FS, all capabilities dropped. It will report each cluster as **partially assessed** (nodes, runtime, images not inspected) — that is correct, not a fault. `rbac-secrets-OPTIONAL.yaml` is intentionally separate; see PERMISSIONS.md.

## Configuration

`examples/scope.full-reference.toml` documents every option. Key safety settings: `[authorization]` (active scan, allow-lists, `kubernetes_api`, `runtime_inspection`), `[exclusions]`, `[run] rate_limit_per_second / timeout_seconds / retries / max_file_bytes`, `[[context]]` (criticality, retention, exposure, vendor-managed) and `[required] categories`.

Business context (`retention_years`, `sensitivity`, `criticality`, `exposure`) is what turns "this uses RSA" into a defensible priority. Without it HNDL is reported `unknown` with the assumption spelled out, not guessed.

## Integrations

| System | How today |
|---|---|
| SIEM | `export --format siem` JSONL, one event per finding; ship with your forwarder |
| CMDB / asset DB | `export --format cmdb` (one row per asset: status, readiness class, top priority) |
| Vulnerability management / code scanning | SARIF 2.1.0 (`export --format sarif`) |
| SBOM / CBOM tooling | CycloneDX 1.6 cryptographic-asset BOM (`export --format cbom`); SBOM ingestion (CycloneDX/SPDX JSON) |
| CI/CD | `pqc-atlas scan` returns non-zero only for operational errors; gate on `query --filter priority=P0 --json` |
| Cloud | Offline exports (`examples/collect_cloud_exports.sh`); no live cloud API calls |

Push connectors (HTTP/API) are not implemented; file-based exchange keeps the core air-gap-capable. See ROADMAP.

## Representative demo

`python3 examples/build_demo_env.py --out /tmp/demo --scan reports` builds the synthetic estate used by the tests (host, repo, at-rest, KMS exports, a kind-style and an OpenShift cluster export, plus three local TLS servers: classical, hybrid ML-KEM, TLS1.2/static-RSA) and writes the sample report in `reports/`.
