# Known limitations (read before relying on a report)

These are properties of the tool, not bugs; each is also surfaced in reports as a coverage gap or permanent blind spot where it applies.

## Cannot see
1. **Runtime behaviour in production.** There is no eBPF/uprobe/JVM-agent instrumentation and no PCAP ingestion. *Application-level* algorithms are known from code, config, binaries and dependencies — "this API is called" is `used_in_code`, never `observed_in_use`. Internal service-to-service TLS that is not probed is invisible; mesh mTLS is known from configuration only.
2. **Kubernetes runtime.** `k8s.runtime` can never be `success`. Running processes, loaded libraries and container-runtime/host crypto are invisible through the API. **No cluster is ever reported fully assessed on API reachability**; they are `partially_assessed` at best, by design. Image *scans* describe what is in an image, not what runs.
3. **Managed services.** EKS/GKE/AKS control planes, managed etcd and provider-side encryption expose no flags; vendor-managed crypto and SaaS are recorded as gaps with the responsible vendor, never as safe.
4. **TLS 1.3 handshake signature** is encrypted on the wire; it is inferred from the leaf certificate key type (`inferred`, not `confirmed_observed`).
5. **Unsupported protocols** (RDP, LDAP StartTLS, MySQL/MSSQL/Oracle, IKE/IPsec, QUIC, DTLS) are unprobed; VPNs are assessed from config files only.
6. **Cloud keys:** exports describe key specifications, not which workloads use them. KMS keys are always `partially_assessed`.
7. **Firmware/devices:** no image unpacking.

## Depth limits
- Source: Python is AST-analysed with intra-file constant propagation; other languages are lexical, import-aware and always `heuristic`. No whole-program call graph or cross-module data flow, so reachability from production entry points is unknown and wrapper libraries are followed only within a file. Expect false positives (reduced by import gating and test-path labelling) **and false negatives** (dynamic algorithm selection, obfuscation, reflection, config-driven choice).
- Binaries: headers, imports, symbols, constants, strings — no disassembly. Statically linked crypto is found by heuristic constants/strings.
- Package databases: dpkg and apk only; RPM not parsed.
- PQ-capability tables for libraries are a **versioned knowledge base**, not discovered. It will go stale; check `kb_version` in every report and update the KB.

## Safety trade-offs
- Live Kubernetes Secret listing needs `list secrets` (RBAC cannot restrict fields); see PERMISSIONS.md. Use export mode to avoid it.
- Active probing generates real connections to production endpoints (rate-limited, authorised, but not zero-impact). Use allow-lists and change windows.
- `run.json`/`history.db` are a map of your cryptography: protect them.
- Redaction is pattern-based; it is tested but not a proof. Do not point the tool at directories you would not want read.

## Not implemented (honest list)
- **User management/RBAC, a central server, scheduler UI, or database back-end.** The library is a CLI + file/SQLite model; access control is delegated to the deployment (file permissions, CI roles, Kubernetes RBAC). Distributed scanning is shard-and-merge, not a coordinator/worker service.
- Push integrations (SIEM/CMDB/ticketing APIs); only file exports.
- Live cloud API collection; only offline exports.
- Automatic remediation — **by design never**. The roadmap is advisory.

## Interpretation caveats
- Readiness classes describe evidence, not safety. `no_public_key_crypto_observed` means none was *observed by the methods run*.
- Quantum timelines are uncertain and not asserted; `hndl_horizon_years` is an assumption you set.
- Test environments are synthetic. Sample numbers (e.g. in `reports/`) demonstrate behaviour, not the state of any real estate.


## Web workspace limits
No multi-user/RBAC; no TLS (localhost only); credential vault uses a stdlib-only HMAC construction rather than AES-GCM (see PLATFORM.md); AWS/Azure/GCP live connectors are tested against local fakes only; GCP needs an access token you provide; no SSH/agent-based host collection (upload configs or a filesystem snapshot instead); the Sotoon live connector follows the published API description but **has not been tested against the real service**; PDF via browser print. Uploaded single files are never "assessed".

- SSH inspection (paramiko) reads only an allow-listed set of files; it cannot see running processes, loaded libraries or anything outside that list.
- Kubernetes by API token: what is visible depends on the token's RBAC; forbidden or unserved resources are recorded as gaps. With TLS verification turned off the server identity is unauthenticated.
- Sotoon now has a live connector over its documented delivery API v2.1, but it is not verified against a real account: shapes follow the vendor's published OpenAPI, certificate details are not exposed by that API and stay an explicit gap, and the import path in the generic CDN format still works.
- Host coverage derived from ports covers only the ports probed.
- The report writer sends a summary to a third-party provider if you enable it; it is a rewriting aid, not an assessment.
