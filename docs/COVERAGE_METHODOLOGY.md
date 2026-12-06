# Coverage methodology

Coverage answers a different question from risk: **how much of the estate did we actually look at, and by which methods?** It is computed independently of findings so a clean result on a poorly-covered asset cannot look reassuring.

## Per-asset status (explicit, never omitted)

`assessed` · `partially_assessed` · `not_assessed` · `inaccessible` · `excluded` · `assessment_failed` · `unknown`

Every asset gets exactly one. A scope target that yields no asset still produces a coverage record (e.g. a closed port → `assessment_failed`; a protocol the scanner cannot speak → `not_assessed`; a host outside the allow-list → `excluded`).

## Required methods

Each asset type declares the methods that must **all** succeed for `assessed` (`coverage.required_methods`). Hosts need e.g. packages, configuration, certificates, binaries and source/deps; K8s clusters need `api_version, controlplane, workloads, networking, storage, identity, node_inspection, runtime, images`; K8s nodes need `node_object` and `node_inspection`; KMS keys can never complete (key specs say nothing about usage).

Rules:
- `assessed` ⇔ every required method returned `success`. A method that was never attempted blocks it.
- One `partial` (file too large, a parser gap, 1 of N nodes inspected) → `partially_assessed`.
- Assets with no required methods derive from the recorded results: all success → assessed; any failure/timeout → `assessment_failed`; all `inaccessible` → inaccessible; all `excluded` → excluded; only unsupported/not-attempted → `not_assessed`; none → `unknown`.
- Sub-assets with no methods of their own (a certificate found on a host) inherit their parent's status, so a "complete" certificate never hides an incomplete host.

## Kubernetes: four planes

API reachability proves only that the API answered. Each cluster report lists, per plane (`control_plane`, `workload`, `node`, `underlying_infrastructure`), the components assessed, their source, and a status in `{assessed, partially_assessed, not_assessed, inaccessible, unavailable_managed, excluded}`. Required sections of the per-cluster report: identity/version, distribution, nodes and workloads discovered, control-plane components assessed, infrastructure components assessed, images inspected vs not, running workloads inspected (always 0 without runtime instrumentation), crypto findings, **RBAC-inaccessible resources**, **resources unavailable through managed-service APIs** (EKS/GKE/AKS control plane, etcd, encryption at rest), **resources excluded by policy**, and **unknown/unverified crypto behaviour**.

## Permanent blind spots

Listed in every report regardless of results (`coverage.PLATFORM_BLIND_SPOTS`): runtime instrumentation, passive traffic capture, TLS 1.3 CertificateVerify signature (inferred, not observed), IKE/IPsec probing, RDP/LDAP/MySQL/MSSQL/Oracle TLS upgrade, SaaS visibility, firmware analysis, cloud usage attribution, source data-flow depth, binary analysis depth.

## Required categories

`[required] categories = [...]` in the scope file lists estate categories the assessment is *supposed* to cover; categories with no target are reported as missing instead of passing silently.

## Reproducibility

Each evidence entry stores method, location (file:line, API, endpoint), timestamp, tool version, KB version, redacted snippet, limitations and an evidence kind. A hash-chained audit log records run start/end, every network probe (start/done/failed/denied), every Kubernetes API read and denial, host/image/repository scan start/end and collector errors; `audit-verify` detects edited or reordered entries; the final chain hash is also stored in `run.json` (`audit.chain_head`) so it can be compared out-of-band. It does not log individual file reads. Finding IDs are stable fingerprints of (asset, category, algorithm, purpose, API, location, parameters), so runs are comparable.
