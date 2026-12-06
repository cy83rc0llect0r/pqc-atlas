# Required permissions and credentials

Principle: least privilege, read-only, nothing granted "just in case". Whatever is **not** granted is reported as a coverage gap (never as "no findings").

## Summary

| Target | Minimum needed | Notes |
|---|---|---|
| Offline hosts / images / repos / storage | Read access to a mounted snapshot or directory | Preferred over scanning live production. No credentials. Private keys are recognised by header only; their bytes are not read into findings. |
| Live local host runtime | `authorization.runtime_inspection = true`; read access to `/proc` | Off by default |
| Network endpoints | `authorization.active_scan = true`, `authorized_by`, allow-lists | Outbound TCP only. No credentials. Rate-limited, timeouts, never sends application data |
| Kubernetes / OpenShift — **export mode** | Nothing for the scanner. An operator runs `examples/collect_k8s_export.sh` with their own read access | Recommended for sensitive clusters and air-gapped use |
| Kubernetes / OpenShift — **live mode** | `deploy/kubernetes/rbac-readonly.yaml` (get/list on the listed kinds + 2 non-resource URLs) and `authorization.kubernetes_api = true` | **No cluster-admin.** No create/update/patch/delete/exec/proxy |
| Cloud (AWS/GCP/Azure) | A read-only identity used by a human or CI step to produce an export (`kms:ListKeys`, `kms:DescribeKey`, `acm:ListCertificates` …) | pqc_atlas itself makes no cloud API calls today (offline exports only) |
| CDN — ArvanCloud | Machine-user API key with **view** access to the CDN service and its domains | `Apikey` header (or `Bearer` for a user JWT). GET only: `/domains`, `/domains/{domain}/dns-records`, `/ssl`, `/ssl/certificates`. Details: [CONNECTORS.md](CONNECTORS.md) |
| CDN — Cloudflare | API token with **Zone > Zone > Read**, **Zone > Zone Settings > Read**, **Zone > DNS > Read**, **Zone > SSL and Certificates > Read** | GET only; a 403 names the permission the failed endpoint needs. Requests are paced under Cloudflare's account-wide 1200-per-5-minutes limit |
| CDN — Sotoon | API token (bearer) with read access to the workspace's delivery resources | GET only: `/cdns`, `/domainzones` under `/delivery/v2.1/global/workspaces/{uuid}`. Not tested against a live account |

## Kubernetes: what the read-only role grants and does not

`rbac-readonly.yaml` is generated from the scanner's own resource table, so it cannot drift. It grants `get`/`list` on nodes, namespaces, pods, workload controllers, services, ingresses, network policies, storage classes/PVs/PVCs/CSI drivers, ConfigMaps, ServiceAccounts, webhook configurations, API services, CSRs, and (where present) OpenShift routes/ingress controllers/cluster config/OAuth/KubeletConfigs, Gateway API, cert-manager, Istio, Kyverno, sigstore policy, Calico — plus `GET /openid/v1/jwks` and `/version`.

It does **not** grant: `secrets`, `pods/exec`, `nodes/proxy`, `pods/log`, anything on `configmaps` write, or any non-read verb.

### Secrets — read this before enabling certificate-in-Secret analysis

pqc_atlas wants the *public* certificates in `tls.crt`/`ca.crt`. **Kubernetes RBAC cannot grant individual Secret keys**: `list secrets` returns whole objects, including private keys and passwords, to the client. pqc_atlas limits what it *keeps* (metadata, key names, public-cert keys; applied by a field-restricted template before any scanner code runs, and again at load) and a test proves no planted private key or password reaches any output — but the privilege itself is real and the Secret bytes pass through the `kubectl` process on the scanner host.

Options, safest first:
1. **Export mode** produced by a cluster operator (`examples/collect_k8s_export.sh`): the script writes only names + public certificates to disk. The scanner never needs `list secrets`.
2. **Do not grant** `deploy/kubernetes/rbac-secrets-OPTIONAL.yaml`. Certificates stored in Secrets are then reported as an **RBAC-inaccessible gap** and the cluster is never reported as having "no certificates".
3. Grant the optional role only to a short-lived identity on a trusted scanner host.

### Things deliberately not done

- No privileged DaemonSet, no node agent, no eBPF, no `nodes/proxy`, no `exec`. **Nothing is deployed into the cluster by pqc_atlas**; the optional CronJob in `deploy/kubernetes/cronjob.yaml` is an unprivileged API-only reader that *you* apply.
- Node-level inspection uses an **offline node filesystem snapshot** you provide (`node_roots`) or an operator-run channel. `kubelet_configz` (needs `nodes/proxy`) is opt-in per target and off by default.
- Managed control planes (EKS/GKE/AKS) expose no API-server/etcd flags; they are reported `unavailable_managed`.

## Data handling

Redaction is applied to every snippet and detail before storage (private-key blocks, cloud keys, tokens, password assignments, high-entropy secrets next to secret-like names). Hard-coded-key findings record **length and location, never the value**. Reports and exports are scanned by tests for planted secrets. The run directory still contains a complete crypto inventory of your estate: treat `run.json`, `history.db` and reports as **confidential** (restrict permissions, encrypt at rest).

## RBAC and audit

Authorization for *who may run the tool or read reports* is enforced by your deployment (OS/file permissions, CI/CD roles, Kubernetes RBAC, the secrets of your report store); the library does not implement users or roles. The tamper-evident audit log records what the **tool** did (probes, API reads, denials, scan lifecycle), and the scope file's `authorized_by` is recorded in it. See LIMITATIONS.
