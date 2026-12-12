# Running the hub on Kubernetes or OpenShift

This runs the multi-user hub: people log in, each with a sealed workspace of their own, and can create API keys for
the [MCP endpoint](MCP.md). The Helm chart is in `deploy/helm/pqc-atlas`. It never creates Secrets, Routes or certificates:
you create the two Secrets below and expose the Service the way your cluster does it.

## What you need

- A container registry you can push to, and a cluster that can pull from it.
- A StorageClass backed by **block storage**. SQLite needs real file locking, so **do not use NFS**.
- A way to publish the Service over **HTTPS** (Ingress, OpenShift Route, Gateway API). The hub speaks plain HTTP.
- `kubectl` (or `oc`) and `helm` 3.

## Fixed constraints

- **One replica.** SQLite allows a single writer. The chart hard-codes `replicas: 1` and `Recreate`; do not scale it.
- **Data volume.** All users' data lives on one PersistentVolumeClaim. Snapshot it for backups.
- **Passphrase.** The key for the per-user credential vaults derives from it. Keep a copy somewhere safe: if it is lost, stored credentials cannot be read.

## 1. Build and push the image

From the repository root:

```bash
docker build -t REGISTRY/NAMESPACE/pqc-atlas:1.0.0 .
docker push REGISTRY/NAMESPACE/pqc-atlas:1.0.0
```

The image has no Chrome, so PDF reports are not produced; the HTML report is printable. Live Kubernetes
discovery needs `kubectl` in the image: see the comment at the top of the `Dockerfile`.

## 2. Create the namespace and the Secrets

```bash
kubectl create namespace pqc-atlas

kubectl -n pqc-atlas create secret generic pqc-atlas-passphrase \
  --from-literal=PQC_ATLAS_PASSPHRASE="$(openssl rand -base64 36)"

# optional: the first administrator, created once while the hub has no users
kubectl -n pqc-atlas create secret generic pqc-atlas-admin \
  --from-literal=username=admin \
  --from-literal=password='AT-LEAST-12-CHARACTERS'
```

Without the admin Secret, the hub prints a one-time setup link in its log on first start (step 5).

## 3. Write your values file

`my-values.yaml`:

```yaml
image:
  repository: REGISTRY/NAMESPACE/pqc-atlas
  tag: "1.0.0"
# imagePullSecrets: [{ name: my-pull-secret }]   # if the registry needs credentials

hub:
  allowedHosts: [pqc-atlas.example.org]          # every hostname users will type; no wildcards

passphraseSecret: { name: pqc-atlas-passphrase }
adminSecret: { name: pqc-atlas-admin }           # omit to use the setup link instead

persistence:
  size: 5Gi
  # storageClass: my-block-class                 # empty = cluster default

# OpenShift (restricted SCC): let the platform choose the user and group ids
# podSecurityContext: {}
```

All options, with comments, are in `deploy/helm/pqc-atlas/values.yaml`.

## 4. Install

```bash
helm install pqc-atlas deploy/helm/pqc-atlas -n pqc-atlas -f my-values.yaml
kubectl -n pqc-atlas rollout status deploy/pqc-atlas
```

## 5. Publish it over HTTPS

Point your Ingress, Route or Gateway at the Service `pqc-atlas` (port 80). Requirements:

- TLS terminates in front of the hub (the chart marks session cookies `Secure`).
- Long timeouts, about an hour: live updates use Server-Sent Events and assessments can run for minutes.
  With ingress-nginx that is `nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"`.
- The hostname must be in `hub.allowedHosts`.

If you use a plain Ingress, the chart can create it: set `ingress.enabled: true`, `ingress.className`, `ingress.annotations`
and `ingress.tls` in your values.

Check it: `https://HOST/api/health` returns `{"ok": true, "mode": "multi"}`.

First login: the administrator from the Secret. Without one, run
`kubectl -n pqc-atlas logs deploy/pqc-atlas | grep setup`, open the printed link with your real hostname instead of
`0.0.0.0:8765`, and create the administrator there. Administrators create the other users under **Administration**.

## 6. Users and MCP

Each user logs in, then creates an API key under **Account and security > API keys and MCP**. The same page shows the
client configuration for `https://HOST/mcp`. See [MCP](MCP.md).

## Hardening

- **Private targets.** A shared hub refuses scan targets that are, or resolve to, private, loopback or link-local
  addresses, so no user can probe the cluster or the cloud metadata service. Set `hub.allowPrivateTargets: true` only if this
  hub is meant to assess the network it runs in.
- **NetworkPolicy.** `networkPolicy.enabled: true` limits egress to DNS and the public Internet (needs a CNI that enforces it).

## Upgrade, backup, remove

```bash
helm upgrade pqc-atlas deploy/helm/pqc-atlas -n pqc-atlas -f my-values.yaml      # new image tag in the values
```

The data volume is kept when the release is uninstalled (`helm.sh/resource-policy: keep`). Delete the PVC yourself if you
really want the data gone. Back up by snapshotting the PVC.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Pod `Pending` | the PVC is not bound: check the StorageClass, and the namespace storage quota against `persistence.size` |
| Pod rejected by admission on OpenShift | set `podSecurityContext: {}` so the platform assigns the ids |
| `bad Host header` | the hostname is missing from `hub.allowedHosts` |
| Login works but you are sent back to the login page | TLS is not terminated in front of the hub while `hub.cookieSecure` is true |
| Live updates stop after a minute | proxy read timeout too short (step 5) |
| Container fails writing `/data` | the volume is not writable by the pod's group: keep `fsGroup`, or on OpenShift use the platform's ids |
