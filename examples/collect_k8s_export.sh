#!/usr/bin/env bash
# Produce a read-only export of Kubernetes/OpenShift objects for pqc-atlas export mode (air-gapped friendly).
# Run by a cluster operator who is allowed to read these resources. Only `get`, `version` and `get --raw` are used.
# Secrets are NOT exported whole: only metadata, key names and public certificate fields are written to disk.
# Usage: collect_k8s_export.sh <outdir> [kubectl-context]
set -uo pipefail
OUT="${1:?outdir}"
CTX="${2:+--context=$2}"
command -v kubectl >/dev/null || { echo "kubectl not found" >&2; exit 2; }
mkdir -p "${OUT:?}"
K="kubectl $CTX --request-timeout=30s"
$K version -o json > "${OUT:?}/version.json" 2>/dev/null || echo "version failed" >&2
fetch() {  # fetch <file-key> <resource>
  local key="${1:?}" res="${2:?}"
  if $K get "$res" -A -o json > "${OUT:?}/${key:?}.json" 2> "${OUT:?}/${key:?}.err"; then
    : > "${OUT:?}/${key:?}.err"
  else
    if grep -qi forbidden "${OUT:?}/${key:?}.err"; then echo "forbidden" > "${OUT:?}/${key:?}.status"
    elif grep -qiE "doesn't have a resource type|no matches for kind|could not find the requested resource" "${OUT:?}/${key:?}.err"; then echo "not_served" > "${OUT:?}/${key:?}.status"
    else head -c 300 "${OUT:?}/${key:?}.err" > "${OUT:?}/${key:?}.status"; fi
    : > "${OUT:?}/${key:?}.json"; rm -f "${OUT:?}/${key:?}.json"
  fi
  rm -f "${OUT:?}/${key:?}.err"
}
while read -r key res; do fetch "$key" "$res"; done <<'LIST'
nodes nodes
namespaces namespaces
pods pods
deployments deployments.apps
statefulsets statefulsets.apps
daemonsets daemonsets.apps
jobs jobs.batch
cronjobs cronjobs.batch
serviceaccounts serviceaccounts
configmaps configmaps
services services
ingresses ingresses.networking.k8s.io
networkpolicies networkpolicies.networking.k8s.io
storageclasses storageclasses.storage.k8s.io
persistentvolumes persistentvolumes
persistentvolumeclaims persistentvolumeclaims
csidrivers csidrivers.storage.k8s.io
validatingwebhookconfigurations validatingwebhookconfigurations.admissionregistration.k8s.io
mutatingwebhookconfigurations mutatingwebhookconfigurations.admissionregistration.k8s.io
apiservices apiservices.apiregistration.k8s.io
csrs certificatesigningrequests.certificates.k8s.io
routes routes.route.openshift.io
ingresscontrollers ingresscontrollers.operator.openshift.io
os_apiserver apiservers.config.openshift.io
os_oauth oauths.config.openshift.io
os_kubeletconfigs kubeletconfigs.machineconfiguration.openshift.io
os_clusteroperators clusteroperators.config.openshift.io
os_network networks.operator.openshift.io
os_clusterversion clusterversions.config.openshift.io
os_infrastructure infrastructures.config.openshift.io
os_imagepolicies clusterimagepolicies.config.openshift.io
gateways gateways.gateway.networking.k8s.io
certmanager_certificates certificates.cert-manager.io
certmanager_issuers issuers.cert-manager.io
certmanager_clusterissuers clusterissuers.cert-manager.io
istio_peerauth peerauthentications.security.istio.io
istio_destrules destinationrules.networking.istio.io
kyverno_clusterpolicies clusterpolicies.kyverno.io
kyverno_policies policies.kyverno.io
sigstore_imagepolicies clusterimagepolicies.policy.sigstore.dev
volumesnapshotclasses volumesnapshotclasses.snapshot.storage.k8s.io
calico_felix felixconfigurations.crd.projectcalico.org
LIST
$K get --raw /openid/v1/jwks > "${OUT:?}/jwks.json" 2>/dev/null || rm -f "${OUT:?}/jwks.json"
# Secrets: field-restricted. Only names + public certificates are written; private keys never touch the output files.
python3 - "$OUT" "$CTX" <<'PY'
import json, subprocess, sys
out = sys.argv[1]
ctx = sys.argv[2].split() if len(sys.argv) > 2 and sys.argv[2] else []
cp = subprocess.run(["kubectl", *ctx, "get", "secrets", "-A", "-o", "json"], capture_output=True, text=True)
if cp.returncode != 0:
    open(f"{out}/secrets.status", "w").write("forbidden" if "forbidden" in cp.stderr.lower() else cp.stderr[:300])
    sys.exit(0)
keep = {"tls.crt", "ca.crt", "ca-bundle.crt", "service-ca.crt", "tls-ca-bundle.pem"}
items = []
for i in json.loads(cp.stdout).get("items", []):
    d = i.get("data") or {}
    m = i["metadata"]
    items.append({"kind": "Secret", "type": i.get("type", ""),
                  "metadata": {"namespace": m["namespace"], "name": m["name"], "labels": m.get("labels", {}),
                               "annotations": {k: v for k, v in (m.get("annotations") or {}).items() if k.startswith("cert-manager.io/")}},
                  "keys": sorted(d), "data": {k: v for k, v in d.items() if k in keep}})
json.dump({"items": items}, open(f"{out}/secrets.json", "w"))
PY
echo "export written to ${OUT} (review *.status files: they are RBAC / availability gaps pqc_atlas will report)"
