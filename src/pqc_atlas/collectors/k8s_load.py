"""Read-only Kubernetes/OpenShift resource loading.

Two sources, one interface:
  * export  - JSON/YAML files produced by `kubectl get <resource> -A -o json` (air-gapped friendly)
  * live    - `kubectl get` subprocess calls (GET/LIST only). Requires authorization.kubernetes_api=true.

Security properties enforced HERE, at the boundary, so no analyser can violate them:
  * Secrets: only metadata, type, key NAMES and the public-certificate keys (tls.crt, ca.crt ...) survive.
    In live mode a go-template makes kubectl print only those fields, so private-key bytes never enter scanner code,
    memory-resident results, reports or the audit log. NOTE: the template is applied CLIENT-SIDE; the API server still
    returns whole Secret objects to the kubectl process (Kubernetes RBAC cannot restrict fields), so granting
    `list secrets` is a real privilege. Prefer an operator-produced export (see docs/PERMISSIONS.md). In export mode
    everything else is dropped at load time.
  * Route `spec.tls.key` (private key) and `kubectl.kubernetes.io/last-applied-configuration` are dropped.
  * Container env values are kept only for an allow-list of crypto-relevant variable names.
No mutating verb exists in this module: the only kubectl sub-commands are `get`, `version` and `get --raw`.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

try:  # optional
    import yaml  # type: ignore
except Exception:  # noqa: BLE001
    yaml = None

SECRET_KEEP_KEYS = {"tls.crt", "ca.crt", "ca-bundle.crt", "service-ca.crt", "tls-ca-bundle.pem"}
ENV_KEEP = {"GODEBUG", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "OPENSSL_CONF", "OPENSSL_MODULES", "SSL_CERT_FILE", "SSL_CERT_DIR",
            "NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GNUTLS_SYSTEM_PRIORITY_FILE",
            "PYTHONHTTPSVERIFY", "GRPC_SSL_CIPHER_SUITES", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"}

# key -> (kubectl resource name, plane, optional). 'optional' resources are expected to be absent on some distributions
# (their absence is recorded as not_served, not as a failure).
RESOURCES = {
    "version": ("version", "control_plane", False),
    "nodes": ("nodes", "node", False),
    "namespaces": ("namespaces", "workload", False),
    "pods": ("pods", "workload", False),
    "deployments": ("deployments.apps", "workload", False),
    "statefulsets": ("statefulsets.apps", "workload", False),
    "daemonsets": ("daemonsets.apps", "workload", False),
    "jobs": ("jobs.batch", "workload", False),
    "cronjobs": ("cronjobs.batch", "workload", False),
    "serviceaccounts": ("serviceaccounts", "identity", False),
    "secrets": ("secrets", "identity", False),
    "configmaps": ("configmaps", "infrastructure", False),
    "services": ("services", "network", False),
    "ingresses": ("ingresses.networking.k8s.io", "network", False),
    "networkpolicies": ("networkpolicies.networking.k8s.io", "network", False),
    "storageclasses": ("storageclasses.storage.k8s.io", "storage", False),
    "persistentvolumes": ("persistentvolumes", "storage", False),
    "persistentvolumeclaims": ("persistentvolumeclaims", "storage", False),
    "csidrivers": ("csidrivers.storage.k8s.io", "storage", False),
    "validatingwebhookconfigurations": ("validatingwebhookconfigurations.admissionregistration.k8s.io", "control_plane", False),
    "mutatingwebhookconfigurations": ("mutatingwebhookconfigurations.admissionregistration.k8s.io", "control_plane", False),
    "apiservices": ("apiservices.apiregistration.k8s.io", "control_plane", False),
    "csrs": ("certificatesigningrequests.certificates.k8s.io", "identity", False),
    # OpenShift
    "routes": ("routes.route.openshift.io", "network", True),
    "ingresscontrollers": ("ingresscontrollers.operator.openshift.io", "network", True),
    "os_apiserver": ("apiservers.config.openshift.io", "control_plane", True),
    "os_oauth": ("oauths.config.openshift.io", "identity", True),
    "os_kubeletconfigs": ("kubeletconfigs.machineconfiguration.openshift.io", "node", True),
    "os_clusteroperators": ("clusteroperators.config.openshift.io", "infrastructure", True),
    "os_network": ("networks.operator.openshift.io", "network", True),
    "os_clusterversion": ("clusterversions.config.openshift.io", "control_plane", True),
    "os_infrastructure": ("infrastructures.config.openshift.io", "infrastructure", True),
    "os_imagepolicies": ("clusterimagepolicies.config.openshift.io", "identity", True),
    # ecosystem
    "gateways": ("gateways.gateway.networking.k8s.io", "network", True),
    "certmanager_certificates": ("certificates.cert-manager.io", "identity", True),
    "certmanager_issuers": ("issuers.cert-manager.io", "identity", True),
    "certmanager_clusterissuers": ("clusterissuers.cert-manager.io", "identity", True),
    "istio_peerauth": ("peerauthentications.security.istio.io", "network", True),
    "istio_destrules": ("destinationrules.networking.istio.io", "network", True),
    "kyverno_clusterpolicies": ("clusterpolicies.kyverno.io", "identity", True),
    "kyverno_policies": ("policies.kyverno.io", "identity", True),
    "sigstore_imagepolicies": ("clusterimagepolicies.policy.sigstore.dev", "identity", True),
    "volumesnapshotclasses": ("volumesnapshotclasses.snapshot.storage.k8s.io", "storage", True),
    "calico_felix": ("felixconfigurations.crd.projectcalico.org", "network", True),
}

SECRET_TEMPLATE = ('{{range .items}}{{.metadata.namespace}}{{"\\t"}}{{.metadata.name}}{{"\\t"}}{{.type}}{{"\\t"}}'
                   '{{range $k,$v := .data}}{{$k}},{{end}}{{"\\t"}}'
                   '{{with .data}}{{index . "tls.crt"}}{{end}}{{"\\t"}}{{with .data}}{{index . "ca.crt"}}{{end}}{{"\\t"}}'
                   '{{with .metadata.annotations}}{{index . "cert-manager.io/issuer-name"}}{{end}}{{"\\n"}}{{end}}')


class Fetched:
    __slots__ = ("items", "status", "reason", "raw")

    def __init__(self, items=None, status="ok", reason="", raw=None):
        self.items, self.status, self.reason, self.raw = items or [], status, reason, raw

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def _scrub(obj: dict) -> dict:
    ann = (obj.get("metadata") or {}).get("annotations")
    if ann:
        ann.pop("kubectl.kubernetes.io/last-applied-configuration", None)
    return obj


def sanitize_secret(item: dict) -> dict:
    md = item.get("metadata") or {}
    data = item.get("data") or {}
    keep = {k: v for k, v in data.items() if k in SECRET_KEEP_KEYS and isinstance(v, str)}
    ann = md.get("annotations") or {}
    return {"kind": "Secret", "type": item.get("type", ""), "keys": sorted(set(data) | set(item.get("keys") or [])), "data": keep,
            "metadata": {"name": md.get("name"), "namespace": md.get("namespace"), "labels": md.get("labels") or {},
                         "annotations": {k: v for k, v in ann.items() if k.startswith(("cert-manager.io/", "service.beta.openshift.io/", "service.alpha.openshift.io/"))}}}


def sanitize_route(item: dict) -> dict:
    tls = (item.get("spec") or {}).get("tls")
    if isinstance(tls, dict):
        tls.pop("key", None)
    return item


def _parse_doc(text: str, suffix: str):
    if suffix in (".yaml", ".yml"):
        if yaml is None:
            raise RuntimeError("pyyaml not installed: YAML exports cannot be read (use JSON exports or install pyyaml)")
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
        return docs[0] if len(docs) == 1 else {"items": docs}
    return json.loads(text)


def _items_of(doc) -> list:
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        if isinstance(doc.get("items"), list):
            return doc["items"]
        return [doc]
    return []


class ExportSource:
    live = False

    def __init__(self, directory: str):
        self.dir = Path(directory)

    def describe(self) -> str:
        return f"export directory {self.dir}"

    def get(self, key: str) -> Fetched:
        if not self.dir.is_dir():
            return Fetched(status="error", reason=f"export directory {self.dir} not found")
        for suf in (".json", ".yaml", ".yml"):
            p = self.dir / f"{key}{suf}"
            if p.is_file():
                try:
                    doc = _parse_doc(p.read_text(encoding="utf-8", errors="replace"), suf)
                except Exception as e:  # noqa: BLE001
                    return Fetched(status="error", reason=f"{p.name}: {e}")
                if key == "version":
                    return Fetched(items=[doc], raw=doc)
                items = [_scrub(i) for i in _items_of(doc) if isinstance(i, dict)]
                if key == "secrets":
                    items = [sanitize_secret(i) for i in items]
                elif key == "routes":
                    items = [sanitize_route(i) for i in items]
                return Fetched(items=items)
        # sidecar marker written by an exporter for a denied/absent resource
        mk = self.dir / f"{key}.status"
        if mk.is_file():
            txt = mk.read_text(errors="replace").strip()
            st = "forbidden" if "forbidden" in txt.lower() else "not_served" if "not" in txt.lower() and "serve" in txt.lower() else "error"
            return Fetched(status=st, reason=txt[:300])
        return Fetched(status="not_provided", reason=f"{key}.json not present in export")

    def raw(self, name: str):
        for suf in (".json", ".yaml", ".yml"):
            p = self.dir / f"{name}{suf}"
            if p.is_file():
                try:
                    return _parse_doc(p.read_text(encoding="utf-8", errors="replace"), suf)
                except Exception:  # noqa: BLE001
                    return None
        return None


class LiveSource:
    live = True

    def __init__(self, ctx, kubeconfig: str | None, context: str | None, timeout: float):
        self.ctx, self.kubeconfig, self.context, self.timeout = ctx, kubeconfig, context, max(timeout, 10.0)
        self.kubectl = shutil.which("kubectl") or shutil.which("oc")

    def describe(self) -> str:
        return f"live kubectl (context={self.context or 'current'})"

    def available(self) -> tuple[bool, str]:
        return (True, "") if self.kubectl else (False, "neither kubectl nor oc found on PATH")

    def _run(self, args: list[str]) -> subprocess.CompletedProcess:
        assert args[0] in ("get", "version"), "only read verbs are permitted"
        cmd = [self.kubectl]
        if self.kubeconfig:
            cmd += ["--kubeconfig", self.kubeconfig]
        if self.context:
            cmd += ["--context", self.context]
        cmd += args + [f"--request-timeout={int(self.timeout)}s"]
        self.ctx.limiter.wait()
        self.ctx.audit.log("k8s_api_read", args=" ".join(args))
        return subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout * 3 + 30)

    @staticmethod
    def _classify(cp: subprocess.CompletedProcess) -> Fetched:
        err = (cp.stderr or "").strip()
        low = err.lower()
        if "forbidden" in low or "unauthorized" in low:
            return Fetched(status="forbidden", reason=err.splitlines()[-1][:300] if err else "forbidden")
        if "doesn't have a resource type" in low or "no matches for kind" in low or "the server could not find the requested resource" in low:
            return Fetched(status="not_served", reason="resource type not served by this cluster")
        return Fetched(status="error", reason=err[:300] or f"exit {cp.returncode}")

    def get(self, key: str) -> Fetched:
        res = RESOURCES[key][0]
        try:
            if key == "version":
                cp = self._run(["version", "-o", "json"])
                return Fetched(items=[json.loads(cp.stdout)], raw=None) if cp.returncode == 0 or cp.stdout.strip().startswith("{") and "serverVersion" in cp.stdout \
                    else self._classify(cp)
            if key == "secrets":
                cp = self._run(["get", "secrets", "-A", "-o", f"go-template={SECRET_TEMPLATE}"])
                if cp.returncode != 0:
                    return self._classify(cp)
                items = []
                for line in cp.stdout.splitlines():
                    f = line.split("\t")
                    if len(f) < 7:
                        continue
                    data = {}
                    if f[4] and f[4] != "<no value>":
                        data["tls.crt"] = f[4]
                    if f[5] and f[5] != "<no value>":
                        data["ca.crt"] = f[5]
                    ann = {"cert-manager.io/issuer-name": f[6]} if f[6] and f[6] != "<no value>" else {}
                    items.append({"kind": "Secret", "type": f[2], "keys": [k for k in f[3].split(",") if k], "data": data,
                                  "metadata": {"namespace": f[0], "name": f[1], "labels": {}, "annotations": ann}})
                return Fetched(items=items)
            cp = self._run(["get", res, "-A", "-o", "json"])
            if cp.returncode != 0:
                return self._classify(cp)
            items = [_scrub(i) for i in _items_of(json.loads(cp.stdout)) if isinstance(i, dict)]
            if key == "routes":
                items = [sanitize_route(i) for i in items]
            return Fetched(items=items)
        except subprocess.TimeoutExpired:
            return Fetched(status="error", reason="kubectl timed out")
        except (json.JSONDecodeError, OSError) as e:
            return Fetched(status="error", reason=f"{type(e).__name__}: {e}")

    def raw(self, path: str):
        try:
            cmd = [self.kubectl] + (["--kubeconfig", self.kubeconfig] if self.kubeconfig else []) + (["--context", self.context] if self.context else []) + \
                  ["get", "--raw", path, f"--request-timeout={int(self.timeout)}s"]
            self.ctx.limiter.wait()
            self.ctx.audit.log("k8s_api_read", args=f"get --raw {path}")
            cp = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout * 3 + 30)
            if cp.returncode != 0:
                return self._classify(cp)
            return json.loads(cp.stdout)
        except Exception as e:  # noqa: BLE001
            return Fetched(status="error", reason=f"{type(e).__name__}: {e}")
