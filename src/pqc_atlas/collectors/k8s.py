"""Kubernetes / OpenShift cryptographic discovery (read-only, least privilege).

Visibility is tracked per PLANE and never collapsed:
  control_plane - API server / etcd / controller-manager / scheduler / kubelet config / secrets encryption / SA signing / CAs
  workload      - controllers, pods, containers, images, env/args, mounted certs, sidecars
  node          - OS crypto libs, runtime, kubelet/node certs, host TLS/SSH (ONLY via an authorised node root / agent bundle)
  underlying_infrastructure - cloud LBs, disks, KMS/HSM, hypervisor (outside the cluster API)
Reaching the API proves none of node/underlying visibility, so a cluster is never 'assessed' on API reachability.

Nothing here mutates the cluster: no exec, no DaemonSet, no apply. See k8s_load.py for the read-only boundary.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

from .. import kb
from ..model import Asset, Observation, make_asset
from . import x509
from .base import Ctx
from .certs import cert_observations
from .k8s_load import ENV_KEEP, RESOURCES, ExportSource, LiveSource, Fetched

try:
    import yaml  # type: ignore
except Exception:  # noqa: BLE001
    yaml = None

CP_PREFIX = {"kube-apiserver": "kube-apiserver", "etcd": "etcd", "kube-controller-manager": "kube-controller-manager", "kube-scheduler": "kube-scheduler"}
CP_NAMESPACES = {"kube-system", "openshift-kube-apiserver", "openshift-etcd", "openshift-kube-controller-manager", "openshift-kube-scheduler"}
MESH_IMAGES = (("istio/proxyv2", "istio"), ("proxyv2", "istio"), ("linkerd2-proxy", "linkerd"), ("envoyproxy/envoy", "envoy"), ("consul-dataplane", "consul"), ("cilium/cilium-envoy", "cilium"))
MANAGED_HINTS = (("-eks-", "eks"), ("-gke.", "gke"), ("-aks", "aks"))
PROVIDER_ID_DIST = (("aws://", "eks"), ("gce://", "gke"), ("azure://", "aks"))
TLS_ARG_KEYS = ("tls-min-version", "min-tls-version", "tls-version", "tls-cipher-suites", "cipher-suites", "tls-cipher-list", "ssl-protocols", "ssl-ciphers",
                "tls-curve-preferences", "ecdh-curves", "ssl-ecdh-curve", "tls-max-version", "tlsMinVersion", "tls-min-v")
OS_PROFILES = {"Old": "TLSv1.0", "Intermediate": "TLSv1.2", "Modern": "TLSv1.3"}
ENC_PROVIDERS = {"aescbc": ("AES", {"key_bits": 256, "mode": "CBC"}, True, "AES-CBC, PKCS#7 padding, no authentication; key stored in the encryption config file on control-plane nodes"),
                 "aesgcm": ("AES", {"key_bits": 256, "mode": "GCM"}, True, "AES-GCM with static keys; requires manual key rotation (nonce reuse risk after ~2^32 writes)"),
                 "secretbox": ("XSalsa20-Poly1305", {"key_bits": 256}, True, "XSalsa20-Poly1305; key stored in the encryption config file"),
                 "kms": (None, {}, False, "KMS provider: envelope encryption with a DEK per object wrapped by an external KMS key"),
                 "identity": ("NULL-CIPHER", {}, False, "identity provider = NO encryption at rest")}
PLANES = ("control_plane", "workload", "node", "underlying_infrastructure")


# ------------------------------------------------------------------ helpers
def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def meta(i: dict) -> tuple[str, str]:
    m = i.get("metadata") or {}
    return m.get("namespace") or "", m.get("name") or ""


def norm_tlsver(v: str) -> str | None:
    m = re.search(r"(?i)(?:version)?\s*tls\s*v?\s*1(?:[._]?([0-3]))?\b", v or "")
    if m:
        return f"TLSv1.{m.group(1) or '0'}"
    m = re.fullmatch(r"\s*1\.([0-3])\s*", v or "")
    return f"TLSv1.{m.group(1)}" if m else None


def parse_flags(argv: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for a in argv or []:
        if isinstance(a, str) and a.startswith("--"):
            k, _, v = a[2:].partition("=")
            out[k] = v if _ else "true"
    return out


def flags_from_manifest_text(text: str) -> dict[str, str]:
    """kubeadm static-pod manifests list one `- --flag=value` per line; works without a YAML parser."""
    argv = []
    for m in re.finditer(r"^\s*-\s*['\"]?(--[\w.-]+(?:=[^\n'\"]*)?)['\"]?\s*$", text, re.M):
        argv.append(m.group(1))
    return parse_flags(argv)


def b64pem(v: str) -> bytes | None:
    try:
        return base64.b64decode(v + "=" * (-len(v) % 4), validate=False)
    except Exception:  # noqa: BLE001
        return None


class KReport:
    """Per-cluster accounting. Serialised into cluster asset context['k8s']."""

    def __init__(self, name: str):
        self.d = {"name": name, "identity": {}, "distribution": "unknown", "managed_control_plane": None, "counts": {}, "components": [],
                  "resource_access": {}, "rbac_inaccessible": [], "managed_unavailable": [], "excluded_by_policy": [], "unknown": [],
                  "images": {"unique": 0, "inspected": 0, "references": []}, "running_workloads_inspected": 0, "termination_points": [],
                  "unprobed_endpoints": [], "findings_summary": {}, "visibility": {}}

    def comp(self, plane: str, domain: str, name: str, status: str, source: str = "", detail: str = ""):
        assert plane in PLANES, plane
        self.d["components"].append({"plane": plane, "domain": domain, "component": name, "status": status, "source": source, "detail": detail})

    def unknown(self, what: str, why: str):
        self.d["unknown"].append({"item": what, "reason": why})


# ------------------------------------------------------------------ emit helpers
class Emitter:
    def __init__(self, ctx: Ctx, cluster: Asset, loc_prefix: str):
        self.ctx, self.cluster, self.pfx = ctx, cluster, loc_prefix
        self._assets: dict[tuple, Asset] = {}
        self.count = 0

    def asset(self, kind: str, ns: str, name: str, type_: str = "k8s_resource", **ident) -> Asset:
        key = (type_, kind, ns, name)
        a = self._assets.get(key)
        if a is None:
            a = self.ctx.add_asset(make_asset(type_, f"{kind}/{ns + '/' if ns else ''}{name}", self.cluster.id, kind=kind, namespace=ns, resource_name=name,
                                              cluster=self.cluster.name, **ident), "k8s.api")
            self._assets[key] = a
        return a

    def obs(self, asset: Asset, cat: str, algo: str, loc: str, title: str, *, kind="confirmed_configured", state="configured", role="", params=None, api="",
            attrs=None, lim=None, snippet=None, method="k8s.api", detail=None):
        self.count += 1
        if algo == "INTERNAL-PLAINTEXT-HOP":
            attrs = {**(attrs or {}), "classical_flags": [("medium", "hop is not encrypted by this component; protection (mesh/CNI/network controls) was not observed")]}
        base_lim = ["Kubernetes API/manifests show configuration, not the algorithm negotiated by a running process"] if kind != "confirmed_observed" else []
        self.ctx.emit(Observation(asset_id=asset.id, category=cat, algorithm=algo, method=method, evidence_kind=kind, location=f"{self.pfx}:{loc}", usage_state=state, role=role,
                                  params=params or {}, api=api, title=title, attrs=attrs or {}, limitations=base_lim + (lim or []), snippet=snippet, detail=detail or {}))

    def tls_version(self, a: Asset, loc: str, v: str, src: str, kind="confirmed_configured", lim=None, api="tls.min_version", setting="minimum"):
        nv = norm_tlsver(v)
        if not nv:
            self.obs(a, "protocol", f"unparsed-tls-version:{v}", loc, f"Unrecognised TLS version value '{v}' in {src}", kind="heuristic", api=api, attrs={"ambiguous": True})
            return
        self.obs(a, "protocol", nv, loc, f"{setting.capitalize()} TLS version {nv} configured by {src}", kind=kind, api=api, attrs={"protocol_version": nv, "setting": setting}, lim=lim)

    def suites(self, a: Asset, loc: str, names: list[str], src: str, kind="confirmed_configured", lim=None):
        enc_seen, kex_seen = {}, {}
        for n in names:
            n = n.strip()
            if not n:
                continue
            d = kb.decompose_cipher_suite(n)
            if d.get("enc"):
                enc_seen.setdefault(d["enc"], (d.get("enc_params") or {}, []))[1].append(n)
            if d.get("kex") and not d.get("tls13"):
                kex_seen.setdefault(d["kex"], []).append(n)
        for enc, (p, ns) in enc_seen.items():
            algo, params = kb.normalize(enc, "encryption")
            self.obs(a, "symmetric", algo if algo != kb.UNKNOWN else enc, loc, f"Cipher suites in {src} allow {enc} ({len(ns)} suite(s))", kind=kind, role="encryption",
                     params={**params, **p}, api=f"tls.cipher_suite:{enc}", attrs={"suites": ns[:12]}, lim=lim)
        for kex, ns in kex_seen.items():
            algo = {"ECDHE": "ECDH", "DHE": "DH", "RSA": "RSA"}.get(kex)
            if not algo:
                continue
            ttl = f"Cipher suites in {src} allow {kex} key exchange" + (" (static RSA key transport: no forward secrecy)" if kex == "RSA" else "")
            self.obs(a, "key_establishment", algo, loc, ttl, kind=kind, role="key_establishment", api=f"tls.kex:{kex}", attrs={"suites": ns[:12], "forward_secret": kex != "RSA"}, lim=lim)

    def groups(self, a: Asset, loc: str, items: list[str], src: str, kind="confirmed_configured"):
        for g in items:
            g = g.strip()
            if not g:
                continue
            algo, params = kb.normalize(g, "key_establishment")
            self.obs(a, "key_establishment", algo if algo != kb.UNKNOWN else g, loc, f"Key-exchange group/curve '{g}' configured in {src}", kind=kind, role="key_establishment",
                     params=params, api=f"tls.group:{g}", attrs={"protocol": "tls"})

    def tls_args(self, a: Asset, loc: str, fl: dict[str, str], src: str):
        for k, v in fl.items():
            kl = k.lower()
            if kl in ("tls-min-version", "min-tls-version", "tls-version", "tls-max-version") and v:
                self.tls_version(a, loc, v, src, setting="maximum" if "max" in kl else "minimum", api=f"flag:{k}")
            elif kl in ("tls-cipher-suites", "cipher-suites", "ssl-ciphers", "tls-cipher-list") and v:
                self.suites(a, loc, re.split(r"[,:]", v), src)
            elif kl in ("tls-curve-preferences", "ecdh-curves", "ssl-ecdh-curve") and v:
                self.groups(a, loc, re.split(r"[,:]", v), src)
            elif kl == "ssl-protocols" and v:
                for p in v.split():
                    self.tls_version(a, loc, p, src, api="flag:ssl-protocols", setting="enabled")


# ------------------------------------------------------------------ analyses
def env_findings(E: Emitter, a: Asset, loc: str, env: dict[str, str], src: str):
    g = env.get("GODEBUG", "")
    if g:
        kv = dict(x.split("=", 1) for x in g.split(",") if "=" in x)
        if kv.get("tlsmlkem") == "0":
            E.obs(a, "key_establishment", "X25519MLKEM768", loc, f"Hybrid ML-KEM TLS group disabled by GODEBUG=tlsmlkem=0 ({src})", state="supported_not_enabled", role="key_establishment",
                  api="env:GODEBUG:tlsmlkem=0", attrs={"pqc_disabled_by_config": True}, lim=["Go TLS enables the hybrid group by default in recent Go versions only if the binary was built with one; this setting forces it off"])
        if kv.get("tlsrsakex") == "1":
            E.obs(a, "key_establishment", "RSA", loc, f"Static RSA key exchange re-enabled by GODEBUG=tlsrsakex=1 ({src})", role="key_establishment", api="env:GODEBUG:tlsrsakex", attrs={"forward_secret": False})
        if kv.get("tls10server") == "1":
            E.tls_version(a, loc, "TLSv1.0", f"GODEBUG=tls10server=1 ({src})", api="env:GODEBUG:tls10server", setting="enabled")
        if kv.get("tls3des") == "1":
            E.obs(a, "symmetric", "3DES", loc, f"3DES cipher suites re-enabled by GODEBUG=tls3des=1 ({src})", role="encryption", api="env:GODEBUG:tls3des")
        if kv.get("x509sha1") == "1":
            E.obs(a, "hash", "SHA-1", loc, f"SHA-1 certificate signatures accepted via GODEBUG=x509sha1=1 ({src})", role="signature", api="env:GODEBUG:x509sha1", attrs={"security_context": "signature"})
    for k in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"):
        v = env.get(k, "")
        for m in re.finditer(r"-Djdk\.tls\.(?:client|server)\.protocols=([\w.,]+)", v):
            for p in m.group(1).split(","):
                E.tls_version(a, loc, p, f"{k} ({src})", api="env:jdk.tls.protocols", setting="enabled")
        m = re.search(r"-Djdk\.tls\.namedGroups=([\w.,]+)", v)
        if m:
            E.groups(a, loc, m.group(1).split(","), f"{k} jdk.tls.namedGroups ({src})")
    if env.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0" or env.get("PYTHONHTTPSVERIFY") == "0":
        E.obs(a, "config", "TLS-VERIFY-DISABLED", loc, f"TLS certificate verification disabled via environment ({src})", api="env:verify_disabled", attrs={"security_context": "authentication"})
    no = env.get("NODE_OPTIONS", "")
    m = re.search(r"--tls-min-v(1\.[0-3])", no)
    if m:
        E.tls_version(a, loc, "TLSv" + m.group(1), f"NODE_OPTIONS ({src})", api="env:NODE_OPTIONS")


def container_facts(spec: dict) -> list[dict]:
    out = []
    for kind, key in (("container", "containers"), ("init", "initContainers"), ("ephemeral", "ephemeralContainers")):
        for c in spec.get(key) or []:
            env = {}
            names = []
            for e in c.get("env") or []:
                n = e.get("name", "")
                names.append(n)
                if n in ENV_KEEP and isinstance(e.get("value"), str):
                    env[n] = e["value"]
            argv = list(c.get("command") or []) + list(c.get("args") or [])
            out.append({"name": c.get("name"), "kind": kind, "image": c.get("image", ""), "argv": argv, "env": env, "env_names": names,
                        "mounts": [m.get("mountPath") for m in c.get("volumeMounts") or []],
                        "privileged": bool((c.get("securityContext") or {}).get("privileged"))})
    return out


def mesh_of(image: str, name: str) -> str | None:
    for needle, mesh in MESH_IMAGES:
        if needle in image.lower():
            return mesh
    return {"istio-proxy": "istio", "linkerd-proxy": "linkerd"}.get(name)


class Cluster:
    def __init__(self, ctx: Ctx, t: dict):
        self.ctx, self.t = ctx, t
        self.name = t.get("name") or t.get("context") or "cluster"
        self.asset = ctx.add_asset(make_asset("k8s_cluster", self.name, None, context=t.get("context", ""), source=t.get("mode", "export")), "k8s.api")
        for k in ("criticality", "retention_years", "sensitivity"):
            if k in t:
                self.asset.context[k] = t[k]
        self.R = KReport(self.name)
        self.E = Emitter(ctx, self.asset, f"k8s:{self.name}")
        self.D: dict[str, Fetched] = {}
        self.src = None
        self.excl_ns = set(t.get("exclude_namespaces", [])) | set(ctx.scope.raw.get("exclusions", {}).get("k8s_namespaces", []))
        self.certs_seen: dict[str, Asset] = {}
        self.cert_occ: dict[str, int] = {}
        self.cp_ok: list[str] = []
        self.cp_missing: list[tuple[str, str]] = []
        self.managed = False
        self.dist = t.get("distribution", "unknown")
        self.is_openshift = False
        self.nodes_inspected: dict[str, bool] = {}
        self.endpoints_probed = 0
        self.cni = None
        self.cni_encryption_known = False
        self.jwks_seen = False
        self.root_ca_seen = False
        self.storage_unknown = 0
        self.storage_total = 0

    # -- loading ---------------------------------------------------------
    def items(self, key: str) -> list[dict]:
        f = self.D.get(key)
        return f.items if f and f.ok else []

    def ok(self, key: str) -> bool:
        f = self.D.get(key)
        return bool(f and f.ok)

    def load(self):
        for key, (res, plane, optional) in RESOURCES.items():
            f = self.src.get(key)
            if f.ok and key not in ("version",):
                kept = []
                for i in f.items:
                    ns, _ = meta(i)
                    if ns and ns in self.excl_ns:
                        continue
                    kept.append(i)
                dropped = len(f.items) - len(kept)
                if dropped:
                    self.R.d["excluded_by_policy"].append({"resource": res, "namespaces": sorted(self.excl_ns), "objects_not_analysed": dropped})
                f.items = kept
            self.D[key] = f
            n = len(f.items) if f.ok else 0
            self.R.d["resource_access"][key] = {"resource": res, "status": f.status, "count": n, "reason": f.reason}
            if f.status == "forbidden":
                self.R.d["rbac_inaccessible"].append({"resource": res, "reason": f.reason})
            elif f.status == "error":
                self.R.d["unknown"].append({"item": res, "reason": f"read error: {f.reason}"})
        for ns in sorted(self.excl_ns):
            self.R.d["excluded_by_policy"].append({"namespace": ns, "reason": "excluded by scope policy: no objects from this namespace were analysed"})

    # -- identity / distribution -----------------------------------------
    def identify(self):
        v = self.D["version"]
        info = (v.items[0] if v.ok and v.items else {}) or {}
        sv = info.get("serverVersion") or info
        git = sv.get("gitVersion", "") if isinstance(sv, dict) else ""
        self.R.d["identity"] = {"server_version": git, "platform": sv.get("platform") if isinstance(sv, dict) else None, "go_version": sv.get("goVersion") if isinstance(sv, dict) else None}
        self.asset.identifiers["server_version"] = git
        d = self.dist
        if d == "unknown":
            for needle, nm in MANAGED_HINTS:
                if needle in git:
                    d = nm
            if d == "unknown":
                pid = next((n.get("spec", {}).get("providerID", "") for n in self.items("nodes") if n.get("spec", {}).get("providerID")), "")
                for pre, nm in PROVIDER_ID_DIST:
                    if pre in pid and not self.items("os_clusterversion"):
                        d = nm
                        self.R.d["identity"]["distribution_basis"] = f"inferred from node providerID ({pre}...) and absence of OpenShift APIs; may be a self-managed cluster on that cloud"
        if self.ok("os_clusterversion") and self.items("os_clusterversion"):
            d = "openshift"
            cv = self.items("os_clusterversion")[0]
            self.R.d["identity"]["openshift_version"] = (cv.get("status") or {}).get("desired", {}).get("version")
        if d == "unknown" and (self.ok("routes") or self.ok("os_clusteroperators")) and (self.items("routes") or self.items("os_clusteroperators")):
            d = "openshift"
        self.is_openshift = d == "openshift"
        self.dist = d
        infra = (self.items("os_infrastructure") or [{}])[0].get("status") or {}
        topo = infra.get("controlPlaneTopology")
        self.managed = d in ("eks", "gke", "aks") or topo == "External" or bool(self.t.get("managed_control_plane"))
        self.R.d["distribution"] = d
        self.R.d["managed_control_plane"] = self.managed
        if infra.get("platformStatus"):
            self.R.d["identity"]["platform"] = (infra["platformStatus"] or {}).get("type")
        self.asset.identifiers["distribution"] = d

    # -- certificates ----------------------------------------------------
    def cert_pem(self, parent: Asset, der_list: list[bytes], where: str, kind="confirmed_observed", trust=False, extra=None):
        for der in der_list:
            h = sha(der)
            self.cert_occ[h] = self.cert_occ.get(h, 0) + 1
            if h in self.certs_seen:
                continue
            self.certs_seen[h] = parent
            cert_observations(self.ctx, parent, der, f"{self.E.pfx}:{where}", "k8s.identity", kind=kind, usage="configured", extra_attrs={"cluster": self.name, **(extra or {})},
                              limitations=["certificate read from the Kubernetes API; this proves the key/signature algorithm of the certificate, not the algorithms negotiated by services that present it"])

    def certs_from_configmaps_and_webhooks(self):
        parent = self.E.asset("TrustBundles", "", "cluster-configmap-trust-bundles")
        n = 0
        for cm in self.items("configmaps"):
            ns, name = meta(cm)
            for k, v in (cm.get("data") or {}).items():
                if isinstance(v, str) and "BEGIN CERTIFICATE" in v:
                    ders = x509.pem_certs(v)
                    if ders:
                        n += len(ders)
                        if name == "kube-root-ca.crt":
                            self.root_ca_seen = True
                        self.cert_pem(parent if len(ders) > 3 else self.E.asset("ConfigMap", ns, name), ders, f"configmap/{ns}/{name}[{k}]", trust=len(ders) > 3,
                                      extra={"source_kind": "ConfigMap", "trust_tags": ["cluster_ca"] if name == "kube-root-ca.crt" else []})
        for key in ("validatingwebhookconfigurations", "mutatingwebhookconfigurations"):
            for w in self.items(key):
                _, name = meta(w)
                for h in w.get("webhooks") or []:
                    cb = (h.get("clientConfig") or {}).get("caBundle")
                    if cb:
                        raw = b64pem(cb)
                        if raw:
                            ders = x509.pem_certs(raw.decode("latin-1", "ignore"))
                            self.cert_pem(self.E.asset(key[:-1], "", name), ders, f"{key}/{name}", extra={"source_kind": "webhook caBundle"})
        for s in self.items("apiservices"):
            cb = (s.get("spec") or {}).get("caBundle")
            if cb:
                raw = b64pem(cb)
                if raw:
                    self.cert_pem(self.E.asset("APIService", "", meta(s)[1]), x509.pem_certs(raw.decode("latin-1", "ignore")), f"apiservices/{meta(s)[1]}", extra={"source_kind": "APIService caBundle"})
        parent.context["certs_in_bundles"] = n

    def tls_secrets(self):
        n = 0
        for s in self.items("secrets"):
            ns, name = meta(s)
            data = s.get("data") or {}
            ders = []
            if "tls.crt" in data:
                raw = b64pem(data["tls.crt"])
                ders = x509.pem_certs(raw.decode("latin-1", "ignore")) if raw else []
            ca = []
            for k in ("ca.crt", "ca-bundle.crt", "service-ca.crt", "tls-ca-bundle.pem"):
                if k in data:
                    raw = b64pem(data[k])
                    if raw:
                        ca += x509.pem_certs(raw.decode("latin-1", "ignore"))
            if not ders and not ca:
                continue
            n += 1
            ann = (s.get("metadata") or {}).get("annotations") or {}
            extra = {"source_kind": "Secret", "secret_type": s.get("type"), "cert_manager_issuer": ann.get("cert-manager.io/issuer-name"),
                     "key_management": "private key stored in a Kubernetes Secret (readable by anyone with Secret get in the namespace; etcd encryption applies)",
                     "key_in_secret": "tls.key" in (s.get("keys") or [])}
            a = self.E.asset("Secret", ns, name)
            if ders:
                self.cert_pem(a, ders[:1], f"secret/{ns}/{name}[tls.crt]", extra=extra)
                if len(ders) > 1:
                    self.cert_pem(a, ders[1:], f"secret/{ns}/{name}[tls.crt chain]", extra={**extra, "trust_tags": ["chain"]})
            if ca:
                self.cert_pem(a, ca, f"secret/{ns}/{name}[ca]", extra={**extra, "trust_tags": ["ca_bundle"]})
        self.R.d["counts"]["tls_secrets"] = n

    # -- control plane ---------------------------------------------------
    def apply_component_flags(self, comp: str, fl: dict[str, str], src: str, where: str):
        a = self.E.asset("ControlPlane", "", comp)
        self.E.tls_args(a, where, fl, f"{comp} {src}")
        if comp == "kube-apiserver":
            if fl.get("encryption-provider-config"):
                self.encryption_cfg_path = fl["encryption-provider-config"]
                self.E.obs(a, "config", "secrets-encryption-provider-config", where, f"kube-apiserver has --encryption-provider-config={fl['encryption-provider-config']}; file content not visible from the API",
                           kind="confirmed_configured", state="configured", api="flag:encryption-provider-config", attrs={"ambiguous": True, "key_management": "see encryption config file (node-local)"},
                           lim=["the algorithm (aescbc/aesgcm/secretbox/kms/identity) is defined inside the config file; supply it via node inspection or target.encryption_config"])
            if fl.get("oidc-issuer-url"):
                algs = (fl.get("oidc-signing-algs") or "RS256").split(",")
                for al in algs:
                    algo, params = kb.normalize(al, "signature")
                    self.E.obs(a, "signature", algo if algo != kb.UNKNOWN else al, where, f"OIDC authentication accepts {al} ID-token signatures (issuer {fl['oidc-issuer-url']})",
                               role="signature", params=params, api=f"flag:oidc-signing-algs:{al}", attrs={"vendor": "external IdP", "key_management": "IdP-held signing key"},
                               kind="confirmed_configured" if fl.get("oidc-signing-algs") else "inferred",
                               lim=[] if fl.get("oidc-signing-algs") else ["--oidc-signing-algs not set: Kubernetes default (RS256) applies; the IdP may sign with others only if accepted"])
            if fl.get("service-account-signing-key-file"):
                self.R.d["identity"]["sa_issuer"] = fl.get("service-account-issuer")
            ke = fl.get("etcd-servers", "")
            if ke.startswith("http://"):
                self.E.obs(a, "config", "PLAINTEXT-TRANSPORT", where, "kube-apiserver --etcd-servers uses http:// (no TLS to etcd)", api="flag:etcd-servers", attrs={"security_context": "confidentiality"})
            if "kubelet-certificate-authority" not in fl:
                self.E.obs(a, "config", "TLS-VERIFY-DISABLED", where, "kube-apiserver has no --kubelet-certificate-authority: kubelet serving certificates are not verified (CIS 1.2.5)",
                           kind="inferred", api="flag:kubelet-certificate-authority:absent", attrs={"security_context": "authentication"},
                           lim=["inferred from the ABSENCE of the flag in the pod command line; it may be set through a configuration file not visible here"])
        if comp == "etcd":
            for k in ("listen-client-urls", "advertise-client-urls"):
                if fl.get(k, "").startswith("http://") and "127.0.0.1" not in fl.get(k, ""):
                    self.E.obs(a, "config", "PLAINTEXT-TRANSPORT", where, f"etcd {k} is plaintext http:// on a non-loopback address", api=f"flag:{k}", attrs={"security_context": "confidentiality"})
            if fl.get("auto-tls") == "true" or fl.get("peer-auto-tls") == "true":
                self.E.obs(a, "certificate", "self-signed-auto-tls", where, "etcd uses --auto-tls/--peer-auto-tls (self-signed, unmanaged certificates)", kind="confirmed_configured", api="flag:auto-tls", attrs={"ambiguous": True},
                           lim=["certificate algorithm is chosen by etcd at start-up and not recorded in the API"])
            if fl.get("client-cert-auth") != "true":
                self.R.unknown("etcd client certificate authentication", "--client-cert-auth not observed as true in the pod command line")
        if comp == "kube-controller-manager" and fl.get("cluster-signing-key-file"):
            self.R.d["identity"]["cluster_signing_key_file"] = fl["cluster-signing-key-file"]

    def control_plane(self):
        found: dict[str, bool] = {c: False for c in CP_PREFIX}
        for p in self.items("pods"):
            ns, name = meta(p)
            if ns not in CP_NAMESPACES:
                continue
            for c in container_facts(p.get("spec") or {}):
                comp = next((k for k in CP_PREFIX if c["argv"] and Path(c["argv"][0]).name == k or c["name"] == k), None)
                if not comp:
                    continue
                fl = parse_flags(c["argv"])
                if not fl and comp != "kube-scheduler":
                    # OpenShift passes flags via config files in ConfigMaps; those are parsed in openshift_config
                    pass
                found[comp] = True
                self.apply_component_flags(comp, fl, f"pod {ns}/{name}", f"pod/{ns}/{name}")
        for comp, ok in found.items():
            if ok:
                self.cp_ok.append(comp)
        if self.is_openshift:
            self.openshift_config(found)
        for comp, ok in found.items():
            if not ok and comp not in self.cp_ok:
                if self.managed:
                    self.R.d["managed_unavailable"].append({"component": comp, "reason": f"{self.dist}: control plane is run by the provider/hosted; its flags, certificates and encryption settings are not exposed by the Kubernetes API"})
                    self.R.comp("control_plane", "control_plane", comp, "unavailable_managed", "k8s.api", "managed control plane")
                    self.cp_missing.append((comp, "managed control plane"))
                else:
                    why = "no static/mirror pod visible (RBAC on kube-system/openshift-* pods, or not a kubeadm-style cluster)" if self.ok("pods") else "pods not readable"
                    self.R.comp("control_plane", "control_plane", comp, "not_assessed", "k8s.api", why)
                    self.cp_missing.append((comp, why))
            else:
                self.R.comp("control_plane", "control_plane", comp, "assessed", "k8s.api", "command-line flags read from the mirror pod; config-file settings are not visible")
        self.secrets_encryption()
        self.sa_signing()
        self.cluster_cas()
        self.kubelet_config()
        self.webhooks_and_apiservices()

    def openshift_config(self, found: dict[str, bool]):
        a = self.E.asset("ControlPlane", "", "kube-apiserver")
        # serving config rendered into a ConfigMap
        for cm in self.items("configmaps"):
            ns, name = meta(cm)
            if ns == "openshift-kube-apiserver" and name == "config":
                txt = (cm.get("data") or {}).get("config.yaml", "")
                try:
                    cfg = json.loads(txt)
                except ValueError:
                    cfg = yaml.safe_load(txt) if (yaml and txt) else {}
                si = (cfg or {}).get("servingInfo") or {}
                if si.get("minTLSVersion"):
                    self.E.tls_version(a, "configmap/openshift-kube-apiserver/config", si["minTLSVersion"], "openshift-kube-apiserver servingInfo", api="servingInfo.minTLSVersion")
                if si.get("cipherSuites"):
                    self.E.suites(a, "configmap/openshift-kube-apiserver/config", si["cipherSuites"], "openshift-kube-apiserver servingInfo")
                args = (cfg or {}).get("apiServerArguments") or {}
                fl = {k: (v[0] if isinstance(v, list) and v else str(v)) for k, v in args.items()}
                self.apply_component_flags("kube-apiserver", fl, "openshift rendered config", "configmap/openshift-kube-apiserver/config")
                found["kube-apiserver"] = True
                found["etcd"] = found["etcd"]
        for ns_ in ("openshift-etcd",):
            for cm in self.items("configmaps"):
                ns, name = meta(cm)
                if ns == ns_ and name == "etcd-pod":
                    txt = (cm.get("data") or {}).get("pod.yaml", "")
                    fl = flags_from_manifest_text(txt) if txt else {}
                    if fl:
                        self.apply_component_flags("etcd", fl, "etcd-pod configmap", "configmap/openshift-etcd/etcd-pod")
                        found["etcd"] = True
        for obj in self.items("os_apiserver"):
            tp = (obj.get("spec") or {}).get("tlsSecurityProfile")
            self.os_profile(self.E.asset("ControlPlane", "", "openshift-apiserver-profile"), "apiservers.config.openshift.io/cluster", tp, "OpenShift API server")
            enc = ((obj.get("spec") or {}).get("encryption") or {}).get("type", "")
            self.os_encryption(enc, "apiservers.config.openshift.io/cluster")
        for ic in self.items("ingresscontrollers"):
            ns, name = meta(ic)
            self.os_profile(self.E.asset("IngressController", ns, name), f"ingresscontroller/{ns}/{name}", (ic.get("spec") or {}).get("tlsSecurityProfile"), f"IngressController {name}")
            self.R.comp("control_plane", "networking", f"ingresscontroller/{name}", "assessed", "k8s.api", "TLS security profile read from spec")
        for kc in self.items("os_kubeletconfigs"):
            _, name = meta(kc)
            spec = (kc.get("spec") or {})
            kcfg = spec.get("kubeletConfig") or {}
            a2 = self.E.asset("KubeletConfig", "", name)
            if kcfg.get("tlsMinVersion"):
                self.E.tls_version(a2, f"kubeletconfig/{name}", kcfg["tlsMinVersion"], f"KubeletConfig {name}", api="kubeletConfig.tlsMinVersion")
            if kcfg.get("tlsCipherSuites"):
                self.E.suites(a2, f"kubeletconfig/{name}", kcfg["tlsCipherSuites"], f"KubeletConfig {name}")
            if spec.get("tlsSecurityProfile"):
                self.os_profile(a2, f"kubeletconfig/{name}", spec["tlsSecurityProfile"], f"KubeletConfig {name}")
            self.kubelet_cr_seen = True

    def os_profile(self, a: Asset, loc: str, tp, src: str):
        if not tp:
            self.E.tls_version(a, loc, "TLSv1.2", f"{src} (no tlsSecurityProfile set: platform default, documented as the Intermediate profile)", kind="inferred", api="tlsSecurityProfile:default",
                               lim=["profile is unset in the API object; the effective default is defined by the OpenShift release and was not observed"])
            return
        typ = tp.get("type") or "Intermediate"
        if typ == "Custom":
            cu = tp.get("custom") or {}
            if cu.get("minTLSVersion"):
                self.E.tls_version(a, loc, cu["minTLSVersion"], f"{src} Custom profile", api="tlsSecurityProfile.custom.minTLSVersion")
            if cu.get("ciphers"):
                self.E.suites(a, loc, cu["ciphers"], f"{src} Custom profile")
        else:
            v = OS_PROFILES.get(typ)
            if v:
                self.E.tls_version(a, loc, v, f"{src} TLS profile '{typ}'", api=f"tlsSecurityProfile:{typ}",
                                   lim=["the minimum version/cipher list behind a named profile is defined by the OpenShift release; verify for your version, and probe the endpoint to observe actual behaviour"])
        self.R.unknown(f"{src} post-quantum key-exchange groups", "TLS security profiles select versions and ciphers but do not enable or disable post-quantum groups; probe the endpoint (authorised) to observe the negotiated group")

    def os_encryption(self, enc: str, loc: str):
        a = self.E.asset("ControlPlane", "", "etcd-encryption-at-rest")
        mp = {"aescbc": "aescbc", "aesgcm": "aesgcm", "identity": "identity", "": "identity"}
        prov = mp.get(enc)
        if prov is None:
            self.E.obs(a, "data_at_rest", f"unknown-encryption-type:{enc}", loc, f"OpenShift etcd encryption type '{enc}' is not recognised", kind="confirmed_configured", attrs={"ambiguous": True}, api="apiserver.encryption")
            return
        self.emit_provider(a, prov, loc, "OpenShift apiserver.spec.encryption.type" + (" (empty = off)" if enc == "" else ""),
                           {"key_management": "OpenShift-managed keys stored as Secrets in openshift-config-managed (inside the cluster, not an external KMS)", "key_control": "kubernetes_managed"})
        self.encryption_known = True

    def emit_provider(self, a: Asset, prov: str, loc: str, src: str, attrs: dict, extra_title: str = ""):
        algo, params, local_key, note = ENC_PROVIDERS[prov]
        if prov == "kms":
            self.E.obs(a, "data_at_rest", "AES", loc, f"Secrets encryption at rest via KMS provider ({src}); DEK algorithm defined by the plugin", params={"key_bits": 256}, kind="confirmed_configured", role="encryption",
                       api="encryption.kms", attrs={**attrs, "key_wrapping": True, "key_control": attrs.get("key_control", "external_kms"), "ambiguous": False},
                       lim=["KMS v2 uses AES-GCM DEKs; the wrapping algorithm/key type is chosen inside the external KMS plugin and is not visible here"])
            return
        self.E.obs(a, "data_at_rest", algo, loc, f"Secrets encryption at rest: {prov} ({src}) - {note}", params=params, role="encryption", api=f"encryption.{prov}",
                   attrs={**attrs, "key_wrapping": False, "security_context": "confidentiality"} if prov == "identity" else {**attrs, "key_wrapping": False})

    def secrets_encryption(self):
        a = self.E.asset("ControlPlane", "", "etcd-encryption-at-rest")
        if getattr(self, "encryption_known", False):
            self.R.comp("control_plane", "storage", "secrets-encryption-at-rest", "assessed", "k8s.api", "OpenShift apiserver.spec.encryption.type")
            self.cp_ok.append("secrets-encryption-at-rest")
            return
        cfgp = self.t.get("encryption_config")
        text = None
        if cfgp and Path(cfgp).is_file():
            text = Path(cfgp).read_text(errors="replace")
        elif getattr(self, "node_encryption_text", None):
            text = self.node_encryption_text
        if text:
            self.parse_encryption_config(a, text, cfgp or "node-local encryption config")
            self.R.comp("control_plane", "storage", "secrets-encryption-at-rest", "assessed", "node/export file", "EncryptionConfiguration parsed; key material was NOT read")
            self.cp_ok.append("secrets-encryption-at-rest")
            return
        if self.managed:
            self.R.d["managed_unavailable"].append({"component": "secrets-encryption-at-rest", "reason": f"{self.dist}: envelope-encryption/KMS settings are visible only through the cloud provider API (e.g. describe-cluster), not the Kubernetes API"})
            self.R.comp("control_plane", "storage", "secrets-encryption-at-rest", "unavailable_managed", "", "provider-managed; use the cloud inventory")
            self.cp_missing.append(("secrets-encryption-at-rest", "managed"))
        else:
            why = "EncryptionConfiguration lives on control-plane nodes; provide target.encryption_config or node access" + (
                f" (kube-apiserver references {self.encryption_cfg_path})" if getattr(self, "encryption_cfg_path", None) else " (no --encryption-provider-config flag observed: secrets may be stored unencrypted in etcd, but absence of the flag was only observed if the apiserver pod was readable)")
            self.R.comp("control_plane", "storage", "secrets-encryption-at-rest", "not_assessed", "", why)
            self.cp_missing.append(("secrets-encryption-at-rest", why))
            self.R.unknown("etcd secrets encryption at rest", why)

    def parse_encryption_config(self, a: Asset, text: str, src: str):
        provs = []
        if yaml:
            try:
                doc = yaml.safe_load(text) or {}
                for res in doc.get("resources") or []:
                    for p in res.get("providers") or []:
                        for k, v in p.items():
                            provs.append((k, v, res.get("resources")))
            except Exception:  # noqa: BLE001
                provs = []
        if not provs:
            for m in re.finditer(r"^\s*-\s*(aescbc|aesgcm|secretbox|kms|identity)\s*:", text, re.M):
                provs.append((m.group(1), None, None))
        if not provs:
            self.E.obs(a, "data_at_rest", "unparsed-encryption-config", src, "EncryptionConfiguration present but no providers could be parsed", attrs={"ambiguous": True}, kind="heuristic", api="encryption.parse")
            return
        first = provs[0][0]
        for i, (k, v, res) in enumerate(provs):
            if k not in ENC_PROVIDERS:
                continue
            writer = i == 0
            attrs = {"key_management": "static key in config file on control-plane nodes" if ENC_PROVIDERS[k][2] else ("external KMS plugin" if k == "kms" else "none"),
                     "key_control": "kubernetes_managed" if ENC_PROVIDERS[k][2] else ("external_kms" if k == "kms" else "none"), "provider_order": i, "writes_with_this_provider": writer, "resources": res}
            if k == "kms" and isinstance(v, dict):
                attrs["kms_name"] = v.get("name")
                attrs["kms_endpoint"] = v.get("endpoint")
            if not writer:
                attrs["read_only_fallback"] = True
            self.emit_provider(a, k, "encryption-config", f"EncryptionConfiguration provider #{i + 1}{' (used for new writes)' if writer else ' (read fallback)'}", attrs)
        if first == "identity":
            self.R.unknown("etcd secrets encryption at rest", "first provider is 'identity': new Secrets are written unencrypted")

    def sa_signing(self):
        doc = self.src.raw("/openid/v1/jwks" if self.src.live else "jwks")
        a = self.E.asset("ControlPlane", "", "serviceaccount-token-signing")
        if not doc or isinstance(doc, Fetched) or not isinstance(doc, dict) or not doc.get("keys"):
            why = doc.reason if isinstance(doc, Fetched) else "JWKS not available (RBAC system:service-account-issuer-discovery, or not exported)"
            self.R.comp("control_plane", "identity", "serviceaccount-token-signing", "not_assessed" if not self.managed else "unavailable_managed", "k8s.api", why)
            self.cp_missing.append(("serviceaccount-token-signing", why))
            self.R.unknown("service-account token signing algorithm", why)
            return
        for k in doc["keys"]:
            kty, alg = k.get("kty"), k.get("alg")
            params, algo = {}, kb.UNKNOWN
            if kty == "RSA":
                nb = b64pem(k.get("n", "").replace("-", "+").replace("_", "/"))
                bits = (len(nb.lstrip(b"\x00")) * 8) if nb else None
                algo, params = "RSA", ({"key_bits": bits} if bits else {})
            elif kty == "EC":
                crv = k.get("crv", "")
                algo, params = "ECDSA", {"curve": crv, "key_bits": int(re.sub(r"\D", "", crv) or 0) or None}
            elif kty == "OKP":
                algo = "Ed25519" if k.get("crv") == "Ed25519" else kb.UNKNOWN
            self.E.obs(a, "signature", algo if algo != kb.UNKNOWN else f"jwk:{kty}:{alg}", "openid/v1/jwks", f"Service-account tokens are verifiable with a {kty} key (alg {alg}, kid {str(k.get('kid'))[:12]})",
                       role="signature", params={x: y for x, y in params.items() if y}, api="sa.jwks", kind="confirmed_configured", attrs={"jwt_alg": alg, "key_management": "API-server signing key file (node-local)",
                                                                                                                                            "security_context": "authentication"},
                       lim=["public verification key published by the API server; shows the key type in rotation, not which tokens are minted or consumed (workload-identity federation relies on it)"])
        self.jwks_seen = True
        self.R.comp("control_plane", "identity", "serviceaccount-token-signing", "assessed", "k8s.api /openid/v1/jwks", "verification key type/size observed; private key never accessed")
        self.cp_ok.append("serviceaccount-token-signing")

    def cluster_cas(self):
        if self.root_ca_seen:
            self.R.comp("control_plane", "identity", "cluster-root-CA", "assessed", "k8s.api kube-root-ca.crt", "public certificate parsed (key + signature algorithm)")
            self.cp_ok.append("cluster-root-CA")
        else:
            self.R.comp("control_plane", "identity", "cluster-root-CA", "not_assessed", "", "kube-root-ca.crt ConfigMap not readable/provided")
            self.cp_missing.append(("cluster-root-CA", "kube-root-ca.crt not readable"))
        for c in self.items("csrs"):
            pass
        signers = sorted({(c.get("spec") or {}).get("signerName", "") for c in self.items("csrs")} - {""})
        if signers:
            self.R.d["identity"]["csr_signers"] = signers

    def kubelet_config(self):
        nodes = self.items("nodes")
        cfgs = 0
        for n in nodes:
            _, name = meta(n)
            doc = self.src.raw(f"configz-{name}") if not self.src.live else None
            if self.src.live and self.t.get("kubelet_configz"):
                doc = self.src.raw(f"/api/v1/nodes/{name}/proxy/configz")
                if isinstance(doc, Fetched):
                    doc = None
            if doc and isinstance(doc, dict):
                kc = doc.get("kubeletconfig", doc)
                self.parse_kubelet(self.E.asset("Kubelet", "", name), kc, f"configz/{name}")
                cfgs += 1
                self.nodes_kubelet_cfg.add(name)
        if getattr(self, "kubelet_cr_seen", False) or cfgs:
            pass

    def parse_kubelet(self, a: Asset, kc: dict, where: str):
        if kc.get("tlsMinVersion"):
            self.E.tls_version(a, where, kc["tlsMinVersion"], "kubelet configuration", api="kubelet.tlsMinVersion")
        if kc.get("tlsCipherSuites"):
            self.E.suites(a, where, kc["tlsCipherSuites"], "kubelet configuration")
        au = kc.get("authentication") or {}
        if (au.get("anonymous") or {}).get("enabled"):
            self.R.unknown(f"kubelet {a.name} anonymous auth", "anonymous authentication enabled (not cryptographic, noted for transport-trust context)")
        if not kc.get("serverTLSBootstrap") and not kc.get("tlsCertFile"):
            self.E.obs(a, "certificate", "self-signed-kubelet-serving-cert", where, "kubelet serving certificate is self-signed (serverTLSBootstrap=false, no tlsCertFile)", kind="inferred", api="kubelet.serverTLSBootstrap:false",
                       attrs={"ambiguous": True}, lim=["algorithm of the self-signed certificate is chosen by the kubelet and is not recorded in the configuration"])
        if kc.get("rotateCertificates") is False:
            self.R.unknown(f"kubelet {a.name} certificate rotation", "rotateCertificates=false: long-lived kubelet client certificates hinder algorithm migration")

    def webhooks_and_apiservices(self):
        n = len(self.items("validatingwebhookconfigurations")) + len(self.items("mutatingwebhookconfigurations"))
        self.R.d["counts"]["admission_webhooks"] = n

    # -- workloads --------------------------------------------------------
    def workloads(self):
        pods = self.items("pods")
        controllers = []
        for key, kind in (("deployments", "Deployment"), ("statefulsets", "StatefulSet"), ("daemonsets", "DaemonSet"), ("jobs", "Job"), ("cronjobs", "CronJob")):
            for w in self.items(key):
                spec = (w.get("spec") or {})
                tpl = (spec.get("jobTemplate", {}).get("spec", {}).get("template") if kind == "CronJob" else spec.get("template")) or {}
                controllers.append((kind, w, tpl.get("spec") or {}))
        images: dict[str, dict] = {}
        tls_secret_names = {(meta(s)[0], meta(s)[1]) for s in self.items("secrets") if s.get("type") == "kubernetes.io/tls"}
        owned = set()
        for p in pods:
            for o in (p.get("metadata") or {}).get("ownerReferences") or []:
                owned.add(((meta(p)[0]), o.get("kind"), o.get("name")))
        digests: dict[str, str] = {}
        running: dict[str, int] = {}
        for p in pods:
            ns, name = meta(p)
            for cs in ((p.get("status") or {}).get("containerStatuses") or []) + ((p.get("status") or {}).get("initContainerStatuses") or []):
                if cs.get("imageID"):
                    digests[cs.get("image", "")] = cs["imageID"]
                    running[cs.get("image", "")] = running.get(cs.get("image", ""), 0) + 1
        sidecars: dict[str, int] = {}
        priv = 0
        nconts = 0

        def handle(kind: str, ns: str, name: str, spec: dict, src: str):
            nonlocal priv, nconts
            a = self.E.asset(kind, ns, name, type_="k8s_workload")
            vols = {v.get("name"): v for v in spec.get("volumes") or []}
            for c in container_facts(spec):
                nconts += 1
                img = c["image"]
                images.setdefault(img, {"image": img, "digest_pinned": "@sha256:" in img, "running_digest": digests.get(img), "workloads": []})["workloads"].append(f"{ns}/{kind}/{name}")
                loc = f"{src}/containers/{c['name']}"
                m = mesh_of(img, c["name"] or "")
                if m:
                    sidecars[m] = sidecars.get(m, 0) + 1
                    a.context.setdefault("mesh_sidecar", m)
                if c["privileged"]:
                    priv += 1
                fl = parse_flags(c["argv"])
                tf = {k: v for k, v in fl.items() if k.lower() in TLS_ARG_KEYS}
                is_cp = ns in CP_NAMESPACES and c["argv"] and Path(c["argv"][0]).name in CP_PREFIX
                if tf and not is_cp:
                    self.E.tls_args(a, loc, tf, f"container {c['name']} args")
                if c["env"]:
                    env_findings(self.E, a, loc, c["env"], f"container {c['name']} env")
            for v in vols.values():
                sn = (v.get("secret") or {}).get("secretName")
                if sn and (ns, sn) in tls_secret_names:
                    a.context.setdefault("mounted_tls_secrets", []).append(sn)

        for kind, w, spec in controllers:
            ns, name = meta(w)
            handle(kind, ns, name, spec, f"{kind.lower()}/{ns}/{name}")
        orphan = 0
        for p in pods:
            ns, name = meta(p)
            refs = (p.get("metadata") or {}).get("ownerReferences") or []
            if not refs or all(r.get("kind") == "Node" for r in refs):
                handle("Pod", ns, name, p.get("spec") or {}, f"pod/{ns}/{name}")
                orphan += 1
        self.R.d["counts"].update(pods=len(pods), controllers=len(controllers), unmanaged_pods=orphan, containers=nconts, privileged_containers=priv, namespaces=len(self.items("namespaces")),
                                  nodes=len(self.items("nodes")))
        self.R.d["counts"]["mesh_sidecars"] = sidecars
        self.images = images
        self.R.d["images"]["unique"] = len(images)
        self.R.d["images"]["references"] = [{"image": k, "digest_pinned": v["digest_pinned"], "running_digest": v["running_digest"], "used_by": len(v["workloads"]), "inspected": False} for k, v in sorted(images.items())][:5000]
        if not self.ok("pods"):
            self.R.comp("workload", "workloads", "pods", "inaccessible" if self.D["pods"].status == "forbidden" else "not_assessed", "k8s.api", self.D["pods"].reason)
        else:
            self.R.comp("workload", "workloads", "pods/containers (spec: args, env, mounts, images)", "assessed", "k8s.api",
                        f"{len(pods)} pods, {len(controllers)} controllers. Spec-level only: runtime behaviour, loaded libraries and in-container config files are NOT observed")
        # explicit statements about what spec analysis cannot see
        self.R.unknown("crypto used inside containers", "images were not unpacked unless a tarball was supplied; static-linked or abstracted crypto and application-level choices cannot be seen from pod specs")

    def images_inspect(self):
        tars: dict[str, str] = dict(self.t.get("image_tarballs", {}))
        idir = self.t.get("image_dir")
        done = 0
        try:
            from . import image as IMG
        except Exception as e:  # noqa: BLE001
            IMG = None
            self.ctx.note(f"image collector unavailable: {e}")
        for ref, info in list(self.images.items()):
            path = tars.get(ref)
            if not path and idir:
                cand = Path(idir) / (re.sub(r"[^A-Za-z0-9_.-]+", "_", ref) + ".tar")
                path = str(cand) if cand.is_file() else None
            if path and IMG:
                try:
                    IMG.scan_image(self.ctx, ref, path, parent=self.asset, digest=info.get("running_digest"))
                    done += 1
                    for r in self.R.d["images"]["references"]:
                        if r["image"] == ref:
                            r["inspected"] = True
                except Exception as e:  # noqa: BLE001
                    self.ctx.note(f"image inspection failed for {ref}: {e}")
        self.R.d["images"]["inspected"] = done
        n = len(self.images)
        status = "assessed" if n and done == n else "partially_assessed" if done else "not_assessed"
        self.R.comp("workload", "images", "container images", status, "image tarballs", f"{done}/{n} unique images unpacked and scanned; the rest were enumerated only (registry pulls are not performed)")

    # -- networking -------------------------------------------------------
    def networking(self):
        pts = self.R.d["termination_points"]
        hosts: set[str] = set()
        for ing in self.items("ingresses"):
            ns, name = meta(ing)
            ann = (ing.get("metadata") or {}).get("annotations") or {}
            a = self.E.asset("Ingress", ns, name)
            tls = (ing.get("spec") or {}).get("tls") or []
            rules = [r.get("host") for r in (ing.get("spec") or {}).get("rules") or [] if r.get("host")]
            backend = (ann.get("nginx.ingress.kubernetes.io/backend-protocol") or ann.get("alb.ingress.kubernetes.io/backend-protocol") or "").upper()
            passthrough = ann.get("nginx.ingress.kubernetes.io/ssl-passthrough") == "true"
            for h in rules or ["*"]:
                tls_for = any(h in (t.get("hosts") or []) or not t.get("hosts") for t in tls)
                if passthrough:
                    term, be = "passthrough", True
                elif tls_for:
                    be = backend in ("HTTPS", "GRPCS")
                    term = "reencrypt" if be else "edge"
                else:
                    term, be = "none", False
                pts.append({"kind": "Ingress", "namespace": ns, "name": name, "host": h, "termination": term, "backend_encrypted": be,
                            "note": {"edge": "TLS ends at the ingress controller; controller->pod hop is plaintext", "reencrypt": "TLS ends at the ingress controller and is re-established to the backend",
                                     "passthrough": "TLS is not terminated by the ingress; the backend presents its own certificate", "none": "no TLS configured for this host (plaintext HTTP)"}[term]})
                if term == "none":
                    self.E.obs(a, "config", "PLAINTEXT-TRANSPORT", f"ingress/{ns}/{name}", f"Ingress host {h} has no TLS configuration: traffic is unencrypted", api="ingress.no_tls", attrs={"security_context": "confidentiality", "exposure_hint": "ingress"})
                elif term == "edge":
                    self.E.obs(a, "config", "INTERNAL-PLAINTEXT-HOP", f"ingress/{ns}/{name}", f"Ingress host {h}: TLS terminated at the controller, controller-to-backend hop is unencrypted", kind="inferred", api="ingress.edge_termination",
                               attrs={"security_context": "confidentiality"}, lim=["a service mesh or CNI encryption layer may protect this hop; not determined here"])
                if h != "*":
                    hosts.add(h)
            for key, val in ann.items():
                kk = key.rsplit("/", 1)[-1]
                if kk in ("ssl-protocols",):
                    for p in val.split():
                        self.E.tls_version(a, f"ingress/{ns}/{name}", p, f"ingress annotation {kk}", api=f"annotation:{kk}", setting="enabled")
                if kk in ("ssl-ciphers",):
                    self.E.suites(a, f"ingress/{ns}/{name}", re.split(r"[:,]", val), f"ingress annotation {kk}")
        for r in self.items("routes"):
            ns, name = meta(r)
            spec = r.get("spec") or {}
            tls = spec.get("tls") or {}
            term = tls.get("termination") or "none" if tls else "none"
            a = self.E.asset("Route", ns, name)
            h = spec.get("host", "")
            be = term in ("reencrypt", "passthrough")
            pts.append({"kind": "Route", "namespace": ns, "name": name, "host": h, "termination": term, "backend_encrypted": be,
                        "insecure_edge_policy": tls.get("insecureEdgeTerminationPolicy"),
                        "note": {"edge": "TLS ends at the router; router->pod hop is plaintext", "reencrypt": "TLS ends at the router and is re-established to the pod",
                                 "passthrough": "router does not terminate TLS", "none": "no TLS on this route (plaintext HTTP)"}[term]})
            if term == "none":
                self.E.obs(a, "config", "PLAINTEXT-TRANSPORT", f"route/{ns}/{name}", f"Route {h} has no TLS: traffic is unencrypted", api="route.no_tls", attrs={"security_context": "confidentiality"})
            elif term == "edge":
                self.E.obs(a, "config", "INTERNAL-PLAINTEXT-HOP", f"route/{ns}/{name}", f"Route {h}: edge-terminated, router-to-pod hop is unencrypted", kind="inferred", api="route.edge_termination",
                           attrs={"security_context": "confidentiality"}, lim=["a CNI/mesh layer such as OVN IPsec may protect this hop; not determined here"])
            if tls.get("insecureEdgeTerminationPolicy") == "Allow":
                self.E.obs(a, "config", "PLAINTEXT-TRANSPORT", f"route/{ns}/{name}", f"Route {h} allows plaintext HTTP alongside TLS (insecureEdgeTerminationPolicy=Allow)", api="route.insecure_allow", attrs={"security_context": "confidentiality"})
            for k in ("certificate", "caCertificate", "destinationCACertificate"):
                if tls.get(k):
                    self.cert_pem(a, x509.pem_certs(tls[k]), f"route/{ns}/{name}[{k}]", extra={"source_kind": "Route", "trust_tags": ["ca_bundle"] if k != "certificate" else []})
            if h:
                hosts.add(h)
        for g in self.items("gateways"):
            ns, name = meta(g)
            a = self.E.asset("Gateway", ns, name)
            for l in (g.get("spec") or {}).get("listeners") or []:
                prot = l.get("protocol", "")
                tlsm = (l.get("tls") or {}).get("mode", "")
                term = "passthrough" if tlsm == "Passthrough" else "edge" if prot in ("HTTPS", "TLS") else "none" if prot in ("HTTP", "TCP") else "unknown"
                pts.append({"kind": "Gateway", "namespace": ns, "name": name, "host": l.get("hostname", "*"), "termination": term, "backend_encrypted": None,
                            "note": "Gateway API listener; backend leg depends on the route/backendTLSPolicy (not evaluated)"})
                if term == "none" and prot == "HTTP":
                    self.E.obs(a, "config", "PLAINTEXT-TRANSPORT", f"gateway/{ns}/{name}", f"Gateway listener {l.get('name')} is plain HTTP", api="gateway.http_listener", attrs={"security_context": "confidentiality"})
                opts = (l.get("tls") or {}).get("options") or {}
                for k, v in opts.items():
                    if "min" in k.lower() and "version" in k.lower():
                        self.E.tls_version(a, f"gateway/{ns}/{name}", str(v), f"Gateway listener option {k}", api=f"gateway.option:{k}")
        for s in self.items("services"):
            sp = s.get("spec") or {}
            ann = (s.get("metadata") or {}).get("annotations") or {}
            if sp.get("type") == "LoadBalancer":
                ns, name = meta(s)
                tlsann = {k: v for k, v in ann.items() if any(t in k for t in ("ssl-cert", "ssl-negotiation-policy", "backend-protocol", "ssl-ports", "tls-ports", "certificate"))}
                pts.append({"kind": "Service(LoadBalancer)", "namespace": ns, "name": name, "host": "", "termination": "cloud_lb" if tlsann else "tcp_passthrough_or_none", "backend_encrypted": None,
                            "annotations": {k: v[:120] for k, v in tlsann.items()}, "note": "TLS (if any) is terminated by the cloud load balancer: its TLS policy is provider-managed and outside this cluster's API" if tlsann else "no TLS annotations: L4 balancing, TLS is whatever the pods serve"})
        for cm in self.items("configmaps"):
            ns, name = meta(cm)
            d = cm.get("data") or {}
            if ("nginx" in name and ("ingress" in name or "configuration" in name)) or "ssl-protocols" in d:
                a = self.E.asset("ConfigMap", ns, name)
                fl = {k: v for k, v in d.items() if k in ("ssl-protocols", "ssl-ciphers", "ssl-ecdh-curve")}
                self.E.tls_args(a, f"configmap/{ns}/{name}", fl, f"ingress-nginx ConfigMap {name}")
                self.R.comp("workload", "networking", f"ingress-nginx config {ns}/{name}", "assessed", "k8s.api", "TLS settings read from ConfigMap")
        self.mesh()
        self.cni_detect()
        npols = {meta(n)[0] for n in self.items("networkpolicies")}
        nss = {meta(n)[1] for n in self.items("namespaces")}
        self.R.d["counts"]["networkpolicies"] = len(self.items("networkpolicies"))
        self.R.d["counts"]["namespaces_without_networkpolicy"] = len(nss - npols - self.excl_ns)
        self.R.d["hosts_for_probing"] = sorted(hosts)
        pe = self.t.get("probe_endpoints", False)
        if pe and hosts:
            from . import netprobe
            for h in sorted(hosts):
                try:
                    netprobe.scan_endpoint(self.ctx, h, 443, "tls")
                    self.endpoints_probed += 1
                except Exception as e:  # noqa: BLE001
                    self.ctx.note(f"probe {h}: {e}")
        else:
            for h in sorted(hosts):
                self.R.d["unprobed_endpoints"].append({"host": h, "reason": "probe_endpoints not enabled for this cluster target" if not pe else "no hosts"})
        core_ok = all(self.ok(k) for k in ("ingresses", "services", "networkpolicies"))
        self.R.comp("workload", "networking", "ingress/routes/gateways/services (termination points)", "assessed" if core_ok else "partially_assessed", "k8s.api",
                    f"{len(pts)} termination points derived from objects; negotiated algorithms observed only for probed hosts ({self.endpoints_probed} probed)")
        self.net_core_ok = core_ok

    def mesh(self):
        pa = self.items("istio_peerauth")
        dr = self.items("istio_destrules")
        for p in pa:
            ns, name = meta(p)
            mode = ((p.get("spec") or {}).get("mtls") or {}).get("mode", "UNSET")
            a = self.E.asset("PeerAuthentication", ns, name)
            if mode in ("DISABLE", "PERMISSIVE"):
                self.E.obs(a, "config", "INTERNAL-PLAINTEXT-HOP" if mode == "PERMISSIVE" else "PLAINTEXT-TRANSPORT", f"peerauthentication/{ns}/{name}", f"Istio PeerAuthentication mTLS mode {mode}: plaintext service-to-service traffic is accepted", api=f"istio.mtls:{mode}",
                           attrs={"security_context": "confidentiality"}, kind="confirmed_configured", lim=["PERMISSIVE accepts both mTLS and plaintext; actual use depends on client sidecars"])
            self.R.d["counts"].setdefault("istio_peerauth_modes", {})[mode] = self.R.d["counts"].get("istio_peerauth_modes", {}).get(mode, 0) + 1
        for d in dr:
            ns, name = meta(d)
            tl = ((d.get("spec") or {}).get("trafficPolicy") or {}).get("tls") or {}
            if tl.get("mode") == "DISABLE":
                self.E.obs(self.E.asset("DestinationRule", ns, name), "config", "PLAINTEXT-TRANSPORT", f"destinationrule/{ns}/{name}", "Istio DestinationRule disables TLS to the destination", api="istio.dr_tls_disable", attrs={"security_context": "confidentiality"})
            if tl.get("mode") in ("SIMPLE", "MUTUAL") and tl.get("insecureSkipVerify"):
                self.E.obs(self.E.asset("DestinationRule", ns, name), "config", "TLS-VERIFY-DISABLED", f"destinationrule/{ns}/{name}", "Istio DestinationRule skips server certificate verification", api="istio.dr_skip_verify", attrs={"security_context": "authentication"})
            if tl.get("minProtocolVersion") or tl.get("cipherSuites"):
                a = self.E.asset("DestinationRule", ns, name)
                if tl.get("minProtocolVersion"):
                    self.E.tls_version(a, f"destinationrule/{ns}/{name}", tl["minProtocolVersion"], "Istio DestinationRule", api="istio.minProtocolVersion")
        for cm in self.items("configmaps"):
            ns, name = meta(cm)
            if name == "istio" and "mesh" in (cm.get("data") or {}):
                txt = cm["data"]["mesh"]
                a = self.E.asset("MeshConfig", ns, name)
                for m in re.finditer(r"minProtocolVersion:\s*(\S+)", txt):
                    self.E.tls_version(a, f"configmap/{ns}/{name}", m.group(1), "Istio meshConfig", api="istio.mesh.minProtocolVersion")
                m = re.search(r"ecdhCurves:\s*\n((?:\s+-\s*\S+\n?)+)", txt)
                if m:
                    self.E.groups(a, f"configmap/{ns}/{name}", re.findall(r"-\s*(\S+)", m.group(1)), "Istio meshConfig ecdhCurves")
                self.R.comp("workload", "networking", "istio meshConfig", "assessed", "k8s.api", "TLS defaults read from the istio ConfigMap")
        meshes = self.R.d["counts"].get("mesh_sidecars") or {}
        if meshes:
            for m, n in meshes.items():
                self.R.unknown(f"{m} data-plane mTLS algorithms", f"{n} sidecar container(s) detected; the data-plane TLS stack (BoringSSL/rustls) and negotiated groups/suites are not observable from the API. {'Linkerd identity certificates are ECDSA P-256 per project documentation (not verified here).' if m == 'linkerd' else ''}".strip())

    def cni_detect(self):
        names = [meta(d)[1] for d in self.items("daemonsets")]
        cni = None
        for needle, nm in (("cilium", "cilium"), ("calico-node", "calico"), ("ovnkube-node", "ovn-kubernetes"), ("kube-flannel", "flannel"), ("weave-net", "weave"), ("aws-node", "aws-vpc-cni"), ("azure-cni", "azure-cni")):
            if any(needle in n for n in names):
                cni = nm
                break
        self.cni = cni
        self.R.d["identity"]["cni"] = cni
        a = self.E.asset("CNI", "", cni or "unknown")
        enc = None
        if cni == "cilium":
            for cm in self.items("configmaps"):
                ns, name = meta(cm)
                if name == "cilium-config":
                    d = cm.get("data") or {}
                    ew = str(d.get("enable-wireguard", "false")).lower() == "true"
                    ei = str(d.get("enable-ipsec", "false")).lower() == "true"
                    enc = "wireguard" if ew else "ipsec" if ei else "none"
                    self.cni_encryption_known = True
        elif cni == "calico":
            for f in self.items("calico_felix"):
                enc = "wireguard" if (f.get("spec") or {}).get("wireguardEnabled") else enc
            self.cni_encryption_known = bool(self.items("calico_felix")) or self.ok("calico_felix")
            enc = enc or ("none" if self.cni_encryption_known else None)
        elif cni == "ovn-kubernetes":
            for n in self.items("os_network"):
                ip = ((((n.get("spec") or {}).get("defaultNetwork") or {}).get("ovnKubernetesConfig") or {}).get("ipsecConfig"))
                enc = "ipsec" if ip and (ip.get("mode") != "Disabled") else "none"
                self.cni_encryption_known = True
        if enc == "wireguard":
            self.E.obs(a, "key_establishment", "X25519", "cni-config", f"{cni}: WireGuard pod-network encryption enabled (Curve25519 key exchange)", role="key_establishment", api="cni.wireguard", attrs={"protocol": "wireguard"},
                       lim=["WireGuard has no post-quantum key exchange; a pre-shared key (Rosenpass) is the usual mitigation and is not detectable here"])
            self.E.obs(a, "symmetric", "ChaCha20-Poly1305", "cni-config", f"{cni}: WireGuard data encryption ChaCha20-Poly1305", role="encryption", api="cni.wireguard.aead")
        elif enc == "ipsec":
            self.E.obs(a, "protocol", "IPsec", "cni-config", f"{cni}: IPsec pod-network encryption enabled; IKE/ESP algorithms not determinable from the API", api="cni.ipsec", attrs={"ambiguous": True, "protocol": "ipsec"})
        elif enc == "none":
            self.E.obs(a, "config", "INTERNAL-PLAINTEXT-HOP", "cni-config", f"{cni}: no pod-network encryption configured: pod-to-pod traffic on the overlay is not encrypted by the CNI", api="cni.no_encryption", attrs={"security_context": "confidentiality"},
                       lim=["application-level TLS or a service mesh may still protect individual flows"])
        else:
            self.R.unknown("pod-network (CNI) encryption", f"CNI {'not identified' if not cni else cni + ': encryption setting not readable'}")
        self.R.comp("workload", "networking", f"CNI {cni or 'unidentified'}", "assessed" if self.cni_encryption_known else "not_assessed", "k8s.api", f"overlay encryption: {enc or 'unknown'}")

    # -- storage ----------------------------------------------------------
    def storage(self):
        for sc in self.items("storageclasses"):
            _, name = meta(sc)
            prov = sc.get("provisioner", "")
            par = {str(k).lower(): str(v) for k, v in (sc.get("parameters") or {}).items()}
            a = self.E.asset("StorageClass", "", name)
            self.storage_total += 1
            enc_true = par.get("encrypted", "").lower() == "true" or par.get("encryption", "").lower() == "true" or par.get("secure", "").lower() == "true"
            kms = par.get("kmskeyid") or par.get("disk-encryption-kms-key") or par.get("diskencryptionsetid") or par.get("encryptionkmsid") or par.get("kmskey")
            if enc_true or kms:
                control = "customer_managed_kms" if kms else "provider_or_platform_default_key"
                self.E.obs(a, "data_at_rest", "AES", f"storageclass/{name}", f"StorageClass {name} ({prov}) declares volume encryption" + (" with a customer-managed KMS key" if kms else " (key not specified: provider/platform default)"),
                           params={"key_bits": 256}, role="encryption", api="storageclass.parameters.encrypted", kind="confirmed_configured",
                           attrs={"key_management": "cloud/CSI KMS" if kms else "provider-managed", "key_control": control, "key_ref_present": bool(kms), "vendor": prov, "key_wrapping": False},
                           lim=["key length/mode are those documented for the provider; the Kubernetes API holds only the request, not proof the volume is encrypted"])
            elif prov in ("pd.csi.storage.gke.io", "kubernetes.io/gce-pd"):
                self.E.obs(a, "data_at_rest", "AES", f"storageclass/{name}", f"StorageClass {name}: Google Cloud encrypts persistent disks at rest by default (provider documentation)", params={"key_bits": 256}, role="encryption", kind="declared",
                           state="declared_only", api="provider.default_encryption", attrs={"key_management": "Google-managed", "key_control": "provider_managed", "vendor": "Google Cloud", "vendor_managed": True, "key_wrapping": False},
                           lim=["declared by provider documentation; not verifiable via the Kubernetes API"])
            elif prov in ("disk.csi.azure.com", "kubernetes.io/azure-disk"):
                self.E.obs(a, "data_at_rest", "AES", f"storageclass/{name}", f"StorageClass {name}: Azure managed disks use server-side encryption with platform-managed keys by default (provider documentation)", params={"key_bits": 256}, role="encryption",
                           kind="declared", state="declared_only", api="provider.default_encryption", attrs={"key_management": "Microsoft-managed", "key_control": "provider_managed", "vendor": "Microsoft Azure", "vendor_managed": True, "key_wrapping": False},
                           lim=["declared by provider documentation; not verifiable via the Kubernetes API"])
            else:
                self.storage_unknown += 1
                self.E.obs(a, "data_at_rest", f"unknown-volume-encryption:{prov or 'unspecified'}", f"storageclass/{name}", f"StorageClass {name} ({prov or 'no provisioner'}) declares no encryption parameters; encryption at the storage layer is unknown",
                           kind="heuristic", state="unknown", api="storageclass.no_encryption_declared", attrs={"ambiguous": True, "vendor": prov},
                           lim=["absence of a parameter does not mean the volume is unencrypted (array-, account- or platform-level encryption may apply) and does not mean it is encrypted"])
        pvs = self.items("persistentvolumes")
        by_driver: dict[str, int] = {}
        for pv in pvs:
            drv = ((pv.get("spec") or {}).get("csi") or {}).get("driver") or next(iter(((pv.get("spec") or {}).keys() & {"awsElasticBlockStore", "gcePersistentDisk", "azureDisk", "nfs", "hostPath", "local", "iscsi", "rbd", "cephfs"})), "unknown")
            by_driver[drv] = by_driver.get(drv, 0) + 1
            if drv in ("nfs", "hostPath", "local", "iscsi"):
                pass
        self.R.d["counts"]["persistent_volumes"] = len(pvs)
        self.R.d["counts"]["pv_by_driver"] = by_driver
        self.R.d["counts"]["storageclasses"] = self.storage_total
        self.R.d["counts"]["csi_drivers"] = [meta(c)[1] for c in self.items("csidrivers")]
        self.R.unknown("snapshot/backup encryption", "VolumeSnapshotClass and backup tooling (Velero, cloud backup) encryption are not determinable from Kubernetes objects" + (f"; {len(self.items('volumesnapshotclasses'))} VolumeSnapshotClasses listed" if self.items("volumesnapshotclasses") else ""))
        ok = self.ok("storageclasses") and self.ok("persistentvolumes")
        status = "assessed" if ok and self.storage_unknown == 0 and self.storage_total else "partially_assessed" if ok else "not_assessed"
        self.R.comp("workload", "storage", "StorageClasses/PV/CSI", status, "k8s.api",
                    f"{self.storage_total} StorageClasses ({self.storage_unknown} with no encryption declaration), {len(pvs)} PVs. Encryption is as declared; the data layer itself is not inspected")
        self.R.comp("underlying_infrastructure", "storage", "cloud/array disk encryption and key custody", "not_assessed", "", "disk/volume encryption keys live in the cloud provider or storage array; link a cloud KMS inventory target to assess")

    # -- identity -----------------------------------------------------------
    def identity(self):
        # cert-manager
        for c in self.items("certmanager_certificates"):
            ns, name = meta(c)
            pk = (c.get("spec") or {}).get("privateKey") or {}
            alg = pk.get("algorithm")
            explicit = bool(alg)
            alg = alg or "RSA"
            size = pk.get("size") or ({"RSA": 2048, "ECDSA": 256}.get(alg))
            params = {"key_bits": size} if size else {}
            if alg == "ECDSA":
                params["curve"] = {256: "P-256", 384: "P-384", 521: "P-521"}.get(size, "P-256")
            ir = (c.get("spec") or {}).get("issuerRef") or {}
            a = self.E.asset("Certificate", ns, name)
            self.E.obs(a, "certificate", alg if alg != "Ed25519" else "Ed25519", f"certmanager/{ns}/{name}", f"cert-manager Certificate {ns}/{name} will issue {alg}{' ' + str(size) if size else ''} keys" + ("" if explicit else " (default; algorithm not set)"),
                       kind="confirmed_configured" if explicit else "inferred", role="signature", params=params, api="certmanager.privateKey",
                       attrs={"issuer": ir.get("name"), "issuer_kind": ir.get("kind"), "rotation": pk.get("rotationPolicy", "Never(default)"), "key_management": "private key stored in the named Secret", "migration_lever": "issuance policy"},
                       lim=["the key algorithm is the REQUEST; the certificate signature algorithm is decided by the issuer/CA" + ("" if explicit else "; default of RSA-2048 assumed from cert-manager documentation")])
        for key in ("certmanager_issuers", "certmanager_clusterissuers"):
            for i in self.items(key):
                ns, name = meta(i)
                typ = next(iter((i.get("spec") or {}).keys()), "unknown")
                self.R.unknown(f"cert-manager issuer {ns + '/' if ns else ''}{name} ({typ}) signature algorithm", "issuer CA key/signature algorithm is held by the issuer (ACME CA, Vault, Venafi, CA Secret) and is only visible once a certificate is issued and parsed")
        # SPIFFE/SPIRE
        for cm in self.items("configmaps"):
            ns, name = meta(cm)
            if "spire-server" in name or name == "server-config":
                conf = next((v for v in (cm.get("data") or {}).values() if "key_type" in v or "trust_domain" in v), "")
                if conf:
                    m = re.search(r'key_type\s*=\s*"([\w-]+)"', conf)
                    kt = m.group(1) if m else "ec-p256"
                    algo, params = {"ec-p256": ("ECDSA", {"curve": "P-256", "key_bits": 256}), "ec-p384": ("ECDSA", {"curve": "P-384", "key_bits": 384}),
                                    "rsa-2048": ("RSA", {"key_bits": 2048}), "rsa-4096": ("RSA", {"key_bits": 4096})}.get(kt, (kb.UNKNOWN, {}))
                    self.E.obs(self.E.asset("SPIRE", ns, name), "signature", algo if algo != kb.UNKNOWN else f"spire-key-type:{kt}", f"configmap/{ns}/{name}", f"SPIRE server SVID/CA key type {kt}" + ("" if m else " (key_type not set: SPIRE default ec-p256 per documentation)"),
                               kind="confirmed_configured" if m else "inferred", role="signature", params=params, api="spire.key_type", attrs={"workload_identity": "spiffe", "key_management": "SPIRE server KeyManager (disk/memory/plugin)"})
                    self.R.comp("workload", "identity", f"SPIRE server {ns}/{name}", "assessed", "k8s.api", "key_type read from server.conf in ConfigMap")
        # workload identity federation
        fed = {"aws_irsa": 0, "gcp_workload_identity": 0, "azure_workload_identity": 0}
        for sa in self.items("serviceaccounts"):
            ann = (sa.get("metadata") or {}).get("annotations") or {}
            fed["aws_irsa"] += "eks.amazonaws.com/role-arn" in ann
            fed["gcp_workload_identity"] += "iam.gke.io/gcp-service-account" in ann
            fed["azure_workload_identity"] += "azure.workload.identity/client-id" in ann
        self.R.d["counts"]["workload_identity_federation"] = fed
        if any(fed.values()):
            self.R.unknown("workload-identity federation trust", f"{sum(fed.values())} ServiceAccounts federate to a cloud IAM via projected SA tokens; trust relies on the cluster OIDC signing key (see service-account token signing) and the cloud verifier's algorithm support")
        # OpenShift oauth / external IdPs
        for o in self.items("os_oauth"):
            for idp in (o.get("spec") or {}).get("identityProviders") or []:
                typ = idp.get("type")
                a = self.E.asset("IdentityProvider", "", f"{idp.get('name')}({typ})")
                url = ((idp.get(typ.lower() if typ else "") or {}).get("url")) or ((idp.get("openID") or {}).get("issuer")) or ""
                if typ == "LDAP" and (idp.get("ldap") or {}).get("insecure") or (url.startswith("ldap://")):
                    self.E.obs(a, "config", "PLAINTEXT-TRANSPORT", "oauth/cluster", f"OpenShift LDAP identity provider {idp.get('name')} uses plaintext ldap:// without TLS", api="oauth.ldap_insecure", attrs={"security_context": "authentication"})
                self.R.unknown(f"IdP {idp.get('name')} ({typ}) token/assertion signature algorithms", "external IdP signing keys/algorithms are held by the IdP (SaaS/vendor-managed); only the endpoint's TLS is externally observable")
            self.R.comp("control_plane", "identity", "OpenShift OAuth identity providers", "assessed", "k8s.api", "identity provider types and transport read; IdP-side crypto is a coverage gap")
        self.image_signing()
        ok = self.jwks_seen and self.root_ca_seen and self.ok("secrets")
        self.R.comp("workload", "identity", "TLS secrets, CAs, cert-manager, SPIRE", "assessed" if ok else "partially_assessed", "k8s.api",
                    f"{self.R.d['counts'].get('tls_secrets', 0)} certificate-bearing Secrets parsed (public certificate only; private keys never read)")
        self.identity_ok = ok

    def image_signing(self):
        pols = []
        for key in ("kyverno_clusterpolicies", "kyverno_policies"):
            pols += self.items(key)
        sig_policies = 0
        for p in pols:
            for r in (p.get("spec") or {}).get("rules") or []:
                for vi in r.get("verifyImages") or []:
                    sig_policies += 1
                    for att in vi.get("attestors") or []:
                        for e in att.get("entries") or []:
                            ks = (e.get("keys") or {}).get("publicKeys")
                            if ks:
                                self.verify_key(ks, f"kyverno/{meta(p)[1]}")
                            elif e.get("keyless"):
                                self.E.obs(self.E.asset("ClusterPolicy", "", meta(p)[1]), "signature", "keyless-sigstore", f"kyverno/{meta(p)[1]}",
                                           "Kyverno verifies keyless (Fulcio/Rekor) image signatures: algorithms depend on the Fulcio CA and Rekor (typically ECDSA P-256)", kind="declared", state="declared_only", api="kyverno.keyless", attrs={"ambiguous": True},
                                           lim=["algorithms not stated in the policy"])
        for p in self.items("sigstore_imagepolicies"):
            for au in (p.get("spec") or {}).get("authorities") or []:
                sig_policies += 1
                kd = (au.get("key") or {}).get("data")
                if kd:
                    self.verify_key(kd, f"sigstore/{meta(p)[1]}")
        for p in self.items("os_imagepolicies"):
            sig_policies += 1
            pk = ((p.get("spec") or {}).get("policy") or {}).get("rootOfTrust", {}).get("publicKey", {}).get("keyData")
            if pk:
                self.verify_key(base64.b64decode(pk + "=" * (-len(pk) % 4)).decode("latin-1", "ignore") if "BEGIN" not in pk else pk, f"clusterimagepolicy/{meta(p)[1]}")
        names = " ".join(meta(w)[1] for w in self.items("validatingwebhookconfigurations") + self.items("mutatingwebhookconfigurations")).lower()
        found = [n for n in ("kyverno", "policy-controller", "gatekeeper", "connaisseur", "ratify") if n in names]
        self.R.d["identity"]["image_verification"] = {"policies_with_signature_verification": sig_policies, "admission_controllers_detected": found}
        if not sig_policies:
            self.R.unknown("image signature verification at admission", "no Kyverno/sigstore/OpenShift image-verification policy was found in the readable resources; node-level policy.json or other controllers cannot be excluded")

    def verify_key(self, pem: str, src: str):
        for der in x509.pem_public_keys(pem):
            try:
                algo, params, oid = x509.parse_spki(der)
            except Exception as e:  # noqa: BLE001
                self.ctx.note(f"{src}: public key parse failed: {e}")
                continue
            if algo == "EC-KEYTYPE":
                algo = "ECDSA"
            self.E.obs(self.E.asset("ImageVerification", "", src), "signature", algo, src, f"Image-signature verification key {algo} {params.get('curve') or params.get('key_bits') or ''} ({src})", role="signature", params=params,
                       api="image_verify.public_key", attrs={"key_management": "public key in policy; signer holds the private key", "supply_chain": True, "security_context": "supply_chain"},
                       lim=["signature algorithm of the signed artefacts is inferred from the verification key type"])

    # -- nodes ------------------------------------------------------------------
    def nodes(self):
        roots: dict[str, str] = self.t.get("node_roots", {})
        n_total = len(self.items("nodes"))
        for n in self.items("nodes"):
            _, name = meta(n)
            ni = (n.get("status") or {}).get("nodeInfo") or {}
            a = self.E.asset("Node", "", name, type_="k8s_node", os_image=ni.get("osImage"), kernel=ni.get("kernelVersion"), runtime=ni.get("containerRuntimeVersion"), kubelet=ni.get("kubeletVersion"))
            self.ctx.cov.record(a.id, "k8s.node_object", "success", "Node object read from API (OS image, kernel, runtime, kubelet version only)", plane="node")
            root = roots.get(name)
            if not root:
                self.ctx.cov.record(a.id, "k8s.node_inspection", "unsupported", "no authorised node access (node_roots/agent bundle): OS crypto libraries, runtime, kubelet/node certs, host TLS/SSH and disk encryption are NOT visible via the Kubernetes API", plane="node")
                self.nodes_inspected[name] = False
                continue
            try:
                from .host import scan_host
                host = scan_host(self.ctx, f"{self.name}/{name}", root, "offline")
                a.context["inspected_as_host"] = host.id
                self.node_k8s_files(a, Path(root), name)
                self.ctx.cov.record(a.id, "k8s.node_inspection", "success", f"node filesystem {root} inspected via the host collector (offline snapshot/authorised mount)", plane="node")
                self.nodes_inspected[name] = True
            except Exception as e:  # noqa: BLE001
                self.ctx.cov.record(a.id, "k8s.node_inspection", "failed", f"{type(e).__name__}: {e}", plane="node")
                self.nodes_inspected[name] = False
        ins = sum(self.nodes_inspected.values())
        status = "assessed" if n_total and ins == n_total else "partially_assessed" if ins else "not_assessed"
        self.R.comp("node", "node", "node OS/runtime/kubelet crypto", status, "node roots" if ins else "none", f"{ins}/{n_total} nodes inspected; Kubernetes API alone provides no visibility into the OS, container runtime or host crypto")
        if self.managed:
            self.R.comp("node", "node", "managed node images", "unavailable_managed" if not ins else status, "", "managed node pools: OS image crypto is vendor-controlled")

    def node_k8s_files(self, a: Asset, root: Path, name: str):
        mdir = root / "etc/kubernetes/manifests"
        if mdir.is_dir():
            for p in sorted(mdir.glob("*.y*ml")):
                txt = p.read_text(errors="replace")
                comp = next((k for k in CP_PREFIX if k in p.name), None)
                if comp:
                    fl = flags_from_manifest_text(txt)
                    self.apply_component_flags(comp, fl, f"static pod manifest on node {name}", f"node/{name}/{p.name}")
                    if comp not in self.cp_ok:
                        self.cp_ok.append(comp)
                    self.cp_missing = [(c, w) for c, w in self.cp_missing if c != comp]
                    ec = fl.get("encryption-provider-config")
                    if ec:
                        ep = root / ec.lstrip("/")
                        if ep.is_file():
                            self.node_encryption_text = ep.read_text(errors="replace")
        kc = root / "var/lib/kubelet/config.yaml"
        if kc.is_file() and yaml:
            try:
                doc = yaml.safe_load(kc.read_text(errors="replace")) or {}
                self.parse_kubelet(self.E.asset("Kubelet", "", name), doc, f"node/{name}/kubelet-config")
                self.nodes_kubelet_cfg.add(name)
            except Exception as e:  # noqa: BLE001
                self.ctx.note(f"kubelet config parse failed on {name}: {e}")
        elif kc.is_file():
            self.ctx.cov.record(a.id, "k8s.kubelet_config", "partial", "pyyaml not installed: kubelet config.yaml not parsed", plane="node")

    # -- driver -----------------------------------------------------------------
    def run(self):
        t = self.t
        mode = t.get("mode") or ("export" if t.get("export_dir") else "live")
        ctx = self.ctx
        self.nodes_kubelet_cfg: set[str] = set()
        if mode == "live":
            if not ctx.scope.auth.kubernetes_api:
                for m in self.required():
                    ctx.cov.record(self.asset.id, m, "excluded", "live Kubernetes API access not authorised (authorization.kubernetes_api=false)", plane="control_plane")
                ctx.audit.log("k8s_denied", cluster=self.name, reason="kubernetes_api not authorised")
                return
            ls = LiveSource(ctx, t.get("kubeconfig"), t.get("context"), ctx.scope.timeout)
            ok, why = ls.available()
            if not ok:
                for m in self.required():
                    ctx.cov.record(self.asset.id, m, "failed", why, plane="control_plane")
                return
            self.src = ls
        else:
            self.src = ExportSource(t.get("export_dir", ""))
        ctx.audit.log("k8s_scan_start", cluster=self.name, source=self.src.describe(), authorized_by=ctx.scope.auth.authorized_by)
        self.load()
        v = self.D["version"]
        if not any(f.ok for f in self.D.values()):
            reason = v.reason or "no resource could be read"
            res = "inaccessible" if v.status in ("forbidden", "not_provided") else "failed"
            for m in self.required():
                ctx.cov.record(self.asset.id, m, res, f"API unreachable or all reads denied: {reason}", plane="control_plane")
            self.finish_report()
            return
        ctx.cov.record(self.asset.id, "k8s.api_version", "success" if v.ok else "partial", "server version read" if v.ok else f"version not readable ({v.reason}); other resources were", plane="control_plane")
        steps = [("identify", self.identify), ("certs", self.certs_from_configmaps_and_webhooks), ("tls_secrets", self.tls_secrets), ("workloads", self.workloads), ("nodes_pre", lambda: None),
                 ("nodes", self.nodes), ("control_plane", self.control_plane), ("networking", self.networking), ("storage", self.storage), ("identity", self.identity), ("images", self.images_inspect)]
        failed = {}
        for name, fn in steps:
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                failed[name] = f"{type(e).__name__}: {e}"
                ctx.note(f"k8s step {name} failed on {self.name}: {e}")
        self.record_coverage(failed)
        self.finish_report()

    def required(self):
        return ["k8s.api_version", "k8s.controlplane", "k8s.workloads", "k8s.networking", "k8s.storage", "k8s.identity", "k8s.node_inspection", "k8s.runtime", "k8s.images"]

    def record_coverage(self, failed: dict):
        cov, aid = self.ctx.cov, self.asset.id

        def rec(m, res, why, plane):
            cov.record(aid, m, res, why, plane=plane)
        # control plane
        if "control_plane" in failed:
            rec("k8s.controlplane", "failed", failed["control_plane"], "control_plane")
        else:
            cps = ["kube-apiserver", "etcd", "kube-controller-manager", "kube-scheduler", "secrets-encryption-at-rest", "serviceaccount-token-signing", "cluster-root-CA"]
            missing = [c for c in cps if c not in self.cp_ok]
            nodes = self.items("nodes")
            kub_missing = [meta(n)[1] for n in nodes if meta(n)[1] not in self.nodes_kubelet_cfg] if nodes else []
            if not getattr(self, "kubelet_cr_seen", False) and kub_missing:
                missing.append(f"kubelet configuration ({len(kub_missing)} node(s))")
                self.R.comp("control_plane", "control_plane", "kubelet configuration/auth/TLS", "not_assessed" if not self.managed else "unavailable_managed", "",
                            "needs nodes/proxy configz (target.kubelet_configz=true, privileged), KubeletConfig CR, or node access")
            elif nodes:
                self.R.comp("control_plane", "control_plane", "kubelet configuration/auth/TLS", "assessed", "KubeletConfig CR/configz/node file", "")
            if not missing:
                rec("k8s.controlplane", "success", "all control-plane components assessed", "control_plane")
            elif self.cp_ok:
                rec("k8s.controlplane", "partial", "assessed: " + ", ".join(self.cp_ok) + " | NOT assessed: " + ", ".join(missing), "control_plane")
            else:
                rec("k8s.controlplane", "unsupported" if self.managed else "inaccessible", "no control-plane component settings readable: " + ", ".join(missing), "control_plane")
        wl_keys = ("pods", "deployments", "statefulsets", "daemonsets", "jobs", "cronjobs")
        st = [self.D[k].status for k in wl_keys]
        if "workloads" in failed:
            rec("k8s.workloads", "failed", failed["workloads"], "workload")
        elif all(s == "ok" for s in st):
            rec("k8s.workloads", "success", "pods and controllers read (spec-level)", "workload")
        elif any(s == "ok" for s in st):
            rec("k8s.workloads", "partial", "some workload kinds unreadable: " + ", ".join(f"{k}={self.D[k].status}" for k in wl_keys if self.D[k].status != "ok"), "workload")
        else:
            rec("k8s.workloads", "inaccessible", "no workload kinds readable", "workload")
        if "networking" in failed:
            rec("k8s.networking", "failed", failed["networking"], "workload")
        else:
            rec("k8s.networking", "success" if getattr(self, "net_core_ok", False) and self.cni_encryption_known else "partial",
                f"core network objects {'read' if getattr(self, 'net_core_ok', False) else 'incomplete'}; CNI encryption {'known' if self.cni_encryption_known else 'UNKNOWN'}; {self.endpoints_probed} endpoint(s) probed", "workload")
        if "storage" in failed:
            rec("k8s.storage", "failed", failed["storage"], "workload")
        else:
            ok = self.ok("storageclasses") and self.ok("persistentvolumes") and self.storage_unknown == 0 and self.storage_total > 0
            rec("k8s.storage", "success" if ok else "partial" if self.ok("storageclasses") else "inaccessible", f"{self.storage_unknown}/{self.storage_total} StorageClasses without declared encryption; snapshots/backups/external data not assessed", "workload")
        if "identity" in failed:
            rec("k8s.identity", "failed", failed["identity"], "workload")
        else:
            rec("k8s.identity", "success" if getattr(self, "identity_ok", False) else "partial", "SA signing key type, cluster CA and TLS secrets " + ("read" if getattr(self, "identity_ok", False) else "only partially available"), "workload")
        ins = sum(self.nodes_inspected.values())
        n = len(self.items("nodes"))
        rec("k8s.node_inspection", "success" if n and ins == n else "partial" if ins else "unsupported", f"{ins}/{n} nodes inspected through authorised node access", "node")
        rec("k8s.runtime", "partial" if self.endpoints_probed else "unsupported",
            (f"{self.endpoints_probed} externally reachable endpoint(s) actively probed; " if self.endpoints_probed else "no endpoint probed; ") + "in-pod processes, in-cluster TLS/mTLS and service-mesh traffic are NOT observed (runtime instrumentation and passive capture are platform blind spots), so this method can never be 'success'", "workload")
        ni, nu = self.R.d["images"]["inspected"], self.R.d["images"]["unique"]
        rec("k8s.images", "success" if nu and ni == nu else "partial" if ni else "unsupported", f"{ni}/{nu} unique images unpacked and scanned", "workload")

    def finish_report(self):
        R = self.R.d
        self.R.comp("underlying_infrastructure", "infrastructure", "cloud load balancers, hypervisor/hardware, cloud KMS/HSM backing keys", "not_assessed", "", "outside the Kubernetes API; assess with the cloud/host collectors and link by name")
        if self.managed:
            self.R.comp("underlying_infrastructure", "infrastructure", f"{self.dist} managed control-plane/infrastructure", "unavailable_managed", "", "operated by the provider; crypto implementation is vendor-managed (record as a vendor dependency, not as safe)")
        by_plane: dict[str, dict] = {p: {} for p in PLANES}
        for c in R["components"]:
            by_plane[c["plane"]][c["status"]] = by_plane[c["plane"]].get(c["status"], 0) + 1
        R["visibility"] = by_plane
        R["findings_summary"] = {"observations_emitted": self.E.count, "unique_certificates": len(self.certs_seen)}
        R["unique_certificates"] = len(self.certs_seen)
        R["certificate_occurrences"] = sum(self.cert_occ.values())
        self.asset.context["k8s"] = R
        self.ctx.audit.log("k8s_scan_end", cluster=self.name, observations=self.E.count)


def collect(ctx: Ctx):
    for t in ctx.scope.targets.get("kubernetes", []):
        name = t.get("name") or t.get("context") or "cluster"
        if not ctx.scope.in_shard(f"k8s:{name}"):
            continue
        try:
            Cluster(ctx, t).run()
        except Exception as e:  # noqa: BLE001
            a = ctx.add_asset(make_asset("k8s_cluster", name, None, context=t.get("context", "")), "k8s.api")
            ctx.cov.record(a.id, "k8s.api_version", "failed", f"{type(e).__name__}: {e}", plane="control_plane")
            ctx.note(f"kubernetes target {name} failed: {e}")
