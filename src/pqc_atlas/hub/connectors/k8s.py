"""Kubernetes / OpenShift live connector. Talks to the API server directly over HTTPS with a bearer token: no kubectl, oc or other program on this
machine. GET only. Output is the same per-resource shape an export directory has, so live and imported clusters go through one analysis path.

Secrets: by default Secret objects are NOT read. If the user opts in, each Secret is reduced in memory to its name, type, key names and the public
certificate fields (tls.crt, ca.crt ...); private keys and every other value are dropped before anything is stored."""
from __future__ import annotations

import re
import ssl
import time

from ...collectors import k8s_load as L
from .base import Connector, ConnectorError, Field, Http, register

PAGE = 500
MAX_ITEMS = 50000
# group versions used when API discovery is unavailable
FALLBACK_VERSIONS = {"apps": "v1", "batch": "v1", "networking.k8s.io": "v1", "storage.k8s.io": "v1", "admissionregistration.k8s.io": "v1", "apiregistration.k8s.io": "v1",
                     "certificates.k8s.io": "v1", "route.openshift.io": "v1", "operator.openshift.io": "v1", "config.openshift.io": "v1", "machineconfiguration.openshift.io": "v1",
                     "gateway.networking.k8s.io": "v1", "cert-manager.io": "v1", "security.istio.io": "v1", "networking.istio.io": "v1", "kyverno.io": "v1",
                     "policy.sigstore.dev": "v1alpha1", "snapshot.storage.k8s.io": "v1", "crd.projectcalico.org": "v1"}


def _context(cfg: dict):
    """-> (ssl context, verified?, note). A CA bundle pins trust to the cluster CA; 'no' disables verification and is recorded as a limitation."""
    if (cfg.get("verify_tls") or "yes").lower() in ("no", "false", "0", "off"):
        c = ssl.create_default_context()
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        return c, False, "TLS verification of the API server was disabled by the user: the server identity was not authenticated."
    pem = (cfg.get("ca_pem") or "").strip()
    try:
        return (ssl.create_default_context(cadata=pem) if pem else ssl.create_default_context()), True, ""
    except ssl.SSLError:
        raise ConnectorError("the CA certificate is not valid PEM") from None


def api_path(resource: str, versions: dict) -> str:
    """kubectl-style resource ('deployments.apps', 'pods') -> API list path across all namespaces."""
    name, _, group = resource.partition(".")
    if not group:
        return f"/api/v1/{name}"
    return f"/apis/{group}/{versions.get(group) or FALLBACK_VERSIONS.get(group, 'v1')}/{name}"


class Kubernetes(Connector):
    def __init__(self):
        super().__init__("kubernetes", "Kubernetes / OpenShift", "containers",
                         "Reads a cluster read-only over its API with a bearer token (list/get only: no exec, nothing installed on the cluster). Works for OpenShift too: use a token from `oc whoami -t` or a service account token. Needs no kubectl or oc on this machine.",
                         [Field("name", "Cluster name", help="Only a label for this cluster"),
                          Field("api_server", "API server address", help="For example https://api.mycluster.example.org:6443"),
                          Field("token", "Bearer token (read-only)", secret=True, help="A user token (sha256~... on OpenShift) or a service account token with get/list on the resources you want assessed"),
                          Field("ca_pem", "Cluster CA certificate (PEM)", required=False, multiline=True, help="Only needed when the API server certificate is not publicly trusted"),
                          Field("verify_tls", "Verify the API server certificate", required=False, default="yes", options=["yes", "no"]),
                          Field("include_secrets", "Read Secret objects", required=False, default="no", options=["no", "yes"],
                                help="Yes reads Secrets only to find certificates (tls.crt, ca.crt). Every other value is dropped in memory and never stored. Needs list on secrets.")],
                         import_hint="Or import the output of examples/collect_k8s_export.sh (zip it and upload).")

    def fetch(self, cfg: dict) -> dict:
        srv, tok = (cfg.get("api_server") or "").strip().rstrip("/"), (cfg.get("token") or "").strip()
        if not srv or not tok:
            raise ConnectorError("the API server address and a token are required")
        if not re.match(r"^https://[\w.\-\[\]:]+(:\d+)?$", srv) and not re.match(r"^http://(127\.0\.0\.1|localhost)(:\d+)?$", srv):
            raise ConnectorError("the API server address must look like https://host:6443")
        ctx, verified, tls_note = _context(cfg)
        h = Http(srv, {"Authorization": f"Bearer {tok}"}, tok, timeout=30, interval=0.05, ssl_context=ctx)
        out = {"format": "pqc-atlas-k8s/1", "name": (cfg.get("name") or srv.split("//", 1)[-1])[:80], "server": srv, "tls_verified": verified,
               "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "identity": {}, "resources": {}, "limitations": [tls_note] if tls_note else []}
        # 1. who am I (OpenShift) - also proves the token works before anything else is read
        try:
            me = h.get("/apis/user.openshift.io/v1/users/~")
            out["identity"] = {"user": (me.get("metadata") or {}).get("name"), "groups": me.get("groups") or [], "openshift": True}
        except ConnectorError as e:
            if e.auth and "HTTP 401" in str(e):
                raise ConnectorError("the API server rejected the token (HTTP 401)", auth=True) from None
            # 403/404: not OpenShift or not allowed to read own user object: carry on, the next calls decide
        # 2. version (often anonymous) and group versions
        try:
            out["resources"]["version"] = {"status": "ok", "items": [h.get("/version")]}
        except ConnectorError as e:
            out["resources"]["version"] = {"status": "forbidden" if e.auth else "error", "reason": str(e)}
        versions = {}
        try:
            for g in (h.get("/apis") or {}).get("groups", []):
                versions[g["name"]] = (g.get("preferredVersion") or {}).get("version") or g["versions"][0]["version"]
        except (ConnectorError, KeyError, IndexError):
            out["limitations"].append("API discovery failed: well-known group versions were assumed")
        authed = False
        for key, (res, _plane, _opt) in L.RESOURCES.items():
            if key == "version":
                continue
            if key == "secrets" and (cfg.get("include_secrets") or "no").lower() != "yes":
                out["resources"][key] = {"status": "not_requested", "reason": "Secret objects were not read (opt-in)"}
                continue
            if key.startswith(("os_", "routes", "ingresscontrollers")) and not out["identity"].get("openshift") and "route.openshift.io" not in versions:
                out["resources"][key] = {"status": "not_served", "reason": "not an OpenShift cluster"}
                continue
            try:
                items = self._list(h, api_path(res, versions))
                authed = True
                if key == "secrets":
                    items = [L.sanitize_secret(i) for i in items]
                elif key == "routes":
                    items = [L.sanitize_route(i) for i in items]
                out["resources"][key] = {"status": "ok", "items": [L._scrub(i) for i in items]}
            except ConnectorError as e:
                msg = str(e)
                if "HTTP 401" in msg:
                    raise ConnectorError("the API server rejected the token (HTTP 401)", auth=True) from None
                st = "forbidden" if "HTTP 403" in msg else "not_served" if "HTTP 404" in msg else "error"
                out["resources"][key] = {"status": st, "reason": {"forbidden": "the token is not allowed to list this resource", "not_served": "resource type not served by this cluster"}.get(st, msg)}
        if not authed and not out["identity"]:
            raise ConnectorError("the token could not read anything: check it and the address", auth=True)
        try:
            out["jwks"] = h.get("/openid/v1/jwks")
        except ConnectorError:
            pass
        out["requests"] = h.requests
        return out

    @staticmethod
    def _list(h: Http, path: str) -> list:
        items, cont = [], None
        while True:
            r = h.get(path, {"limit": PAGE, **({"continue": cont} if cont else {})})
            items += [i for i in (r.get("items") or []) if isinstance(i, dict)]
            cont = (r.get("metadata") or {}).get("continue")
            if not cont or len(items) >= MAX_ITEMS:
                return items


register(Kubernetes())
