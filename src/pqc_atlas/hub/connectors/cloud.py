"""AWS / Azure / GCP live connectors (read-only) producing 'pqc-atlas-cloud/1', the same shapes the offline exports use, so live and import share one parser.

AWS   : SigV4-signed JSON RPC, allow-listed to List*/Describe* of KMS and ACM only.     Needs: access key id + secret (+ session token), regions.
Azure : OAuth2 client-credentials (or a pasted bearer token) -> Key Vault key list/get.   Needs: tenant, client id/secret, vault URLs or subscription id.
GCP   : a bearer access token (e.g. `gcloud auth print-access-token`) -> Cloud KMS list.  Needs: token + project. (Service-account JWT signing needs RSA, which the stdlib lacks.)
Every failure becomes an 'unavailable' entry (visibility gap). Nothing is written to the provider."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import re
import time
import urllib.parse

from .base import Connector, ConnectorError, Field, Http, register

AWS_ALLOWED = {"TrentService.ListKeys", "TrentService.DescribeKey", "CertificateManager.ListCertificates", "CertificateManager.DescribeCertificate"}


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _csv(v):
    return [x.strip() for x in (v or "").split(",") if x.strip()]


# ------------------------------------------------------------------------------------------------------------------ AWS SigV4
def sigv4_headers(method: str, host: str, path: str, query: str, body: bytes, region: str, service: str, key: str, secret: str, token: str = "", amzdate: str | None = None, extra: dict | None = None) -> dict:
    amzdate = amzdate or dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    day = amzdate[:8]
    hdrs = {"host": host, "x-amz-date": amzdate, **{k.lower(): v for k, v in (extra or {}).items()}}
    if token:
        hdrs["x-amz-security-token"] = token
    names = sorted(hdrs)
    canon_h = "".join(f"{n}:{' '.join(str(hdrs[n]).split())}\n" for n in names)
    signed = ";".join(names)
    canon = "\n".join([method, path or "/", query, canon_h, signed, hashlib.sha256(body).hexdigest()])
    scope = f"{day}/{region}/{service}/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + secret).encode()
    for part in (day, region, service, "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    out = {"X-Amz-Date": amzdate, "Authorization": f"AWS4-HMAC-SHA256 Credential={key}/{scope}, SignedHeaders={signed}, Signature={sig}"}
    if token:
        out["X-Amz-Security-Token"] = token
    return out


class AWS(Connector):
    def __init__(self):
        super().__init__("aws", "Amazon Web Services", "cloud", "KMS keys and ACM certificates in the regions you choose (key specifications, not usage). Read-only IAM: kms:ListKeys, kms:DescribeKey, acm:ListCertificates, acm:DescribeCertificate.",
                         [Field("access_key_id", "Access key ID", secret=True), Field("secret_access_key", "Secret access key", secret=True), Field("session_token", "Session token", secret=True, required=False, help="Only for temporary credentials"),
                          Field("regions", "Regions", required=False, help="Comma separated, e.g. us-east-1, eu-west-1. Default: us-east-1"),
                          Field("endpoint_url", "Endpoint override", required=False, help="For tests or VPC endpoints; leave empty normally")],
                         import_hint="Import the JSON from `aws kms describe-key` / `aws acm list-certificates` instead (see examples/collect_cloud_exports.sh).")

    def _call(self, h: Http, host: str, region: str, service: str, target: str, payload: dict, cfg: dict):
        body = json.dumps(payload).encode()
        extra = {"content-type": "application/x-amz-json-1.1", "x-amz-target": target}
        hd = sigv4_headers("POST", host, "/", "", body, region, service, cfg["access_key_id"], cfg["secret_access_key"], cfg.get("session_token", ""), extra=extra)
        return h.post_readonly("/", body, {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": target, **hd}, AWS_ALLOWED, target)

    def fetch(self, cfg):
        if not cfg.get("access_key_id") or not cfg.get("secret_access_key"):
            raise ConnectorError("Access key ID and secret access key are required")
        out = {"format": "pqc-atlas-cloud/1", "provider": "aws", "fetched": _now(), "exports": [], "unavailable": [], "requests": 0}
        for region in _csv(cfg.get("regions")) or ["us-east-1"]:
            for service, host_pfx in (("kms", "kms"), ("acm", "acm")):
                ep = cfg.get("endpoint_url") or f"https://{host_pfx}.{region}.amazonaws.com"
                host = urllib.parse.urlparse(ep).netloc
                h = Http(ep, {}, cfg["secret_access_key"])
                try:
                    if service == "kms":
                        keys, marker = [], None
                        while True:
                            r = self._call(h, host, region, "kms", "TrentService.ListKeys", {"Limit": 100, **({"Marker": marker} if marker else {})}, cfg)
                            keys += r.get("Keys") or []
                            if not r.get("Truncated") or len(keys) > 5000:
                                break
                            marker = r.get("NextMarker")
                        meta = []
                        for k in keys:
                            try:
                                meta.append(self._call(h, host, region, "kms", "TrentService.DescribeKey", {"KeyId": k["KeyId"]}, cfg).get("KeyMetadata") or {})
                            except ConnectorError as e:
                                out["unavailable"].append({"service": "kms", "region": region, "what": f"key {k.get('KeyId')}", "reason": str(e)})
                        out["exports"].append({"provider": "aws-kms", "name": f"aws:kms:{region}", "region": region, "data": meta})
                    else:
                        r = self._call(h, host, region, "acm", "CertificateManager.ListCertificates", {"MaxItems": 1000}, cfg)
                        out["exports"].append({"provider": "aws-acm", "name": f"aws:acm:{region}", "region": region, "data": {"CertificateSummaryList": r.get("CertificateSummaryList") or []}})
                except ConnectorError as e:
                    out["unavailable"].append({"service": service, "region": region, "what": f"{service} in {region}", "reason": str(e), "auth": e.auth})
                finally:
                    out["requests"] += h.requests
        if out["unavailable"] and not out["exports"] and any(u.get("auth") for u in out["unavailable"]):
            e = ConnectorError("AWS rejected the credentials: " + out["unavailable"][0]["reason"], auth=True)
            raise e
        return out


# ------------------------------------------------------------------------------------------------------------------ Azure
class Azure(Connector):
    def __init__(self):
        super().__init__("azure", "Microsoft Azure", "cloud", "Key Vault keys (type, size, curve, operations). Read-only role: Key Vault Reader plus key 'list'/'get' permission.",
                         [Field("tenant_id", "Tenant ID", secret=False), Field("client_id", "Client (application) ID", secret=False), Field("client_secret", "Client secret", secret=True),
                          Field("access_token", "Or a bearer token", secret=True, required=False, help="Instead of client credentials, e.g. from `az account get-access-token --resource https://vault.azure.net`"),
                          Field("vault_urls", "Vault URLs", required=False, help="Comma separated, e.g. https://myvault.vault.azure.net"),
                          Field("subscription_id", "Subscription ID", required=False, help="Alternative to vault URLs: discovers vaults in the subscription"),
                          Field("authority_url", "Sign-in authority", required=False, default="https://login.microsoftonline.com"), Field("management_url", "Management endpoint", required=False, default="https://management.azure.com")],
                         import_hint="Import the output of `az keyvault key list` / `az keyvault key show`.")

    def _token(self, cfg, scope):
        if cfg.get("access_token"):
            return cfg["access_token"]
        auth = (cfg.get("authority_url") or "https://login.microsoftonline.com").rstrip("/")
        h = Http(auth, {}, cfg.get("client_secret", ""))
        body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": cfg["client_id"], "client_secret": cfg["client_secret"], "scope": scope}).encode()
        r = h.post_readonly(f"/{cfg['tenant_id']}/oauth2/v2.0/token", body, {"Content-Type": "application/x-www-form-urlencoded"}, {"oauth-token"}, "oauth-token")
        if not r or not r.get("access_token"):
            raise ConnectorError("Azure returned no access token", auth=True)
        return r["access_token"]

    def fetch(self, cfg):
        if not cfg.get("access_token") and not all(cfg.get(k) for k in ("tenant_id", "client_id", "client_secret")):
            raise ConnectorError("Provide tenant ID, client ID and client secret, or a bearer token")
        out = {"format": "pqc-atlas-cloud/1", "provider": "azure", "fetched": _now(), "exports": [], "unavailable": [], "requests": 0}
        vaults = _csv(cfg.get("vault_urls"))
        if not vaults and cfg.get("subscription_id"):
            mgmt = (cfg.get("management_url") or "https://management.azure.com").rstrip("/")
            hm = Http(mgmt, {"Authorization": "Bearer " + self._token(cfg, "https://management.azure.com/.default")}, cfg.get("client_secret", ""))
            r = hm.get(f"/subscriptions/{cfg['subscription_id']}/providers/Microsoft.KeyVault/vaults", {"api-version": "2022-07-01"})
            vaults = [v.get("properties", {}).get("vaultUri", "").rstrip("/") for v in r.get("value") or [] if v.get("properties", {}).get("vaultUri")]
            out["requests"] += hm.requests
        if not vaults:
            raise ConnectorError("No vault URLs given and none discovered (give vault URLs or a subscription ID)")
        tok = self._token(cfg, "https://vault.azure.net/.default")
        for v in vaults:
            h = Http(v, {"Authorization": "Bearer " + tok}, cfg.get("client_secret", ""))
            try:
                items, url = [], "/keys"
                params = {"api-version": "7.4"}
                r = h.get(url, params)
                for k in r.get("value") or []:
                    try:
                        kid = k["kid"].split(v.split("//")[1], 1)[1]
                        det = h.get(kid, params)
                        items.append(det)
                    except (ConnectorError, KeyError, IndexError) as e:
                        out["unavailable"].append({"service": "keyvault", "what": f"key {k.get('kid')}", "reason": str(e)})
                out["exports"].append({"provider": "azure-keyvault", "name": f"azure:keyvault:{urllib.parse.urlparse(v).netloc.split('.')[0]}", "data": {"value": items}})
            except ConnectorError as e:
                if e.auth and not out["exports"]:
                    raise ConnectorError(f"Azure rejected the credentials for {v}: {e}", auth=True) from None
                out["unavailable"].append({"service": "keyvault", "what": v, "reason": str(e), "auth": e.auth})
            out["requests"] += h.requests
        return out


# ------------------------------------------------------------------------------------------------------------------ GCP
class GCP(Connector):
    def __init__(self):
        super().__init__("gcp", "Google Cloud", "cloud", "Cloud KMS keys (algorithm, purpose, protection level). Read-only role: Cloud KMS Viewer.",
                         [Field("access_token", "Access token", secret=True, help="e.g. output of `gcloud auth print-access-token` (expires in about an hour)"),
                          Field("project_id", "Project ID", secret=False), Field("locations", "Locations", required=False, help="Comma separated; empty = all locations"),
                          Field("base_url", "Cloud KMS API address", required=False, default="https://cloudkms.googleapis.com/v1")],
                         import_hint="Import the output of `gcloud kms keys list --format=json` (wrapped as {\"cryptoKeys\": [...]}).")

    def fetch(self, cfg):
        if not cfg.get("access_token") or not cfg.get("project_id"):
            raise ConnectorError("An access token and a project ID are required")
        base = cfg.get("base_url") or "https://cloudkms.googleapis.com/v1"
        h = Http(base, {"Authorization": "Bearer " + cfg["access_token"]}, cfg["access_token"])
        P = cfg["project_id"]
        out = {"format": "pqc-atlas-cloud/1", "provider": "gcp", "fetched": _now(), "exports": [], "unavailable": [], "requests": 0}
        locs = _csv(cfg.get("locations"))
        if not locs:
            locs = [l["locationId"] for l in (h.get(f"/projects/{P}/locations") or {}).get("locations") or []]
        keys = []
        for loc in locs:
            try:
                for kr in (h.get(f"/projects/{P}/locations/{loc}/keyRings") or {}).get("keyRings") or []:
                    try:
                        keys += (h.get(f"/{kr['name']}/cryptoKeys") or {}).get("cryptoKeys") or []
                    except ConnectorError as e:
                        out["unavailable"].append({"service": "kms", "what": kr["name"], "reason": str(e)})
            except ConnectorError as e:
                if e.auth:
                    raise
                out["unavailable"].append({"service": "kms", "what": f"location {loc}", "reason": str(e)})
        out["exports"].append({"provider": "gcp-kms", "name": f"gcp:kms:{P}", "data": {"cryptoKeys": keys}})
        out["requests"] = h.requests
        return out


for _c in (AWS(), Azure(), GCP()):
    register(_c)
