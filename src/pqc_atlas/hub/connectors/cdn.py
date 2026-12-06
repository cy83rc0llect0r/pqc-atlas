"""Cloudflare / ArvanCloud live connectors (read-only) and the Sotoon import-only entry. Each returns 'pqc-atlas-cdn/1'.
Verified vs best-effort is stated per call in docs/CONNECTORS.md; anything that fails becomes an 'unavailable' entry."""
from __future__ import annotations

import time

from .base import Connector, ConnectorError, Field, Http, register

CF_MODE = {"off": "http", "flexible": "http", "full": "https_unverified", "strict": "https_verified", "origin_pull": "https_verified"}


def _cf_val(v):
    return v.get("value") if isinstance(v, dict) and "value" in v else v


def _CF_HINT(e) -> str:
    return " (add the token permission Zone > SSL and Certificates > Read)" if "HTTP 403" in str(e) else ""


class _CF:
    """Wraps Http so Cloudflare's {"success": false, "errors": [...]} reply becomes a readable ConnectorError even when the status is 200."""
    def __init__(self, http):
        self.http = http

    @property
    def requests(self):
        return self.http.requests

    def get(self, path, params=None):
        r = self.http.get(path, params)
        if isinstance(r, dict) and r.get("success") is False:
            errs = "; ".join(str(e.get("message") or e) if isinstance(e, dict) else str(e) for e in (r.get("errors") or [])) or "no detail"
            raise ConnectorError(f"Cloudflare refused GET {path}: {errs[:300]}")
        return r


class Cloudflare(Connector):
    def __init__(self):
        super().__init__("cloudflare", "Cloudflare", "cdn", "Zones, edge TLS settings, DNS records (proxied/DNS-only) and edge-to-origin SSL mode. Read-only API token with four Read permissions: Zone, Zone Settings, DNS, SSL and Certificates.",
                         [Field("token", "API token (read-only)", secret=True), Field("base_url", "API base URL", required=False, default="https://api.cloudflare.com/client/v4"),
                          Field("zones", "Only these zone names (comma separated)", required=False)])

    def fetch(self, cfg):
        tok = (cfg.get("token") or "").strip()
        if not tok:
            raise ConnectorError("an API token is required")
        tok = tok.split(None, 1)[1] if tok.lower().startswith("bearer ") else tok
        h = _CF(Http(cfg.get("base_url") or "https://api.cloudflare.com/client/v4", {"Authorization": f"Bearer {tok}"}, tok))
        only = {z.strip().lower() for z in (cfg.get("zones") or "").split(",") if z.strip()}
        out = {"format": "pqc-atlas-cdn/1", "provider": "cloudflare", "account": None, "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "zones": []}
        page = 1
        zones = []
        while True:
            r = h.get("/zones", {"per_page": 50, "page": page})
            zones += r.get("result") or []
            info = r.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1) or page >= 40:
                break
            page += 1
        if not zones:
            raise ConnectorError("Cloudflare answered but listed 0 zones for this token. The token is valid but cannot see any zone: create it with Zone:Read for the account or zones you want, "
                                 "or check that the zones are in the account the token belongs to.")
        if only and not any(z.get("name", "").lower() in only for z in zones):
            raise ConnectorError("None of the zones you listed are visible to this token (" + ", ".join(sorted(only))[:200] + "). Visible zones: " + ", ".join(sorted(z.get("name", "?") for z in zones)[:20]))
        for z in zones:
            if only and z.get("name", "").lower() not in only:
                continue
            zid = z["id"]
            nz = {"id": zid, "name": z.get("name"), "status": z.get("status"), "plan": (z.get("plan") or {}).get("name"), "settings": {}, "hostname_settings": [], "certificates": [], "records": [], "unavailable": []}
            for sid, key in (("min_tls_version", "min_tls_version"), ("tls_1_3", "tls_1_3"), ("ssl", "ssl"), ("ciphers", "ciphers"), ("always_use_https", "always_use_https"), ("http2", "http2"), ("http3", "http3")):
                try:
                    v = _cf_val((h.get(f"/zones/{zid}/settings/{sid}") or {}).get("result"))
                    nz["settings"][key] = v
                except ConnectorError as e:
                    nz["unavailable"].append({"what": f"setting {sid}", "reason": str(e)})
            ssl = str(nz["settings"].get("ssl") or "")
            nz["edge_to_origin"] = CF_MODE.get(ssl, "unknown")
            for what, path in (("ciphers", "ciphers"), ("min_tls_version", "min_tls_version")):
                try:
                    res = (h.get(f"/zones/{zid}/hostnames/settings/{path}") or {}).get("result") or []
                    for it in res if isinstance(res, list) else []:
                        d = next((x for x in nz["hostname_settings"] if x["hostname"] == it.get("hostname")), None)
                        if d is None:
                            d = {"hostname": it.get("hostname")}
                            nz["hostname_settings"].append(d)
                        d[what] = (it.get("value") if what != "ciphers" else it.get("value"))
                except ConnectorError as e:
                    nz["unavailable"].append({"what": f"per-hostname {what}", "reason": str(e) + _CF_HINT(e)})
            try:
                packs = (h.get(f"/zones/{zid}/ssl/certificate_packs") or {}).get("result") or []
                for p in packs:
                    certs = [c for c in (p.get("certificates") or []) if isinstance(c, dict)] or [{}]
                    for c in certs:                                  # a pack can hold an RSA and an ECDSA certificate side by side: keep both
                        nz["certificates"].append({"id": c.get("id") or p.get("id"), "type": p.get("type"), "hosts": c.get("hosts") or p.get("hosts"),
                                                   "signature_algorithm": c.get("signature") or "", "issuer": c.get("issuer"), "expiry_date": c.get("expires_on")})
            except ConnectorError as e:
                nz["unavailable"].append({"what": "certificate packs", "reason": str(e) + _CF_HINT(e)})
            try:
                p = 1
                while p < 60:
                    r = h.get(f"/zones/{zid}/dns_records", {"per_page": 100, "page": p})
                    for rec in r.get("result") or []:
                        nz["records"].append({"type": rec.get("type"), "name": rec.get("name"), "content": rec.get("content"), "proxied": bool(rec.get("proxied"))})
                    if p >= int((r.get("result_info") or {}).get("total_pages") or 1):
                        break
                    p += 1
            except ConnectorError as e:
                nz["unavailable"].append({"what": "DNS records", "reason": str(e)})
            out["zones"].append(nz)
        out["requests"] = h.requests
        return out


def _pages(h, path, cap=40):
    """Every item of a paginated Arvan list ({data, meta.last_page}); tolerates an index-keyed data object."""
    page = 1
    while page <= cap:
        r = h.get(path, {"per_page": 100, "page": page}) or {}
        d = r.get("data") or []
        for x in (d.values() if isinstance(d, dict) else d):
            yield x
        if page >= int((r.get("meta") or {}).get("last_page") or 1):
            return
        page += 1


class Arvan(Connector):
    def __init__(self):
        super().__init__("arvancloud", "ArvanCloud CDN", "cdn", "Domains, DNS records (cloud on = proxied, per-record upstream HTTPS) and the HTTPS/TLS settings. Needs a read-only API key.",
                         [Field("token", "API key", secret=True), Field("base_url", "API base URL", required=False, default="https://napi.arvancloud.ir/cdn/4.0"),
                          Field("zones", "Only these domains", required=False, help="Comma separated; empty = all")])

    def fetch(self, cfg):
        tok = cfg.get("token") or ""
        if not tok:
            raise ConnectorError("An API key is required")
        tok = tok.split(None, 1)[1] if tok.lower().startswith("apikey ") else tok
        h = Http(cfg.get("base_url") or "https://napi.arvancloud.ir/cdn/4.0", {"Authorization": f"Apikey {tok}"}, tok)
        only = {z.strip().lower() for z in (cfg.get("zones") or "").split(",") if z.strip()}
        out = {"format": "pqc-atlas-cdn/1", "provider": "arvancloud", "account": None, "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "zones": []}
        doms, page, meta_total = [], 1, None
        while page < 40:
            r = h.get("/domains", {"per_page": 50, "page": page})
            doms += [x for x in ((r.get("data") or {}).values() if isinstance(r.get("data"), dict) else (r.get("data") or [])) if isinstance(x, dict)]
            meta_total = (r.get("meta") or {}).get("total", meta_total)
            if page >= int((r.get("meta") or {}).get("last_page") or 1):
                break
            page += 1
        if not doms:
            raise ConnectorError("ArvanCloud answered but listed 0 domains for this key" + (f" (the API reported total={meta_total})" if meta_total is not None else "") +
                                 ". The key is valid but cannot see any CDN domain: use a key from the account that owns the domains, or give the machine user access to the CDN service and its domains in the ArvanCloud panel. "
                                 "If your account is on the international site, set the API base URL to https://napi.arvancloud.com/cdn/4.0.")
        for d in doms:
            name = d.get("domain") or d.get("name")
            if only and (name or "").lower() not in only:
                continue
            nz = {"id": d.get("id"), "name": name, "status": d.get("status"), "plan": d.get("plan_level"), "settings": {}, "hostname_settings": [], "certificates": [], "records": [], "unavailable": [], "edge_to_origin": "unknown"}
            modes = set()
            ssl_certs = None
            try:
                for rec in _pages(h, f"/domains/{name}/dns-records"):
                    val = rec.get("value")
                    if isinstance(val, list) and val:
                        val = val[0].get("ip") or val[0].get("host") or val[0].get("value") if isinstance(val[0], dict) else val[0]
                    elif isinstance(val, dict):
                        val = val.get("ip") or val.get("host") or val.get("value")
                    up = str(rec.get("upstream_https") or "").lower()
                    # Arvan has no zone-level origin mode: it is a per-record field. https = encrypted, but validation is not exposed.
                    mode = {"http": "http", "https": "https_unvalidatable"}.get(up, "unknown")
                    if rec.get("cloud"):
                        modes.add(mode)
                    nz["records"].append({"type": rec.get("type"), "name": (name if rec.get("name") in ("@", None) else f"{rec['name']}.{name}"), "content": val, "proxied": bool(rec.get("cloud")), "edge_to_origin": mode})
            except ConnectorError as e:
                nz["unavailable"].append({"what": "DNS records", "reason": str(e)})
            try:
                ssl = (h.get(f"/domains/{name}/ssl") or {}).get("data") or {}
                ssl_certs = ssl.get("certificates")
                tv = ssl.get("tls_version")
                nz["settings"]["ssl"] = ssl.get("ssl_status")
                if tv:
                    nz["settings"]["min_tls_version"] = tv
                if not (ssl.get("ssl_status") or tv):
                    nz["unavailable"].append({"what": "HTTPS/TLS settings", "reason": "response had no ssl_status or tls_version"})
                elif not tv:
                    nz["settings"]["min_tls_version"] = None   # empty = provider default: recorded as unknown, not as 'safe'
                    nz["unavailable"].append({"what": "minimum TLS version", "reason": "provider default is in use and the API does not state which version that is"})
            except ConnectorError as e:
                nz["unavailable"].append({"what": "HTTPS/TLS settings", "reason": str(e)})
            certs = ssl_certs if isinstance(ssl_certs, list) else []
            if not certs:
                try:
                    r = (h.get(f"/domains/{name}/ssl/certificates") or {}).get("data") or []
                    certs = list(r.values()) if isinstance(r, dict) else r     # the API documents this as an index-keyed object
                except ConnectorError as e:
                    nz["unavailable"].append({"what": "certificates", "reason": str(e)})
            for c in certs:
                if not isinstance(c, dict):
                    continue
                kt = str(c.get("key_type") or "").lower()
                sig = c.get("signature_algorithm") or c.get("algorithm") or {"ec": "ECDSA", "rsa": "RSA"}.get(kt, "")
                nz["certificates"].append({"id": c.get("id"), "type": c.get("type") or "custom", "hosts": c.get("hosts") or c.get("domain_names") or c.get("domains"), "signature_algorithm": sig, "issuer": c.get("issuer"), "expiry_date": c.get("expiry_date")})
            if len(modes) == 1:
                nz["edge_to_origin"] = next(iter(modes))
            elif "http" in modes:
                nz["edge_to_origin"] = "unknown"      # mixed: per-record values are applied individually
            out["zones"].append(nz)
        out["requests"] = h.requests
        return out


class Sotoon(Connector):
    def __init__(self):
        super().__init__("sotoon", "Sotoon CDN", "cdn", "Import only for now: there is no public API documentation to build a verified live connector from. Import the zone data in the generic CDN format (see docs/CONNECTORS.md).",
                         live=False, import_hint="Add assets, then upload a JSON file in the generic CDN format with provider set to sotoon.")


for _c in (Cloudflare(), Arvan(), Sotoon()):
    register(_c)
