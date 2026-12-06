"""Cloudflare / ArvanCloud / Sotoon live connectors (read-only). Each returns 'pqc-atlas-cdn/1'.
Verified vs best-effort is stated per call in docs/CONNECTORS.md; anything that fails becomes an 'unavailable' entry."""
from __future__ import annotations

import time

from .base import Connector, ConnectorError, Field, Http, register

CF_MODE = {"off": "http", "flexible": "http", "full": "https_unverified", "strict": "https_verified", "origin_pull": "https_verified"}
# Cloudflare allows 1200 API requests per 5 minutes per account (documented); 0.30s spacing stays under it
# even for a run over hundreds of zones. 429s are still retried with Retry-After by Http.get.
CF_INTERVAL = 0.30


def _cf_val(v):
    return v.get("value") if isinstance(v, dict) and "value" in v else v


def _cf_perm(path: str) -> str:
    """The token permission each Cloudflare endpoint needs, for the 403 hint."""
    if "certificate_packs" in path or "origin_tls_client_auth" in path:
        return "Zone > SSL and Certificates > Read"
    if "/hostnames/settings/" in path:
        return "Zone > Zone Settings > Read (per-hostname TLS settings are Enterprise-plan only)"
    if "/settings/" in path:
        return "Zone > Zone Settings > Read"
    if "/dns_records" in path:
        return "Zone > DNS > Read"
    return "Zone > Zone > Read"


def _CF_HINT(e, path: str) -> str:
    return f" (add the token permission {_cf_perm(path)})" if "HTTP 403" in str(e) else ""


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


def _cf_pages(h, path, params=None, cap=40):
    """Every page of a Cloudflare list ({result, result_info.total_pages}). per_page max differs per endpoint."""
    out, page = [], 1
    while page <= cap:
        r = h.get(path, {**(params or {}), "page": page}) or {}
        out += [x for x in (r.get("result") or []) if isinstance(x, dict)]
        if page >= int((r.get("result_info") or {}).get("total_pages") or 1):
            return out
        page += 1
    return out


class Cloudflare(Connector):
    def __init__(self):
        super().__init__("cloudflare", "Cloudflare", "cdn", "Zones, edge TLS settings (minimum TLS, TLS 1.3, ciphers, HSTS, origin KEX policy), per-hostname TLS overrides, DNS records (proxied/DNS-only), certificate packs and edge-to-origin SSL mode. Read-only API token with four Read permissions: Zone, Zone Settings, DNS, SSL and Certificates.",
                         [Field("token", "API token (read-only)", secret=True), Field("base_url", "API base URL", required=False, default="https://api.cloudflare.com/client/v4"),
                          Field("zones", "Only these zone names (comma separated)", required=False)])

    def fetch(self, cfg):
        tok = (cfg.get("token") or "").strip()
        if not tok:
            raise ConnectorError("an API token is required")
        tok = tok.split(None, 1)[1] if tok.lower().startswith("bearer ") else tok
        h = _CF(Http(cfg.get("base_url") or "https://api.cloudflare.com/client/v4", {"Authorization": f"Bearer {tok}"}, tok, interval=CF_INTERVAL))
        only = {z.strip().lower() for z in (cfg.get("zones") or "").split(",") if z.strip()}
        out = {"format": "pqc-atlas-cdn/1", "provider": "cloudflare", "account": None, "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "zones": []}
        zones = _cf_pages(h, "/zones", {"per_page": 50}, cap=40)          # per_page max 50 per the API
        if not zones:
            raise ConnectorError("Cloudflare answered but listed 0 zones for this token. The token is valid but cannot see any zone: create it with Zone:Read for the account or zones you want, "
                                 "or check that the zones are in the account the token belongs to.")
        if only and not any((z.get("name") or "").lower() in only for z in zones):
            raise ConnectorError("None of the zones you listed are visible to this token (" + ", ".join(sorted(only))[:200] + "). Visible zones: " + ", ".join(sorted(z.get("name", "?") for z in zones)[:20]))
        for z in zones:
            if only and (z.get("name") or "").lower() not in only:
                continue
            zid = z["id"]
            nz = {"id": zid, "name": z.get("name"), "status": z.get("status"), "plan": (z.get("plan") or {}).get("name"), "settings": {}, "hostname_settings": [], "certificates": [], "records": [], "unavailable": []}
            for sid in ("min_tls_version", "tls_1_3", "ssl", "ciphers", "always_use_https", "http2", "http3"):
                try:
                    nz["settings"][sid] = _cf_val((h.get(f"/zones/{zid}/settings/{sid}") or {}).get("result"))
                except ConnectorError as e:
                    nz["unavailable"].append({"what": f"setting {sid}", "reason": str(e) + _CF_HINT(e, f"/zones/{zid}/settings/{sid}")})
            for sid, get in (("security_header", "strict_transport_security"),):     # HSTS: value is an object, not a scalar
                try:
                    v = _cf_val((h.get(f"/zones/{zid}/settings/{sid}") or {}).get("result")) or {}
                    sts = v.get(get) or {} if isinstance(v, dict) else {}
                    nz["settings"]["hsts"] = bool(sts.get("enabled")) if sts else None
                    if sts.get("max_age") is not None:
                        nz["settings"]["hsts_max_age"] = sts.get("max_age")
                except ConnectorError as e:
                    nz["unavailable"].append({"what": "setting security_header (HSTS)", "reason": str(e) + _CF_HINT(e, f"/zones/{zid}/settings/{sid}")})
            for sid in ("auto_origin_tls_kex", "origin_tls_compliance_modes"):       # edge->origin KEX policy (incl. post-quantum hybrid)
                try:
                    if sid == "auto_origin_tls_kex":
                        r = (h.get(f"/zones/{zid}/settings/{sid}") or {}).get("result") or {}
                        nz["settings"][sid] = r.get("enabled") if isinstance(r, dict) else None
                    else:
                        v = _cf_val((h.get(f"/zones/{zid}/settings/{sid}") or {}).get("result"))
                        nz["settings"][sid] = [str(x) for x in v] if isinstance(v, list) else None
                except ConnectorError as e:
                    nz["unavailable"].append({"what": f"setting {sid}", "reason": str(e) + _CF_HINT(e, f"/zones/{zid}/settings/{sid}")})
            try:
                r = (h.get(f"/zones/{zid}/origin_tls_client_auth/settings") or {}).get("result") or {}
                nz["settings"]["origin_pulls_client_auth"] = r.get("enabled") if isinstance(r, dict) else None
            except ConnectorError as e:
                nz["unavailable"].append({"what": "authenticated origin pulls setting", "reason": str(e) + _CF_HINT(e, f"/zones/{zid}/origin_tls_client_auth/settings")})
            ssl = str(nz["settings"].get("ssl") or "")
            nz["edge_to_origin"] = CF_MODE.get(ssl, "unknown")
            for what in ("ciphers", "min_tls_version"):                      # per-hostname overrides; per_page caps at 1000
                try:
                    for it in _cf_pages(h, f"/zones/{zid}/hostnames/settings/{what}", {"per_page": 1000}, cap=10):
                        d = next((x for x in nz["hostname_settings"] if x["hostname"] == it.get("hostname")), None)
                        if d is None:
                            d = {"hostname": it.get("hostname")}
                            nz["hostname_settings"].append(d)
                        d[what] = it.get("value")
                except ConnectorError as e:
                    nz["unavailable"].append({"what": f"per-hostname {what}", "reason": str(e) + _CF_HINT(e, f"/zones/{zid}/hostnames/settings/{what}")})
            try:
                packs = _cf_pages(h, f"/zones/{zid}/ssl/certificate_packs", {"per_page": 50}, cap=10)   # per_page max 50 per the API
                for p in packs:
                    certs = [c for c in (p.get("certificates") or []) if isinstance(c, dict)] or [{}]
                    for c in certs:                                  # a pack can hold an RSA and an ECDSA certificate side by side: keep both
                        nz["certificates"].append({"id": c.get("id") or p.get("id"), "type": p.get("type"), "hosts": c.get("hosts") or p.get("hosts"),
                                                   "signature_algorithm": c.get("signature") or "", "issuer": c.get("issuer"), "expiry_date": c.get("expires_on")})
            except ConnectorError as e:
                nz["unavailable"].append({"what": "certificate packs", "reason": str(e) + _CF_HINT(e, f"/zones/{zid}/ssl/certificate_packs")})
            try:
                for rec in _cf_pages(h, f"/zones/{zid}/dns_records", {"per_page": 100}, cap=60):
                    nz["records"].append({"type": rec.get("type"), "name": rec.get("name"), "content": rec.get("content"), "proxied": bool(rec.get("proxied"))})
            except ConnectorError as e:
                nz["unavailable"].append({"what": "DNS records", "reason": str(e) + _CF_HINT(e, f"/zones/{zid}/dns_records")})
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


def _arvan_rec_value(rec) -> str | None:
    """One content string out of a record's `value`: the spec keys it by type (A/AAAA: 'ip', CNAME/NS/MX: 'host',
    SRV: 'target', TXT: 'text', ANAME: 'location'); null content stays null, never guessed."""
    val = rec.get("value")
    items = val if isinstance(val, list) else [val]
    for v in items:
        if isinstance(v, dict):
            for k in ("ip", "host", "target", "text", "location", "value"):
                if v.get(k) not in (None, ""):
                    return v.get(k)
        elif v not in (None, ""):
            return v
    return None


class Arvan(Connector):
    def __init__(self):
        super().__init__("arvancloud", "ArvanCloud CDN", "cdn", "Domains, DNS records (cloud on = proxied, per-record upstream HTTPS) and the HTTPS/TLS settings (TLS version, HSTS, HTTPS redirect, certificates). Needs a read-only API key.",
                         [Field("token", "API key", secret=True), Field("base_url", "API base URL", required=False, default="https://napi.arvancloud.ir/cdn/4.0"),
                          Field("zones", "Only these domains", required=False, help="Comma separated; empty = all")])

    def fetch(self, cfg):
        tok = (cfg.get("token") or "").strip()
        if not tok:
            raise ConnectorError("An API key is required")
        # the API documents two schemes: an Apikey header for machine-user keys, a bearer JWT for user tokens
        bearer = tok.lower().startswith("bearer ")
        tok = tok.split(None, 1)[1] if tok.lower().startswith(("apikey ", "bearer ")) else tok
        h = Http(cfg.get("base_url") or "https://napi.arvancloud.ir/cdn/4.0", {"Authorization": f"Bearer {tok}" if bearer else f"Apikey {tok}"}, tok)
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
                                 ". The key is valid but cannot see any CDN domain: use a key from the account that owns the domains, or give the machine user view access to the CDN service and its domains in the ArvanCloud panel. "
                                 "The API specification also names two other base URLs in case your account answers on a different host: https://api.cloud.arvan.ir/cdn/4.0 and https://cdn.arvanapis.ir/4.0.")
        for d in doms:
            name = d.get("domain") or d.get("name")
            if only and (name or "").lower() not in only:
                continue
            nz = {"id": d.get("id"), "name": name, "status": d.get("status"), "plan": d.get("plan_level"), "settings": {}, "hostname_settings": [], "certificates": [], "records": [], "unavailable": [], "edge_to_origin": "unknown"}
            modes = set()
            ssl_certs = None
            try:
                for rec in _pages(h, f"/domains/{name}/dns-records"):
                    val = _arvan_rec_value(rec)
                    up = str(rec.get("upstream_https") or "").lower()
                    # Arvan has no zone-level origin mode: it is a per-record field. https = encrypted, but validation is not exposed.
                    mode = {"http": "http", "https": "https_unvalidatable"}.get(up, "unknown")
                    if rec.get("cloud"):
                        modes.add(mode)
                    nz["records"].append({"type": rec.get("type"), "name": (name if rec.get("name") in ("@", None) else f"{rec['name']}.{name}"), "content": val, "proxied": bool(rec.get("cloud")), "edge_to_origin": mode})
            except ConnectorError as e:
                nz["unavailable"].append({"what": "DNS records", "reason": str(e) +
                                           " (the machine user behind this key needs view access to the CDN service and this domain in the ArvanCloud panel)" if e.auth else ""})
            try:
                ssl = (h.get(f"/domains/{name}/ssl") or {}).get("data") or {}
                ssl_certs = ssl.get("certificates")
                tv = ssl.get("tls_version")
                nz["settings"]["ssl"] = ssl.get("ssl_status")
                if ssl.get("hsts_status") is not None:
                    nz["settings"]["hsts"] = bool(ssl.get("hsts_status"))
                if ssl.get("https_redirect") is not None:
                    nz["settings"]["https_redirect"] = bool(ssl.get("https_redirect"))
                if ssl.get("quic_status") is not None:
                    nz["settings"]["http3"] = "on" if ssl.get("quic_status") else "off"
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
                    certs = list(r.values()) if isinstance(r, dict) else r     # the spec documents an array; an index-keyed object is tolerated
                except ConnectorError as e:
                    nz["unavailable"].append({"what": "certificates", "reason": str(e)})
            for c in certs:
                if not isinstance(c, dict):
                    continue
                kt = str(c.get("key_type") or "").lower()
                sig = c.get("signature_algorithm") or c.get("algorithm") or {"ec": "ECDSA", "rsa": "RSA"}.get(kt, "")
                nz["certificates"].append({"id": c.get("id"), "type": c.get("type") or "user", "hosts": c.get("hosts") or c.get("domain_names") or c.get("domains"), "signature_algorithm": sig, "issuer": c.get("issuer"), "expiry_date": c.get("expiry_date")})
            if len(modes) == 1:
                nz["edge_to_origin"] = next(iter(modes))
            elif "http" in modes:
                nz["edge_to_origin"] = "unknown"      # mixed: per-record values are applied individually
            out["zones"].append(nz)
        out["requests"] = h.requests
        return out


class Sotoon(Connector):
    """Sotoon CDN over the documented delivery API (v2.1): websites (cdn objects) hold the per-hostname TLS settings,
    dns zones (domainzones) hold the records (with the QuickCDN/cloud flag per record). GET only; the list endpoints
    are not paginated. Untested against the real service (no account): shapes follow the published OpenAPI description
    (https://api.sotoon.ir/redoc, tag 'CDN and DNS (v2.1)')."""

    def __init__(self):
        super().__init__("sotoon", "Sotoon CDN", "cdn", "Websites (CDN configs) and DNS zones from the Sotoon delivery API: per-site TLS settings (managed/custom certificate, minimum TLS version, forced HTTPS), DNS records with the QuickCDN (cloud) flag, and upstream origin servers. Needs a read-only API token from the Ocean panel (Profile > Tokens) and the workspace UUID.",
                         [Field("token", "API token (read-only)", secret=True), Field("base_url", "API base URL", required=False, default="https://api.sotoon.ir"),
                          Field("workspace", "Workspace UUID", help="From the Ocean panel: Workspaces"),
                          Field("zones", "Only these domains (comma separated)", required=False, help="Zone names or website hostnames; empty = all")],
                         import_hint="Or import a JSON file in the generic CDN format with provider set to sotoon (see docs/CONNECTORS.md).")

    def fetch(self, cfg):
        tok = (cfg.get("token") or "").strip()
        if not tok:
            raise ConnectorError("An API token is required (create one in the Ocean panel: Profile > Tokens, with read access to the workspace's delivery resources)")
        tok = tok.split(None, 1)[1] if tok.lower().startswith("bearer ") else tok
        ws = (cfg.get("workspace") or "").strip()
        if not ws:
            raise ConnectorError("A workspace UUID is required (Ocean panel: Workspaces)")
        h = Http(cfg.get("base_url") or "https://api.sotoon.ir", {"Authorization": f"Bearer {tok}"}, tok)
        root = f"/delivery/v2.1/global/workspaces/{ws}"
        only = {z.strip().lower() for z in (cfg.get("zones") or "").split(",") if z.strip()}

        def items(r):
            it = r.get("items") if isinstance(r, dict) else None
            if it is None and isinstance(r, list):
                it = r
            return [x for x in (it or []) if isinstance(x, dict)]

        cdns = items(h.get(root + "/cdns"))
        if not cdns:
            raise ConnectorError("Sotoon answered but listed 0 websites (CDN configs) in this workspace. The token is valid but sees no CDN: check the workspace UUID and that the token has access to its delivery resources.")
        zones, dz_err = {}, None
        try:
            for dz in items(h.get(root + "/domainzones")):
                origin = str((((dz.get("spec") or {}).get("origin")) or "")).strip().lower()
                if origin:
                    zones[origin] = dz
        except ConnectorError as e:
            dz_err = e        # DNS zones unreadable: each website still gets an entry, records become a gap
        out = {"format": "pqc-atlas-cdn/1", "provider": "sotoon", "account": None, "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "zones": []}
        made, zschemes, recs_done = {}, {}, set()
        for c in sorted(cdns, key=lambda c: str(((c.get("spec") or {}).get("hostname")) or "")):
            spec = c.get("spec") or {}
            host = str(spec.get("hostname") or "").strip().lower()
            if not host:
                continue
            if only and not any(host == o or host.endswith("." + o) or (o and o.endswith("." + host)) for o in only):
                continue
            dz = next((z for o, z in zones.items() if host == o or host.endswith("." + o)), None)
            zname = str(((dz or {}).get("spec") or {}).get("origin") or host)          # the DNS zone, or the hostname itself when its DNS is not in Sotoon
            key = zname
            if key not in made:
                made[key] = {"id": (dz or {}).get("metadata", {}).get("uid"), "name": zname, "status": (dz or {}).get("status", {}).get("status") if isinstance((dz or {}).get("status"), dict) else None,
                             "plan": None, "settings": {}, "hostname_settings": [], "certificates": [], "records": [], "origins": [], "unavailable": [], "edge_to_origin": "unknown"}
                if dz is None:
                    if dz_err is not None:
                        made[key]["unavailable"].append({"what": "DNS records", "reason": str(dz_err)})
                    else:
                        made[key]["unavailable"].append({"what": "DNS records", "reason": "no DNS zone for this hostname was found in this workspace: its DNS is probably managed outside Sotoon, so the records are not visible through the API"})
            nz = made[key]
            tls = spec.get("tls") or {}
            zschemes.setdefault(key, set())
            if host == zname:
                nz["settings"]["ssl"] = bool(tls.get("enabled")) if tls.get("enabled") is not None else None
                if tls.get("minVersion"):
                    nz["settings"]["min_tls_version"] = tls["minVersion"]
                else:
                    nz["settings"]["min_tls_version"] = None        # not set = provider default, which the API does not name: a gap, never 'safe'
                    nz["unavailable"].append({"what": "minimum TLS version", "reason": "not set on this website, so the Sotoon default applies and the API does not state which version that is"})
                nz["settings"]["https_redirect"] = bool(tls.get("forced")) if tls.get("forced") is not None else None
                nz["settings"]["tls_certificate"] = "managed" if tls.get("auto") else ("custom" if (tls.get("crt") or tls.get("secretName")) else None)
            else:
                hs = {"hostname": host}
                if tls.get("minVersion") is not None:
                    hs["min_tls_version"] = tls["minVersion"]
                if tls.get("forced") is not None:
                    hs["https_redirect"] = bool(tls["forced"])
                nz["hostname_settings"].append(hs)
            for up in (spec.get("upstreams") or []):
                if not isinstance(up, dict):
                    continue
                if up.get("scheme"):
                    zschemes[key].add(str(up["scheme"]).lower())
                for s in (up.get("servers") or []):
                    if isinstance(s, dict) and s.get("host"):
                        o = {"address": str(s["host"]), "port": s.get("port")}
                        if o not in nz["origins"]:
                            nz["origins"].append(o)
            if dz is not None and key not in recs_done:        # the zone's records are read once, not once per website
                recs_done.add(key)
                recs = ((dz.get("spec") or {}).get("records")) or {}
                for rname, arr in (recs.items() if isinstance(recs, dict) else []):
                    full = zname if rname in ("@", "") else (f"*.{zname}" if rname == "*" else f"{rname}.{zname}")
                    for r in (arr if isinstance(arr, list) else [arr]):
                        if not isinstance(r, dict):
                            continue
                        proxied = bool(r.get("quickcdn"))
                        for t, v in (("A", r.get("A")), ("AAAA", r.get("AAAA")), ("CNAME", r.get("CNAME")), ("ANAME", r.get("ALIAS")),
                                     ("TXT", r.get("TXT")), ("MX", r.get("MX")), ("NS", r.get("NS")), ("SRV", r.get("SRV")), ("SPF", r.get("SPF")), ("PTR", r.get("PTR"))):
                            if v is None:
                                continue
                            ty = "ANAME" if t == "ALIAS" else t
                            vals = v if isinstance(v, list) else [v]
                            for vv in vals:
                                if isinstance(vv, dict):
                                    vv = vv.get("host") or vv.get("target") or vv.get("text") or vv.get("ip")
                                nz["records"].append({"type": ty, "name": full, "content": vv, "proxied": proxied, "edge_to_origin": "unknown"})
        for key, z in made.items():
            sc = zschemes.get(key) or set()
            if len(sc) == 1:
                z["edge_to_origin"] = {"http": "http", "https": "https_unvalidatable"}.get(next(iter(sc)), "unknown")
            elif "http" in sc:
                z["edge_to_origin"] = "unknown"        # mixed schemes across websites: applied per website, not per zone
            if not z["certificates"]:
                z["unavailable"].append({"what": "certificate details", "reason": "the Sotoon API exposes the TLS configuration (managed/custom) but not the issued certificate's issuer or key type"})
            out["zones"].append(z)
        if only:
            out["zones"] = [z for z in out["zones"] if z["name"].lower() in only or any(h["hostname"] in only for h in z["hostname_settings"])]
        if not out["zones"]:
            raise ConnectorError("None of the domains you listed matched a Sotoon website in this workspace (" + ", ".join(sorted(only))[:200] + "). Visible websites: " +
                                  ", ".join(sorted({str((c.get("spec") or {}).get("hostname") or "?") for c in cdns}))[:20] + ".")
        out["requests"] = h.requests
        return out


for _c in (Cloudflare(), Arvan(), Sotoon()):
    register(_c)