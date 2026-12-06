"""CDN / edge analysis over a NORMALISED export (format 'pqc-atlas-cdn/1'), produced by a provider connector (live read-only API) or
imported from a file. Provider-specific parsing lives in the connectors; this module is provider-neutral.

What is modelled per zone: edge TLS policy (min version, TLS 1.3, cipher list, per-hostname overrides), the edge certificate where exposed,
proxied vs DNS-only hostnames, origins discovered from DNS/pools, and the edge->origin leg. What is NEVER claimed: that the origin side
was assessed. cdn.origin_tls is always an explicit gap unless origin evidence is supplied, so a CDN zone can never be 'assessed' from the edge alone."""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from .. import kb
from ..model import Asset, Observation, make_asset
from ..redact import redact_text
from .base import Ctx, read_text_safe

HIDDEN_ORIGIN = re.compile(r"(cfargotunnel\.com|\.trycloudflare\.com)$", re.I)
EDGE_LIMIT = "the provider API reports edge CONFIGURATION; the TLS version/group/cipher actually negotiated with clients is only observable by an authorised probe of the hostname"
MODES = ("http", "https_unverified", "https_verified", "https_unvalidatable", "unknown")


def _addr_kind(v) -> str:
    """'private' for RFC1918/loopback/link-local/ULA addresses, 'public' for other IPs, '' when it is not an IP literal."""
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(v or "").strip())
    except ValueError:
        return ""
    return "private" if (ip.is_private or ip.is_loopback or ip.is_link_local) else "public"


def _tlsver(v) -> str | None:
    m = re.fullmatch(r"(?i)(?:tls)?v?1[-._]?([0-3])", str(v).strip())
    return f"TLSv1.{m.group(1)}" if m else None


class _E:
    def __init__(self, ctx: Ctx, asset: Asset, pfx: str, method: str = "cdn.edge_config"):
        self.ctx, self.asset, self.pfx, self.method = ctx, asset, pfx, method
        self.n = 0

    def __call__(self, loc, cat, algo, title, *, api="", role="", params=None, attrs=None, flags=None, lim=None, kind="confirmed_configured", state="configured", snippet=None):
        a = dict(attrs or {})
        if flags:
            a["classical_flags"] = flags
        self.n += 1
        self.ctx.emit(Observation(asset_id=self.asset.id, category=cat, algorithm=algo, method=self.method, evidence_kind=kind, location=f"{self.pfx}:{loc}", usage_state=state,
                                  role=role, params=params or {}, title=title, api=api or title, attrs=a, limitations=[EDGE_LIMIT] + (lim or []),
                                  snippet=redact_text(snippet) if snippet else None))


def _ciphers(e: _E, loc: str, names: list[str], scope_txt: str):
    enc_seen, kex_seen = {}, {}
    for n in names:
        d = kb.decompose_cipher_suite(str(n).strip())
        if d.get("enc"):
            enc_seen.setdefault(d["enc"], (d.get("enc_params") or {}, []))[1].append(n)
        kx = d.get("kex")
        if not kx and d.get("enc") and not d.get("tls13") and not re.search(r"(?i)ECDHE|DHE|EDH|ECDH", str(n)):
            kx = "RSA"  # OpenSSL-style name without a key-exchange prefix (e.g. AES128-SHA) = static RSA key transport
        if kx and not d.get("tls13"):
            kex_seen.setdefault(kx, []).append(n)
    for enc, (p, ns) in enc_seen.items():
        algo, params = kb.normalize(enc, "encryption")
        e(loc, "symmetric", algo if algo != kb.UNKNOWN else enc, f"{scope_txt} cipher list allows {enc} ({len(ns)} suite(s))", role="encryption", params={**params, **p}, api=f"cdn.cipher:{enc}", attrs={"suites": ns[:10]})
    for kex, ns in kex_seen.items():
        algo = {"ECDHE": "ECDH", "DHE": "DH", "RSA": "RSA"}.get(kex)
        if algo:
            e(loc, "key_establishment", algo, f"{scope_txt} cipher list allows {kex} key exchange" + (" (static RSA: no forward secrecy)" if kex == "RSA" else ""), role="key_establishment",
              api=f"cdn.kex:{kex}", attrs={"suites": ns[:10], "forward_secret": kex != "RSA"})


def _origin_kind(addr: str) -> str:
    try:
        ipaddress.ip_address(addr)
        return "ip_address"
    except ValueError:
        return "domain"


def analyze(ctx: Ctx, data: dict, source: str):
    provider = str(data.get("provider") or "unknown").lower()
    zones = data.get("zones") or []
    if not zones:
        a = ctx.add_asset(make_asset("cdn_zone", f"{provider}:(no zones)", None, provider=provider, source=source), "cdn.edge_config")
        ctx.cov.record(a.id, "cdn.edge_config", "failed", "export contains no zones", plane="edge")
        return
    for z in zones:
        dom = z.get("name") or z.get("domain") or "?"
        st = z.get("settings") or {}
        zone = ctx.add_asset(make_asset("cdn_zone", f"{provider}:{dom}", None, provider=provider, domain=dom, zone_id=z.get("id"), plan=z.get("plan"), status=z.get("status"),
                                        edge_to_origin_mode=z.get("edge_to_origin") or "unknown", edge_min_tls=st.get("min_tls_version")), "cdn.edge_config")
        zone.context["wtype"] = "cdn_zone"
        zone.exposure, zone.exposure_basis = "external", "CDN edge zone (internet-facing by definition)"
        e = _E(ctx, zone, f"{provider}:{dom}")
        gaps: list[dict] = []
        unavailable = z.get("unavailable") or []
        # ---- edge TLS policy --------------------------------------------------------------------------------------------
        mt = st.get("min_tls_version")
        if mt:
            pv = _tlsver(mt)
            if pv:
                e("settings.min_tls_version", "protocol", pv, f"Edge minimum TLS version {pv}", api="cdn.min_tls", attrs={"protocol_version": pv, "setting": "minimum"},
                  lim=["this is the MINIMUM accepted: versions above it are accepted too"])
        if str(st.get("tls_1_3", "")).lower() == "off":
            e("settings.tls_1_3", "protocol", "WEAK-CIPHER-POLICY", "TLS 1.3 disabled at the edge", api="cdn.tls13_off",
              flags=[("medium", "TLS 1.3 disabled at the edge; this also rules out hybrid post-quantum key exchange for clients (PQ key shares require TLS 1.3)")])
        if "ciphers" in st and not st.get("ciphers"):
            gaps.append({"scope": dom, "gap": "edge cipher list is empty, meaning the provider default", "impact": "the accepted cipher suites are not stated by the API, so none are assessed here"})
        if st.get("ciphers"):
            _ciphers(e, "settings.ciphers", list(st["ciphers"]), "Edge")
        # ---- transport policy switches (values normalised by the connectors to the same keys) ------------------------
        ssl_on = not (st.get("ssl") is False or str(st.get("ssl") or "").lower() in ("off", "none", ""))
        proxied_any = any(r.get("proxied") for r in (z.get("records") or []))
        if st.get("hsts") is False and proxied_any:
            e("settings.hsts", "protocol", "HSTS", f"{dom}: HSTS is off at the edge while hostnames are proxied through it", api="cdn.edge_hsts_off",
              flags=[("low", "HSTS off: a client's first request (or any downgraded request) can be kept on plaintext HTTP; no Strict-Transport-Security header pins the client to HTTPS")])
        redirect = st.get("https_redirect")
        if redirect is None and isinstance(st.get("always_use_https"), str):
            redirect = st.get("always_use_https").lower() == "on"          # Cloudflare's name for the same switch
        if redirect is False and ssl_on and proxied_any:
            e("settings.https_redirect", "protocol", "PLAINTEXT-TRANSPORT", f"{dom}: plain HTTP is not redirected to HTTPS at the edge", api="cdn.edge_https_redirect_off",
              flags=[("low", "an active attacker can keep a client on the plaintext leg: the edge sends no 301 to HTTPS")])
        oke = st.get("origin_tls_compliance_modes")
        if isinstance(oke, list) and any(str(m).lower() == "pqh" for m in oke):
            e("settings.origin_tls_compliance_modes", "key_establishment", "HYBRID-UNSPECIFIED", f"{dom}: edge-to-origin TLS key exchange is constrained to post-quantum hybrid mode (pqh)", api="cdn.origin_pqh",
              attrs={"modes": [str(m) for m in oke]},
              lim=["the API states the policy, not the negotiated group: which hybrid key exchange actually runs toward the origin is only observable by an authorised probe of the origin"])
        elif isinstance(oke, list) or st.get("auto_origin_tls_kex") is not None:
            gaps.append({"scope": dom, "gap": "edge-to-origin key-exchange policy does not require post-quantum hybrid (pqh) mode",
                         "impact": "not proof that classical-only groups are used: whether the edge negotiates a hybrid key exchange with this origin is not exposed by the provider API"})
        for hs in z.get("hostname_settings") or []:
            h = hs.get("hostname", "?")
            if hs.get("min_tls_version"):
                pv = _tlsver(hs["min_tls_version"])
                if pv:
                    e(f"hostname_settings.{h}.min_tls_version", "protocol", pv, f"{h}: minimum TLS version {pv} (per-hostname override)", api=f"cdn.min_tls:{h}", attrs={"protocol_version": pv, "setting": "minimum"})
            if hs.get("ciphers"):
                _ciphers(e, f"hostname_settings.{h}.ciphers", list(hs["ciphers"]), f"{h}:")
        for cp in z.get("certificates") or []:
            sig = str(cp.get("signature_algorithm") or cp.get("signature") or "")
            m = re.search(r"(?i)(ecdsa|rsa|ed25519)", sig)
            if m:
                algo = {"ecdsa": "ECDSA", "rsa": "RSA", "ed25519": "Ed25519"}[m.group(1).lower()]
                e(f"certificates.{cp.get('id') or cp.get('type') or 'cert'}", "signature", algo, f"Edge certificate ({cp.get('type', 'unknown type')}) signed with {algo}", role="signature",
                  api=f"cdn.cert:{cp.get('id') or sig}", attrs={"hosts": (cp.get("hosts") or [])[:10], "trust_tags": ["tls_server"], "validity_years": cp.get("validity_years")},
                  lim=["edge certificate attributes come from the provider API; the certificate actually served is observable by probing the hostname"])
        for cp in z.get("certificates") or []:
            if not re.search(r"(?i)(ecdsa|rsa|ed25519)", str(cp.get("signature_algorithm") or cp.get("signature") or "")):
                gaps.append({"scope": f"certificate {cp.get('id') or cp.get('type') or '?'}", "gap": "certificate key type not reported by the provider",
                             "impact": "the signature algorithm of this edge certificate is unknown from this source; probe the hostname to see what is actually served"})
        for cp in z.get("certificates") or []:
            ed = str(cp.get("expiry_date") or "")[:10]
            fetched = str(data.get("fetched") or "")[:10]
            if ed and fetched and ed < fetched:
                gaps.append({"scope": f"certificate {cp.get('id') or '?'}", "gap": f"certificate on the account expired on {ed}",
                             "impact": "listed in the account but expired; not proof that it is served - clean it up, and probe the hostname to see what is actually presented"})
        if st.get("ssl") is False:
            if any(r.get("proxied") and str(r.get("type", "")).upper() in ("A", "AAAA", "CNAME", "ANAME") for r in z.get("records") or []):
                e("settings.ssl", "protocol", "PLAINTEXT-TRANSPORT", f"{dom}: HTTPS is switched off at the edge for a zone that has proxied hostnames", api="cdn.edge_https_off",
                  flags=[("high", "edge HTTPS disabled while hostnames are proxied through the CDN")])
            else:
                gaps.append({"scope": dom, "gap": "edge HTTPS is off for this zone (no proxied hostnames, so likely DNS-only)", "impact": "no edge TLS to assess here"})
        if not (z.get("certificates") or []):
            gaps.append({"scope": dom, "gap": "edge certificate details not available", "impact": "signature algorithm / key type of the certificate served at the edge is unknown from this source"})
        # ---- edge -> origin leg ---------------------------------------------------------------------------------------------
        zmode = z.get("edge_to_origin") if z.get("edge_to_origin") in MODES else "unknown"
        records = z.get("records") or []

        def leg(mode: str, who: str, loc: str):
            if mode == "http":
                e(loc, "protocol", "PLAINTEXT-TRANSPORT", f"{who}: edge-to-origin leg is unencrypted (TLS ends at the CDN edge; traffic to the origin crosses the network in plaintext)", api=f"cdn.origin_http:{who}",
                  attrs={"tls_termination": True})
            elif mode == "https_unverified":
                e(loc, "protocol", "TLS-VERIFY-DISABLED", f"{who}: edge-to-origin TLS does not validate the origin certificate", api=f"cdn.origin_noverify:{who}",
                  lim=["encrypted but unauthenticated toward the origin: an on-path attacker can impersonate it"])
            elif mode == "https_unvalidatable":
                gaps.append({"scope": who, "gap": "edge-to-origin uses HTTPS but certificate validation is not exposed by the provider API", "impact": "encrypted, but whether the origin is authenticated cannot be confirmed from provider data"})
            elif mode == "unknown":
                gaps.append({"scope": who, "gap": "edge-to-origin encryption mode not exposed", "impact": "cannot tell whether the CDN reaches the origin over TLS, or whether it validates the certificate"})

        leg(zmode, dom, "settings.edge_to_origin")
        proxied = [r for r in records if r.get("proxied") and str(r.get("type", "")).upper() in ("A", "AAAA", "CNAME")]
        dns_only = [r for r in records if not r.get("proxied") and str(r.get("type", "")).upper() in ("A", "AAAA", "CNAME")]
        origins: dict[str, Asset] = {}
        hidden = 0
        for r in proxied:
            host = r.get("name") or dom
            content = str(r.get("content") or "").strip()
            ha = ctx.add_asset(make_asset("cdn_hostname", host, zone.id, hostname=host, proxied=True, record_type=r.get("type"), origin=content or None), "cdn.edge_config")
            ha.parent_id, ha.exposure, ha.exposure_basis = zone.id, "external", "proxied through CDN edge"
            ha.context["wtype"] = "cdn_hostname"
            own_mode = r.get("edge_to_origin") if r.get("edge_to_origin") in MODES else zmode
            ctx.cov.record(ha.id, "cdn.edge_config", "partial", f"edge TLS policy is read for the whole zone {dom} (minimum TLS version, SSL mode, ciphers); no per-hostname override was read" if not z.get("hostname_settings") else f"edge TLS policy read for zone {dom} and its per-hostname overrides", plane="edge")
            ctx.cov.record(ha.id, "cdn.origin_tls", "not_attempted", f"origin {content or '(unknown)'} not probed: assessing it needs an authorised active scan of that address", plane="origin")
            ha.context["visibility_gaps"] = [
                {"scope": host, "gap": "origin-side TLS not assessed", "impact": f"traffic from the CDN to the origin ({content or 'address not exposed'}) is {'unencrypted' if own_mode == 'http' else 'encrypted' if own_mode.startswith('https') else 'of unknown encryption'}; what the origin accepts (versions, ciphers, certificate, post-quantum support) was not probed"},
                {"scope": host, "gap": "edge certificate and cipher details may be missing", "impact": "see the zone page: the certificate served at the edge and the accepted cipher suites come from the zone, not from this hostname"}]
            if r.get("edge_to_origin") in MODES and r.get("edge_to_origin") != zmode:
                leg(r["edge_to_origin"], host, f"records.{host}.edge_to_origin")
            if not content or HIDDEN_ORIGIN.search(content):
                hidden += 1
                gaps.append({"scope": host, "gap": "origin not discoverable" + (" (behind a tunnel)" if content else ""), "impact": "the origin side of this hostname cannot be assessed from provider data"})
                continue
            if content not in origins:
                oa = ctx.add_asset(make_asset("other", f"origin:{content}", None, role="cdn_origin", address=content), "cdn.origin_discovery")
                oa.context["wtype"] = _origin_kind(content)
                oa.exposure, oa.exposure_basis = "unknown", "origin reachability from this machine is not known"
                ctx.cov.record(oa.id, "cdn.origin_probe", "not_attempted", "origin not probed: assessing it needs an authorised active scan of the origin address", plane="origin")
                origins[content] = oa
            ha.context.setdefault("relations", []).append({"kind": "edge_to_origin", "to": origins[content].id})
            origins[content].context.setdefault("relations", []).append({"kind": "origin_of", "to": zone.id})
        dns_sum = {"private": 0, "public": 0, "name": 0}
        for r in dns_only:
            host = r.get("name") or dom
            tgt = str(r.get("content") or "")
            kind = _addr_kind(tgt)
            ha = ctx.add_asset(make_asset("cdn_hostname", host, zone.id, hostname=host, proxied=False, record_type=r.get("type"), origin=r.get("content")), "cdn.edge_config")
            ha.parent_id, ha.context["wtype"] = zone.id, "cdn_hostname"
            dns_sum[kind or "name"] += 1
            if kind == "private":
                ha.exposure, ha.exposure_basis = "internal", f"DNS-only record pointing to the private address {tgt}"
                why = f"{tgt} is a private address: reachable only if this machine can route to it (for example over a VPN), and from such a machine it is probed like any other target"
            elif kind == "public":
                ha.exposure, ha.exposure_basis = "external", f"DNS-only record pointing to the public address {tgt}"
                why = f"{tgt} is a public address that is served directly. Add it under Assets > Add assets > IP and port to probe its TLS"
            else:
                why = f"the record points to {tgt or 'a name'}; assess that name as its own endpoint"
            ctx.cov.record(ha.id, "cdn.edge_config", "unsupported", "DNS-only record: traffic does not pass through the CDN, so the zone's edge TLS policy does not apply to this hostname", plane="edge")
            ctx.cov.record(ha.id, "net.tls_handshake", "not_attempted", why, plane="endpoint")
            ha.context["visibility_gaps"] = [{"scope": host, "gap": "not behind the CDN (DNS-only)", "impact": why}]
        if dns_only:                                       # one line on the zone instead of one row per hostname
            bits = [f"{n} {lab}" for n, lab in ((dns_sum["private"], "point to private addresses"), (dns_sum["public"], "point to public addresses"), (dns_sum["name"], "point to other names")) if n]
            gaps.append({"scope": dom, "gap": f"{len(dns_only)} DNS-only hostname(s) are not behind the CDN: " + ", ".join(bits),
                         "impact": "the edge TLS policy does not apply to them. Each one is listed under this zone with its own explanation; private addresses are probed like any other target from a machine that can route to them (for example over a VPN)"})
        for ex in z.get("origins") or []:
            addr = str(ex.get("address") or ex.get("host") or "").strip()
            if addr and addr not in origins:
                oa = ctx.add_asset(make_asset("other", f"origin:{addr}", None, role="cdn_origin", address=addr, port=ex.get("port")), "cdn.origin_discovery")
                oa.context["wtype"] = _origin_kind(addr)
                ctx.cov.record(oa.id, "cdn.origin_probe", "not_attempted", "origin not probed: assessing it needs an authorised active scan of the origin address", plane="origin")
                oa.context.setdefault("relations", []).append({"kind": "origin_of", "to": zone.id})
                origins[addr] = oa
        # ---- coverage: never 'assessed' from the edge alone -------------------------------------------------------------------------
        if unavailable:
            for u in unavailable:
                gaps.append({"scope": dom, "gap": f"{u.get('what')} not retrieved ({u.get('reason')})", "impact": "edge policy is incomplete: absence of a finding here is not evidence of a good setting"})
        if not st and not z.get("hostname_settings"):
            ctx.cov.record(zone.id, "cdn.edge_config", "inaccessible", "no edge settings were provided or readable", plane="edge")
        elif unavailable or not st:
            ctx.cov.record(zone.id, "cdn.edge_config", "partial", f"{len(unavailable)} setting group(s) unavailable", plane="edge", unavailable=unavailable)
        else:
            ctx.cov.record(zone.id, "cdn.edge_config", "success", f"{e.n} cryptographic edge settings parsed", plane="edge")
        if not proxied:
            ctx.cov.record(zone.id, "cdn.origin_discovery", "inaccessible" if not records else "partial",
                           "no proxied DNS records available: origins cannot be identified" if not records else "no proxied (CDN-fronted) records found", plane="origin")
        elif hidden or len(origins) < len({r.get('content') for r in proxied}):
            ctx.cov.record(zone.id, "cdn.origin_discovery", "partial", f"{len(origins)} origin(s) identified, {hidden} hostname(s) with undiscoverable origins", plane="origin")
        else:
            ctx.cov.record(zone.id, "cdn.origin_discovery", "success", f"{len(origins)} origin(s) identified from DNS/pools", plane="origin")
        ctx.cov.record(zone.id, "cdn.origin_tls", "unsupported", "provider APIs do not expose what the origin accepts or what the edge negotiates toward it. Probe the origin address directly (authorised) to assess the origin side.", plane="origin")
        gaps.append({"scope": dom, "gap": "origin-side TLS (versions, ciphers, certificate, post-quantum support) not assessed", "impact": "the zone is reported partially assessed; edge visibility is not a statement about the origin"})
        zone.context["visibility_gaps"] = gaps
        zone.context["origins"] = sorted(origins)
    ctx.audit.log("cdn_analysed", provider=provider, zones=len(zones), source=source)


def collect(ctx: Ctx):
    for t in ctx.scope.targets.get("cdn", []):
        p = Path(t["path"])
        txt = read_text_safe(p, 100_000_000)
        why = ""
        data = None
        if txt is None:
            why = "the export file could not be read (missing, unreadable or binary)"
        else:
            try:
                data = json.loads(txt.lstrip("\ufeff"))
            except (json.JSONDecodeError, TypeError, RecursionError) as e:
                why = f"CDN export is not valid JSON ({type(e).__name__}: {e}; starts with {txt[:60]!r})"
        if not isinstance(data, dict):
            if not why:
                why = "CDN export is JSON but not an object with a 'zones' list"
            a = ctx.add_asset(make_asset("cdn_zone", f"{t.get('provider', 'cdn')}:{p.name}", None, source=p.name), "cdn.edge_config")
            ctx.cov.record(a.id, "cdn.edge_config", "failed", why, plane="edge")
            continue
        analyze(ctx, data, p.name)
