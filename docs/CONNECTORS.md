# Connectors

A connector turns a provider into a normalised export; the engine analyses that export, so live and offline data share one path. Connectors issue **GET only**, HTTPS only (HTTP allowed to localhost for tests), no redirects, timeouts, request spacing; the key is held in memory for the call and scrubbed from error text. Every API failure becomes an explicit "unavailable" entry = visibility gap.

| Connector | Live (read-only) | What is verified |
|---|---|---|
| Cloudflare | zones, zone settings (min TLS, TLS 1.3, SSL mode, ciphers, HTTP/2/3, HSTS `security_header`, always_use_https), per-hostname TLS settings, DNS records, certificate packs, authenticated-origin-pulls setting, origin KEX policy (`auto_origin_tls_kex`, `origin_tls_compliance_modes` incl. post-quantum hybrid `pqh`) | Bearer-token auth, paths, pagination caps (`/zones` 50/page, certificate packs 50/page, DNS records 100/page, per-hostname settings 1000/page) and setting ids follow Cloudflare's published OpenAPI. Requests are paced to stay under Cloudflare's account-wide limit (1200 per 5 minutes); 429 replies are retried with `Retry-After`. Not tested against a live account |
| ArvanCloud | domains, DNS records (per-record `cloud` and `upstream_https`, record values by type: A/AAAA `ip`, CNAME/NS/MX `host`, SRV `target`, TXT `text`, ANAME `location`), `GET /domains/{domain}/ssl` (ssl_status, tls_version, HSTS, HTTPS redirect, QUIC), certificates | `Apikey` and bearer auth, paths, pagination (`meta.last_page`) and field names follow the published OpenAPI spec (v4.x, served from <https://www.arvancloud.ir/api/cdn/4.0>; servers: `napi.arvancloud.ir`, `api.cloud.arvan.ir`, `cdn.arvanapis.ir`). Arvan has no zone-level origin mode: it is per record, and origin certificate validation is not exposed, so it is reported as a gap. Not tested against a live account |
| Sotoon | websites (CDN configs: per-hostname TLS settings - managed/custom certificate, minimum TLS version, forced HTTPS) and DNS zones (records grouped by name, with the per-record QuickCDN/cloud flag), upstream origin servers | A **live** connector over the documented delivery API v2.1 (`https://api.sotoon.ir`, OpenAPI + Redoc, tag "CDN and DNS (v2.1)"). Bearer token + workspace UUID, GET-only list endpoints, not paginated. **Untested against the real service** (no account): shapes follow the published OpenAPI description, and certificate details are not exposed by the API, so they stay an explicit gap |
| AWS | KMS (ListKeys, DescribeKey) and ACM (ListCertificates) per region | SigV4 signing is checked against AWS's published test vector; the request flow is tested against a local fake, not against AWS |
| Azure | Key Vault keys (list + get) via client credentials or a pasted bearer token; vaults by URL or discovered from a subscription | tested against a local fake, not against Azure |
| Google Cloud | Cloud KMS key rings and keys using an access token you provide (`gcloud auth print-access-token`) | tested against a local fake. Service-account key files are not supported (signing needs RSA, which the Python standard library lacks) |
| Kubernetes / OpenShift | direct HTTPS to the API server with a bearer token (GET list/get only; paginated) | no kubectl or oc needed. Address, token, optional cluster CA, TLS verification on by default (turning it off is recorded as a limitation). Secrets are not read unless you opt in, and then only certificate fields are kept. OpenShift user tokens (sha256~...) work, and the token is checked against /apis/user.openshift.io/v1/users/~ |

All of them can also be **imported** from files instead of fetched live (Add assets, then upload).

Live calls are HTTPS `GET`. The only `POST`s are provider RPCs that read data (AWS List/Describe actions, OAuth token requests); they are allow-listed in code.

## Format `pqc-atlas-cdn/1`
```json
{"format":"pqc-atlas-cdn/1","provider":"sotoon","zones":[{"id":"","name":"example.ir","status":"active","plan":"",
 "edge_to_origin":"http|https_unverified|https_verified|unknown",
 "settings":{"ssl":true,"min_tls_version":"TLSv1.2","tls_1_3":"on","ciphers":["ECDHE-RSA-AES128-GCM-SHA256"],
   "hsts":false,"https_redirect":true,"origin_tls_compliance_modes":["pqh"]},
 "hostname_settings":[{"hostname":"a.example.ir","min_tls_version":"1.2","ciphers":[]}],
 "certificates":[{"id":"","type":"","hosts":[],"signature_algorithm":"ECDSA-SHA256"}],
 "records":[{"type":"A","name":"www.example.ir","content":"10.0.0.5","proxied":true}],
 "origins":[{"address":"10.0.0.5","port":443}],
 "unavailable":[{"what":"certificate packs","reason":"HTTP 403"}]}]}
```
`settings` keys the connectors normalise across providers: `ssl` (edge HTTPS on/off), `min_tls_version`, `tls_1_3`, `ciphers`, `always_use_https`/`https_redirect` (HTTP->HTTPS redirect), `http2`/`http3`, `hsts` (Strict-Transport-Security), and Cloudflare-only: `origin_tls_compliance_modes`, `auto_origin_tls_kex`, `origin_pulls_client_auth`. A missing key means the provider does not expose it; it is then a gap, never "off".
## What is concluded, and what never is
* Edge TLS policy findings (min version, TLS 1.3 off, cipher families, static-RSA suites = no forward secrecy). These are *configured*, not *negotiated*.
* HSTS off at the edge while hostnames are proxied -> low finding. Plain HTTP not redirected to HTTPS (Cloudflare `always_use_https`, Arvan `https_redirect`, Sotoon `tls.forced`) -> low finding.
* Cloudflare origin key-exchange policy: `origin_tls_compliance_modes` containing `pqh` (post-quantum hybrid) -> a hybrid-KEX finding about the policy; without it -> an explicit gap (which is **not** proof that classical-only groups are used). `origin_post_quantum_encryption` is Cloudflare's deprecated predecessor of these settings (EOL 2026-07-19) and is not read.
* Edge-to-origin: `http` -> plaintext finding; `https_unverified` -> no origin validation finding; `unknown` -> gap. Cloudflare `off/flexible` = http, `full` = unverified, `strict` = verified.
* Proxied records give origins (declared, unprobed assets). Tunnel targets (`cfargotunnel.com`) = origin not discoverable. DNS-only records = served directly, edge policy does not apply.
* Hosts a zone reveals that are not assets yet (DNS-only targets and discovered origins, private **and** public, deduplicated by address) are offered right after a fetch or import: add them with a port list, or decline and add them later from the zone page. Private addresses are normal scan targets when this machine can route to them (for example over a VPN); each hostname that shares an address is sent as SNI when it is probed.
* **A CDN zone is never "assessed" from the edge alone**: `cdn.origin_tls` is always an explicit gap; the origin must be probed (authorised) to assess it.

## Other importers
FortiGate/FortiOS config (`fortios`), AWS KMS/ACM, GCP KMS, Azure Key Vault exports, CycloneDX/SPDX SBOMs, kubectl lists and K8s export archives, host filesystem and repository archives, nginx/apache/haproxy/sshd/IPsec/OpenVPN/WireGuard configs, PEM files. Add a new importer by registering a recognizer in `hub/classify.py` and a strategy in `hub/ingest.py`; add a connector by subclassing `Connector` and calling `register`.
