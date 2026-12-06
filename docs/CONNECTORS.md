# Connectors

A connector turns a provider into a normalised export; the engine analyses that export, so live and offline data share one path. Connectors issue **GET only**, HTTPS only (HTTP allowed to localhost for tests), no redirects, timeouts, request spacing; the key is held in memory for the call and scrubbed from error text. Every API failure becomes an explicit "unavailable" entry = visibility gap.

| Connector | Live (read-only) | What is verified |
|---|---|---|
| Cloudflare | zones, zone settings (min TLS, TLS 1.3, SSL mode, ciphers, HTTP/2/3), per-hostname TLS settings, DNS records, certificate packs | Bearer-token auth and these paths follow Cloudflare's documentation; certificate-pack field names are best-effort |
| ArvanCloud | domains, DNS records (per-record `cloud` and `upstream_https`), `GET /domains/{domain}/ssl` (ssl_status, tls_version), certificates | Base URL, `Apikey` auth, SSL fields from published docs/SDKs; certificate endpoint shape **unverified**. Arvan has no zone-level origin mode: it is per record, and origin certificate validation is not exposed, so it is reported as a gap |
| Sotoon | none | no public API documentation found: **import only** (format below) |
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
 "settings":{"min_tls_version":"1.2","tls_1_3":"on","ciphers":["ECDHE-RSA-AES128-GCM-SHA256"]},
 "hostname_settings":[{"hostname":"a.example.ir","min_tls_version":"1.2","ciphers":[]}],
 "certificates":[{"id":"","type":"","hosts":[],"signature_algorithm":"ECDSA-SHA256"}],
 "records":[{"type":"A","name":"www.example.ir","content":"10.0.0.5","proxied":true}],
 "origins":[{"address":"10.0.0.5","port":443}],
 "unavailable":[{"what":"certificate packs","reason":"HTTP 403"}]}]}
```
## What is concluded, and what never is
* Edge TLS policy findings (min version, TLS 1.3 off, cipher families, static-RSA suites = no forward secrecy). These are *configured*, not *negotiated*.
* Edge-to-origin: `http` -> plaintext finding; `https_unverified` -> no origin validation finding; `unknown` -> gap. Cloudflare `off/flexible` = http, `full` = unverified, `strict` = verified.
* Proxied records give origins (declared, unprobed assets). Tunnel targets (`cfargotunnel.com`) = origin not discoverable. DNS-only records = served directly, edge policy does not apply.
* Hosts a zone reveals that are not assets yet (DNS-only targets and discovered origins, private **and** public, deduplicated by address) are offered right after a fetch or import: add them with a port list, or decline and add them later from the zone page. Private addresses are normal scan targets when this machine can route to them (for example over a VPN); each hostname that shares an address is sent as SNI when it is probed.
* **A CDN zone is never "assessed" from the edge alone**: `cdn.origin_tls` is always an explicit gap; the origin must be probed (authorised) to assess it.

## Other importers
FortiGate/FortiOS config (`fortios`), AWS KMS/ACM, GCP KMS, Azure Key Vault exports, CycloneDX/SPDX SBOMs, kubectl lists and K8s export archives, host filesystem and repository archives, nginx/apache/haproxy/sshd/IPsec/OpenVPN/WireGuard configs, PEM files. Add a new importer by registering a recognizer in `hub/classify.py` and a strategy in `hub/ingest.py`; add a connector by subclassing `Connector` and calling `register`.
