# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Dates use UTC.

## [Unreleased]

## [1.1.0.post1] - 2026-12-17

- Docs only: the README diagrams are images so they display on PyPI; `pip install pqc-atlas` added to the quick start.

## [1.1.0] - 2026-12-17

### Live runs, durable background work

- Reports: internal ids (`issuing_ca`, `root_ca`, `intermediate_ca`, `confirmed_trusted`, ...) and `EC-KEYTYPE` no longer print in titles, impact text or the certificate table; a foreign certificate's signature-planning card folds into the hostname-mismatch finding (no duplicate card, no "deferred" wording).

- **Run page:** no more literal "null" under the progress bar at the start and end of a run (null children are now dropped by every DOM append/replace).
- **Report text:** "EC-KEYTYPE" prints as "EC"; the "also plan the signature/key migration" note no longer prints garbled algorithm names ("Certificate key", "Default key") or repeats; a certificate presented under a name it does not cover shows "unknown: verify DNS first" as owner in Appendix B instead of "you".

- **Group reports include certificates.** A group's run now contains every descendant of its assets (host, endpoint, certificate). Before, certificates two levels down were dropped, so Appendix B said "no certificate was recorded" and certificate findings were missing.
- **Report wording.** The HTML cap marker no longer prints a literal `<strong>` tag; impact lines read as sentences.

- **MCP server.** `POST /mcp` (HTTP, Bearer API key) and `pqc-atlas mcp` (stdio). Tools: `assess_asset` (one host, assessed immediately), `get_assessment_status`, `get_assessment_result` (summary plus a ZIP of every report format). Keys are created in the web UI. See `docs/MCP.md`.
- **Shared hubs refuse private scan targets** (loopback, link-local, private ranges, names resolving to them) unless `PQC_ATLAS_ALLOW_PRIVATE_TARGETS=1`; the Kubernetes manifest adds an egress NetworkPolicy.
- **Finding drawer** no longer slides under the top bar.
- **One run indicator.** The top bar shows a single "N runs in progress" chip; a popover lists every run with open, cancel and answer actions and a "just finished" section. Ten runs no longer mean ten banners.
- **Run page redesign.** Live percentage, elapsed time, ETA, rate and finding count, a step timeline, a live log that follows new lines, result tiles when done, and a clear card when a run asks for approval or an answer.
- **Runs survive the browser.** Every long job runs on the server; closing the tab or navigating away never stops it, and a new session re-attaches to it. Subdomain lookup for bulk add now runs inside the server job instead of the browser.
- **Restart recovery.** A run that was active when the hub stopped is recorded in the history as "interrupted" instead of silently vanishing.
- **Live updates (SSE).** The stream announces a reconnect delay, pages notice an ended session, and refreshes are coalesced so a busy scan does not cause refresh storms. Every active run is always in the feed, however many newer runs finished.
- **Reports page.** Generation is a background job; downloads and the zip only serve already generated files and never generate in the request.
- **Findings CSV export.** One row per affected endpoint (host, port) with severity, title, owner, effort, evidence, where and how to fix, how to verify and rule; the current filter is applied.

### Fixed
- Stopping the hub (SIGTERM or Ctrl-C) during a large scan no longer waits for the remaining targets; the aborted scan is not stored as a result.
- A group with no assets (typically "Ungrouped") is no longer shown as assessed.

### Added (packaging and docs)
- Package metadata for PyPI, a trusted-publishing workflow, and a README and screenshots that match the current hub.

### Added (hub: findings by root cause, coverage overview)
- **Findings by root cause** is the default Findings view: the same cards as the report (stable `PQA-nnn` ids, plain titles, where-to-fix for CDN-fronted endpoints, before-you-change-anything, evidence, remediation, verification, affected endpoints), severity chips, search, group filter and CSV export. The per-asset triage view stays as *By asset*. API: `GET /api/findings/causes[?group=]`, computed from the report model so hub and report cannot disagree.
- **Coverage overview**: stacked bar (fully / partly / not reached) and the not-reached causes with "what to do", using the report's single endpoint-count definition.

### Changed (hub UI)
- **Settings** is now tabbed (Assessment, Report writer, Asset types, Account) with a row layout, real toggle switches, aligned fields and a filterable asset-type table. **CDN ranges (edge attribution)** is a status table (provider, ranges, in effect / stale / off, source) with one "Update ranges" panel (refresh published list, fetch from URL, paste).

- **Add assets** is a two-column form (list on the left; ports, group and options on the right) with a live value count, an **Upload files** tab (it had no entry point), and a group chooser that **creates a group on the spot**: search, pick, or type a new name and press *Create*. Overview no longer shows a focus ring around the page area, and the sidebar no longer grows its own scrollbar on short windows.

### Security (multi-user isolation)
- Multi-user mode has **no default workspace**: a request that reaches a workspace without an authenticated user fails closed (401) instead of falling back to a shared one.
- The live-event stream (`/api/events`) ends when the session is signed out, the account is disabled or the token is revoked.
- `GET /api/groups/<id>/report` no longer starts a report job (a state-changing GET); unknown groups return 404 instead of 500 on report downloads.
- New end-to-end tests (`tests/test_tenant_isolation.py`) prove over HTTP that another user, and an administrator, cannot read, change or learn anything about a user's assets, findings, groups, reports, jobs, tokens or events.

### Fixed (deployment)
- `.dockerignore` added so a local `ws/` (database, vault key) can never be copied into an image; the Dockerfile no longer needs build-time files at runtime.
- Kubernetes manifests: names used `pqc_atlas` (invalid for Kubernetes) and the scanner image entry point did not exist; both corrected. The hub manifest gains an Ingress, a writable `/tmp` for the read-only root filesystem, readiness on `/api/ready`, Secure cookies and a first-administrator Secret.

### Fixed (hub)
- **Background jobs ran in the wrong workspace in multi-user mode**: job closures read `app.ws` on their own thread and got the default workspace instead of the starting user's. Jobs now bind their owner's context.
- A group typed in *Add assets* that did not exist was silently ignored; it is now created.

### Fixed (reports)
- Consolidated findings (TLS 1.0+1.1, placeholder certificates absorb hostname mismatch, superseded draft hybrid groups dropped), CDN-aware "where to fix", one shared coverage count, readable print layout (no near-empty pages, body >= 11 pt), compact appendices.

### Added (Kubernetes deployment)
- **`/api/health`** — an unauthenticated, data-free endpoint for liveness/readiness probes (`{"ok": true, "mode": ...}`); it sits before the auth gate and exposes nothing.
- **`PQC_ATLAS_ALLOWED_HOSTS`** — comma-separated hostnames the hub accepts in the Host header when running behind an Ingress/Service (the DNS-rebinding gate rejected everything non-loopback before, which made any proxied deployment impossible). Wildcards are never accepted; loopback always passes.
- **SIGTERM handling** — Kubernetes sends SIGTERM on pod shutdown: the hub now stops accepting, cancels running jobs so their history is recorded, and exits cleanly. In-flight scans are still lost (they are threads); finished results are already committed.
- **Helm chart** (`deploy/helm/pqc-atlas`) for the multi-user hub: one replica (SQLite), block storage, existing Secrets only, optional Ingress and egress NetworkPolicy, OpenShift-compatible security context. See `docs/KUBERNETES.md`.

### Fixed

### Added (multi-user mode)
- **`--multi-user` flag on `pqc-atlas serve`** (env: `PQC_ATLAS_MULTI_USER=1`): a feature flag selecting the mode. Default **off** = today's single-user local mode, unchanged (one workspace, the printed URL token, works offline on a laptop). On = user accounts: a login page, one-time admin bootstrap link printed at startup, server-side sessions (7-day expiry, revoked on logout), PBKDF2-HMAC-SHA256 passwords (600k iterations, stdlib only), and **one sealed workspace per user** — each user's assets, findings, uploaded evidence, credential vault and runs live in their own directory with their own database, so no user can ever see another user's files or analysis; that is isolation by construction, not by query filters.
- **Personal API tokens** (multi-user mode): created in Settings with a label, shown once, stored only as a SHA-256 hash; authenticate scripts and the planned MCP server via `Authorization: Bearer <token>` (the `X-Token` header keeps working). Deleting a token immediately stops everything using it.

### Changed (progress for everything slow)
- **Bulk delete** now runs as a background job with per-asset live progress ("12 of 20 deleted"); the Assets table empties as it goes. **Bulk finding updates** (status/owner/team) also run as jobs. Both endpoints return a `job_id`; no schema change.

### Changed (concurrency, part 2: slow work leaves the request thread)
- Every slow POST handler now returns immediately with a `job_id` and runs in a background job with live status: the subdomain lookup (crt.sh, up to 30 s), CDN-range list downloads, the report writer (test / write / rewrite, up to its 120 s timeout), direct connector runs, direct authorised scans, and **upload -> confirm imports** (an archive import can run the whole engine). The top bar shows each run; cards that wait for a result (Add assets with subdomain lookup, proposal import, range fetch buttons) follow the run and update in place.
- Known multi-user note: the hub still has a single shared URL token and no per-user identity; the audit log records "user" vs "system" only, plus the authorisation reference typed for active scans. Adding real user identity is a separate feature.
- The workspace database now runs in **WAL mode** with a busy timeout: readers never block the writer and the writer never blocks readers - safe for several people using one hub at the same time (GETs stay instant while a scan ingests).
- The global request lock is gone. Writes serialise at the SQLite transaction level only; slow work never holds a lock another request needs. The one serialization kept: **one refresh per stored connection at a time** (a provider API must not be hit twice concurrently with the same key); different connections run in parallel. Measured: while a hanging 30 s lookup runs, small writes from other threads complete in < 0.1 s (previously 30.2 s behind the global lock).
- Every committed write path now bumps the workspace revision: `add_type` and the taxonomy seed (which commit through the transaction helper) previously did not, so live pages never refreshed after adding an asset type. Fixed; a regression test asserts the SSE-visible revision moves.

### Changed
- Positive observations (hybrid/post-quantum in use) now carry a plain-language explanation instead of empty "Why it was flagged" / "Recommended" sections: the priority reason states what was negotiated and that it is the expected outcome, and the recommendation is an explicit "no action" with the boundary of the observation (authentication is assessed separately). The finding detail page never renders an empty section header — a positive observation shows one muted "Observed, no action required" line instead, and a P0–P4 priority legend is shown on the Findings page.

### Added
- **CDN range attribution**: when a scanned endpoint resolves into a provider's published IP ranges, the result is marked as describing the CDN edge, not the origin. The three providers' published lists (Cloudflare v4+v6, ArvanCloud, Sotoon) are **bundled and in effect from the first scan**; the Connections page replaces a default with a fresh fetch (explicit click, https only), pasted ranges or switches a provider **off** (restorable). Snapshots keep source, fetch time, line counts and a content hash, are marked stale after 30 days, and a failed or empty fetch keeps the previous one. There is **no attribution finding**: a CDN-fronted endpoint keeps its normal coverage (fully probed stays *assessed*) with the edge/origin note; Findings shows one expandable **CDN** row with the fronted endpoints; every finding of a fronted asset carries a red *behind {provider}* badge (drawer, Markdown/HTML/printable reports; `cdn_provider`/`cdn_ranges` columns in CSV and SARIF). Assets gets the badge and a provider filter. The top bar no longer narrates "open the run", and Select-all in Assets selects every matching asset across pages, not just the visible page. The ranges are reference data only and are never expanded into scan targets.

- Live **Sotoon CDN** connector over the documented delivery API v2.1 (`api.sotoon.ir`, tag "CDN and DNS (v2.1"): websites (CDN configs) with per-hostname TLS settings, DNS zones with QuickCDN-flagged records, and upstream origin servers. Bearer token + workspace UUID. Untested against the real service (no account); the file-import path still works.
- Cloudflare: reads `security_header` (HSTS), `origin_tls_client_auth` (authenticated origin pulls) and the origin key-exchange policy settings `auto_origin_tls_kex` and `origin_tls_compliance_modes`. A `pqh` (post-quantum hybrid) compliance mode becomes a hybrid-KEX finding; its absence is an explicit gap, not proof of classical-only key exchange.
- Cloudflare: certificate packs and per-hostname TLS settings are now read across **all pages** (they are paginated; the connector previously saw only the first page).
- ArvanCloud: reads `hsts_status`, `https_redirect` and `quic_status`; a Bearer (user JWT) token is now sent as `Bearer`, not wrapped in `Apikey`.
- Edge findings for HSTS disabled and for plain HTTP not being redirected to HTTPS (low severity), from the shared settings keys.
- A 403 from Cloudflare now names the permission the failed endpoint needs (per endpoint, not a generic hint).

### Added
- The "Open findings" tile is split into **Risks** and **Observations**: findings whose quantum risk and HNDL are both "none" (hybrid/PQC in use, strong ciphers, protocol versions) are positive observations, not risks. The split is also recorded in metrics; the raw total stays in the per-priority counts.
- Findings page: a "Show positive observations" filter (on by default, nothing hidden unless you untick it) and a distinct green "Observed" badge for such findings.
- Finding caveats (e.g. "handshake not completed (no decapsulation key)") now travel into every export: a `limitations` property in SARIF, a `limitations` column in findings.csv, a Caveats column in the report's Top-findings table, and a per-asset caveats note in the printable report.

### Changed
- TLS cipher-suite findings are grouped per algorithm family (one finding per cipher/size/mode, e.g. "AES-256-GCM", with every suite name listed in the finding), instead of one finding per suite — a fully checked TLS host now reports ~15 findings instead of ~31. The SHA-1-MAC and static-RSA-key-transport weaknesses stay in their own severity-separated findings, so a weak suite can never hide inside a good-looking group. Finding IDs are stable per family across runs and do not change when suites are added or removed.
- The hybrid key-exchange findings "negotiated" and "supported" for the same group merge into one finding carrying both probe methods; groups that are supported but never negotiated stay separate.

### Fixed
- Local (single-user) mode was broken by the multi-user work: the printed URL is `/` with `?token=…` — a static path — and the token→cookie exchange had ended up below static serving, so the hub answered "login required" to everything. The exchange again runs first; a regression test opens the printed URL and asserts the API works.

### Fixed
- ArvanCloud: record contents for TXT (`text`), SRV (`target`) and ANAME (`location`) value objects were dropped (became null); only A/AAAA/CNAME/NS/MX values were read. Record values are now read by the keys the published 4.0 OpenAPI spec documents.
- ArvanCloud: the "0 domains" hint suggested a base URL that does not exist; it now names the alternative servers from the API's own specification.
- Error bodies of the form `{"message": "..."}` (ArvanCloud, and others) are now reduced to the text message instead of dumping raw JSON into the error.

### Changed
- Cloudflare requests are paced at 0.30 s to stay under the documented account-wide limit of 1200 requests per 5 minutes (429 with `Retry-After` is still retried with backoff).

## [1.0.0] - 2026-12-06

Initial public release.

### Core
- Read-only post-quantum cryptography inventory: network endpoints (TLS handshake probing, SSH banners/host keys), domains (with optional subdomain discovery from public certificate logs), SSH hosts via allow-listed read-only SFTP, CDN zones and hostnames.
- Coverage honesty model: every asset is *assessed* / *partially assessed* / *inaccessible* / *failed*; partial evidence never becomes "assessed"; **nothing is ever labelled "quantum-safe"**.
- Separate classical risk, quantum risk, HNDL exposure, migration readiness, evidence quality and confidence — no single magic score.
- Advisory migration roadmap (P1–P4).

### Sources (live, read-only)
- Cloudflare and ArvanCloud CDN connectors (GET-only API reads).
- Importers: FortiGate/FortiOS config, AWS KMS/ACM, GCP KMS, Azure Key Vault exports, kubectl lists and K8s export archives, CycloneDX/SPDX SBOMs, host filesystem and repository archives, nginx/apache/haproxy/sshd/IPsec/OpenVPN/WireGuard configs, PEM files.
- AWS, Azure, GCP and Kubernetes/OpenShift live collectors exist in the code base (not shown in the web UI, not validated against real accounts — experimental).

### Interface and exports
- Local web workspace (loopback, token cookie, CSP, encrypted credential vault) and a CLI (`scan`, `query`, `report`, `diff`, `merge`, `serve`).
- Evidence-backed findings workflow (group, filter, assign, status, notes, activity history).
- Exports: printable HTML, Markdown, CSV (inventory, coverage, CMDB), SARIF 2.1.0, CycloneDX 1.6 CBOM, SIEM JSONL.
- Optional per-run LLM plain-language report (off by default; no secrets sent).

[Unreleased]: https://github.com/cy83rc0llect0r/pqc-atlas/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/cy83rc0llect0r/pqc-atlas/releases/tag/v1.1.0
