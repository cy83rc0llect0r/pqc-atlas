# Platform (web workspace) guide

```
pip install .            # installs paramiko, the one dependency
pqc-atlas serve --data ./pqc-atlas-data            # prints http://127.0.0.1:8765/?token=...
pqc-atlas serve --data ./pqc-atlas-data --passphrase-env CS_VAULT_PASS   # vault key derived from a passphrase, never stored
```
Open the printed URL once; the token becomes a cookie. Single user, local, no login. Owner/team are free-text labels, not accounts.

## What you can do
| Area | How |
|---|---|
| Add assets | Upload files (drag & drop), paste a list, manual form, connect a source, authorised active scan |
| Auto-classification | Each upload is sniffed and matched by recognizers. Clear match (>=80% and 20 points ahead) is applied and shown with its reason; otherwise you get one short question. You can always change the type |
| Taxonomy | 57 built-in types stored as data; add types in Settings (or by entering one) with no code change |
| Inventory / detail | Search, filter by type/coverage/exposure; each field shows confirmed / inferred / missing / n/a; relationships; coverage per method; visibility gaps; history |
| Findings | Filters, bulk assignment, status workflow (open, triaged, in progress, mitigated, resolved, accepted risk, false positive), owner/team, notes, change history; why flagged / known / uncertain / recommended |
| Rescans | Resolved only if the asset was re-assessed; a partial re-assessment says so ("absence is not proof of a fix"). Reappearing = regressed; reappearing after "mitigated" = mitigation not effective |
| Coverage | Per asset: assessed / partially / not / inaccessible / ...; missing methods; platform blind spots |
| Migration | Phased roadmap with prerequisites, verification and progress; classical fixes separate from PQC migration |
| Export | CSV (findings, inventory, coverage, CMDB), JSON, SARIF, CycloneDX CBOM, SIEM JSONL, Markdown, HTML report |

## Modes: single-user (default) or multi-user
`pqc-atlas serve` defaults to **single-user local mode**: one workspace, the printed URL token, offline. `--multi-user` (or `PQC_ATLAS_MULTI_USER=1`) selects **multi-user mode**: user accounts with a login page, a one-time admin-setup link printed at startup, sessions revoked on logout, and **one sealed workspace per user** — a user's assets, findings, evidence, vault and runs live in their own directory, so no user can see any other user's data; this is isolation by construction (separate databases, separate vault keys), not row filters. API keys (Account and security) authenticate scripts and the [MCP server](MCP.md) via `Authorization: Bearer <token>`; only their SHA-256 hash is stored.

## Assess, and being asked mid-run
**Assets -> select -> Assess** (or **Connections -> Connect / Refresh**) starts a job. Steps run in order: authorised network probes, connection refreshes, and probes of origin addresses discovered behind a CDN. When a step needs something, the run **pauses and asks**: an API key (stored encrypted, then the step retries; a rejected key is replaced, not duplicated), authorisation to probe addresses it just found, or whether to add hosts a CDN zone revealed (DNS-only and origin addresses, private ones too — private addresses are normal scan targets when this machine can route to them, for example over a VPN; the answer is remembered so the next refresh does not ask again). Answer, and it continues; **Skip** marks the step skipped and the asset stays a reported gap.

**The whole platform is live.** Assessments and pasted lists of any size are processed in batches and each batch is ingested as it finishes, so the workspace changes while you watch. Progress is per target (1, 2, 3, … of 95, not per batch), pushed to the browser over one Server-Sent-Events stream (no polling), so the top-bar light, the run page and inline bars move within a fraction of a second of each probe finishing. A green light means running with live counts; a red pulsing light means a run is waiting for your answer or approval. Every write bumps a workspace revision that rides on the same stream: Overview, Assets, Findings, Coverage, the asset page, Roadmap, Activity, Connections and Reports refresh their data in place as results land — filters, typed text, the selection and which sections you have opened are never touched. (The activity log on the run page stays open while you read it.) Cancel stops between batches and keeps everything already ingested. Lists are paginated 10 records per page: Assets and Coverage by asset, Findings by asset group (10 assets with all their findings per page).

**Speed, within the authorised rate.** Batches run a few at a time (Settings > Assessment: 1 to 10; 1 = off) so connect-timeout waiting overlaps. Each parallel batch gets its share of the rate you authorised — the total request rate is never exceeded. Know which bound you are hitting: when targets ANSWER, each one needs ~20–30 handshakes and the run is rate-bound — threads cannot help, and raising "Handshakes per second" in the Assess dialog (up to 50) is what speeds it up; when targets HANG or are unreachable, the run is latency-bound and the parallel batches overlap the waiting. A rate-limited target shows up as a batch that comes back mostly unreachable: the run then waits 5, then 10, then 15 seconds (Settings: retries), and if it keeps happening it continues one batch at a time. Settings > Assessment also controls whether hosts whose ports could not be reached count as "assessment failed" (default) or stay "not assessed" — applied when results are written and retroactively when you change it.

## Getting out of "not assessed"
Coverage lists each asset that is not fully checked, what is missing, and how to close it (assess it, connect the account, import the missing file). What can be closed from here: network-reachable endpoints (probe), CDN and cloud accounts (connect), clusters (API address and read-only token, no kubectl), files you can upload. What cannot be closed by this tool is listed under "What this tool cannot see at all" in Coverage.

## CDN ranges (edge attribution)
Many scanned targets sit behind a CDN, so the scan measures the CDN edge, not your origin. **Connections > CDN ranges** manages the providers' published IP ranges:

- **The three providers' lists are bundled with the tool and are in effect from the first scan** — Cloudflare (v4+v6), ArvanCloud and Sotoon, no clicks needed. The buttons replace a default with a fresh fetch of the provider's own published list (https only, on your click, never in the background), paste your own ranges for any provider, or switch a provider's default **off** (restorable). A failed or empty fetch keeps the previous snapshot; every snapshot records its source, fetch time, line counts and content hash, and is marked **stale after 30 days**.
- The ranges are **reference data, never scan targets**: they are never expanded into anything, and no CDN /8 is ever turned into thousands of probes.
- During a scan each endpoint is resolved (all addresses, IPv4 and IPv6). An address inside ranges of several providers (or only some of a hostname's addresses) is stated as such — a provider is never picked silently.
- A CDN-fronted endpoint keeps its normal coverage (a fully probed endpoint stays *assessed*): its record and the *behind {provider}* badge state that the result **describes the CDN edge, not the origin**. There is **no attribution finding**: Findings has one expandable **CDN** row listing the fronted endpoints per provider, and every finding of a fronted asset carries a red *behind {provider}* badge (also in the report drawer and in the Markdown/HTML/printable reports; the CSV and SARIF exports carry the same columns/properties).
- The CLI takes the same data with `pqc-atlas scan --cdn-ranges FILE` (repeatable; provider-tagged lines as above).

## Data model
SQLite file `workspace.db` (stdlib, no server). Original uploads are kept content-addressed under `artifacts/`. Asset id equals the scanner's asset id, so every discovery path (upload, connector, authorised scan, CLI run) lands on the same asset. A value you entered or confirmed is never overwritten by a scanner.

## Credentials (API keys)
Entered in Sources & keys; stored **encrypted**; write-only (never displayed or exported); replace or delete any time (delete cannot be undone).
Encryption is stdlib-only (no AES in the standard library): HMAC-SHA256 counter-mode keystream + encrypt-then-MAC (HMAC-SHA256, verified in constant time before decrypting, bound to the record id). Key: random 32 bytes in `vault.key` (0600), or scrypt from `--passphrase-env`. Honest limits: a purpose-built construction from standard primitives, not AES-GCM; with the default key file, whoever can read the whole data directory can decrypt - use a passphrase on shared machines. The vault does not protect against malware running as you.

## Security of the local server
Binds 127.0.0.1; per-start token; Host must be loopback (DNS rebinding); mutating requests need same-origin Origin and JSON (CSRF); strict CSP and no HTML-string rendering in the UI (XSS); size limits; archive extraction rejects traversal, links and devices; errors never include tracebacks. No TLS and no accounts: do not expose it beyond localhost without an authenticated reverse proxy.

## Not implemented / honest limits
Fine-grained RBAC beyond administrator/user, live AWS/Azure/GCP API collection (import exports instead), PDF generation without Chrome/Chromium on the hub machine (use the browser's Print -> Save as PDF), runtime instrumentation. Sotoon has a live connector, but it is untested against the real service. Assets from uploads of single files are always *partially assessed* (the running system was not observed).


## Ports, roll-up, deletion
- One host is one asset. `example.com:443,8443`, `https://example.com:9443` and `example.com` merge into a single asset with ports 443, 8443, 9443; the same applies in the paste box, CSV import and Add one asset. Hosts with no port use 443.
- Scanned `host:port` endpoints become children of the host you declared. The host's coverage is derived from its ports (all assessed: assessed; some: partially assessed). Ports that were never probed are not covered, and the asset page says so. Findings on a port count toward the host, and the Findings page filters by asset including its ports.
- Assets can be deleted (single or bulk), with their ports, findings and coverage. The deletion is recorded in the history.
- Asset types that need data (SBOM, certificate, repository, config file, image, cluster, cloud account, CDN) show what to upload or connect right after you add them.

## SSH inspection
Without a login, an SSH or TLS probe sees only what the server advertises. With "Also log in over SSH" in Assess (the `paramiko` library is installed with the package), the hub asks for a username and a password or key per host (not stored), asks you to confirm the host key fingerprint once, then reads a fixed allow-list of crypto configuration files over SFTP. It runs no commands, writes nothing, never reads private keys, password or shadow files, and strips credential-looking values and private-key blocks before saving. Running processes and the live system stay unobserved, so the host is at best partially assessed.

## Plain-language report (optional, off by default)
Settings > Plain-language report: choose OpenAI or Anthropic, the model (sent exactly as typed, e.g. vendor/model-name), an endpoint (defaults shown) and a key (stored encrypted, replaceable, deletable). Whether a report is written is chosen per run in the Assess dialog. Each request is a single `user` message; reports are kept under Reports, grouped by day, and rendered as Markdown. Only counts, asset names and types, finding titles, priorities and coverage are sent. The prompt forbids calling anything safe or ready. The core pipeline never uses a model.

## Asset groups

Assets can be organised into named groups; assessment and reports work **per group**.

- **Creating groups**: hub → *Groups* → create (name: letters, digits, spaces and `. _ -`, 1–64 chars, case-insensitively unique; any Unicode letters work). CLI: `pqc-atlas group --data ./ws create "Name"`.
- **Assigning assets**: the Groups/Assets pages and `pqc-atlas group --data ./ws assign "Name" <ids...|file|filter:query>`. Each asset belongs to at most one group; assets without a group are the built-in **Ungrouped** group (selectable, cannot be renamed or deleted). Moving never deletes assets or findings.
- **Assessing selected groups**: the assessment dialog takes a list of groups (never a default; at least one required). Only the selected groups' assets are probed — other groups receive no probe and no stored-data change. Each ticked group produces its own run (own id, timing, results) with per-group progress; a failed group does not cancel the others; a second assessment of a running group is rejected.
- **Per-group reports**: generated from the group's *latest run* into its own folder under `ws/reports/<group>-<id>/` (report.md, summary.md, report.html, inventory.csv, coverage.csv, findings.sarif, cbom.cdx.json, findings.siem.jsonl, cmdb.csv, run.json). The report covers **only the assets the run actually assessed** (the snapshot); if group membership changed since, the report says so and never silently mixes in newer assets. A never-assessed group has no report — the hub and CLI say "not assessed yet".
- **Limitations (honest)**: one group per asset; there is **no combined all-groups report**; diff compares runs of the same group only.

## Multi-user administration

In `--multi-user` mode the first administrator is created from the one-time setup link printed at start, or unattended from
`PQC_ATLAS_ADMIN_USER` plus `PQC_ATLAS_ADMIN_PASSWORD` (or `PQC_ATLAS_ADMIN_PASSWORD_FILE`), only while the hub has no users.
Administrators add, disable and reset users under **Administration** (users and audit log); the hub always keeps at least one
active administrator. Every user has a sealed workspace; administrators manage accounts, not other users' data.

- Five wrong passwords for the same user and address lock that pair for five minutes (HTTP 429). Disabled users lose sessions and tokens at once.
- Changing a password signs out the user's other sessions. Sign-ins, user changes and password changes are in the audit log (never secrets).
- Behind a TLS-terminating proxy set `PQC_ATLAS_ALLOWED_HOSTS` (the hostnames users type) and `PQC_ATLAS_COOKIE_SECURE=1`
  (Secure cookie plus HSTS). State-changing requests are accepted only when their Origin matches the Host they arrived on.
- `/api/health` (liveness) and `/api/ready` (data directory answers) need no credentials and return no data.
- The hub keeps SQLite files per user, so run a single replica.
