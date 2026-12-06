# Contributing to PQC Atlas

Thanks for helping make crypto inventory honest. Issues and pull requests are welcome — new connectors, asset types, findings, rule updates, tests and docs.

## Set up

```bash
git clone https://github.com/cy83rc0llect0r/PQS-Atlas.git
cd PQS-Atlas
python3 -m venv .venv
source .venv/bin/activate          # Windows (PowerShell): .venv\Scripts\Activate.ps1
python -m pip install -e ".[yaml,test]"
python -m pytest -q                 # everything must pass before and after your change
```

Requirements: Python 3.11+. No other runtime dependency besides `paramiko` (installed with the package).

## Project rules (please keep them)

These are the ground rules the whole tool is built on; a PR that breaks them cannot be merged:

1. **Read-only toward targets.** Never implement a write to a target system. Connectors are **GET-only**; the only `POST`s allowed are read-only provider RPCs (AWS List/Describe actions, OAuth token requests) and they must be allow-listed in code. No config changes, key rotation, installs, restarts or exploitation.
2. **Coverage honesty.** Unknown stays unknown. A provider default (e.g. "minimum TLS version: not set") is a coverage gap, never "safe". Nothing is ever called **"quantum-safe"** or "PQC-ready" — absence of findings is never evidence of security.
3. **No real customer data in tests, examples or docs.** Use `example.org`/`example.net`, RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 1918 addresses only. Never commit API keys, real domains, or exports from real accounts.
4. **Tests run against local fakes, not real services.** Live connectors are tested with a local HTTP server that returns payloads shaped exactly like the vendor's published API examples (see `tests/test_hub_cloud_jobs.py`). If something could not be verified against a real account, say so in the docs — do not claim it was.
5. **UI rules.** No `innerHTML` (use the `h()` helper), no inline scripts, no blue underlined links, short plain English.

## Adding a connector

1. Subclass `Connector` in `src/pqc_atlas/hub/connectors/`, call `register(...)` at module bottom, and import the module in `connectors/__init__.py`.
2. Use `Http` from `connectors/base.py`: GET-only, HTTPS-only, time-outs, request spacing, and your secret passed in so it is scrubbed from error text.
3. Return the normalised export (e.g. `pqc-atlas-cdn/1`) — the same shape the file importers use, so live and offline data share one analysis path.
4. Every API failure becomes an explicit `unavailable` entry (a visibility gap) with a message that names the missing permission or the real reason. Never guess a value.
5. Add tests with a local fake server, and document what is verified vs best-effort in `docs/CONNECTORS.md` (and `docs/PERMISSIONS.md` for the least-privilege credential).

## Adding an asset type or importer

Importers register a recognizer in `hub/classify.py` and a strategy in `hub/ingest.py`; asset types live in the core model and `hub/taxonomy.json`. Keep new types honest: anything the source does not expose is a gap, not a default.

## Commits and pull requests

- Write short, imperative commit messages that describe the behaviour change (`Cloudflare: follow certificate-pack pagination`), one logical change per commit.
- Reference the issue you fix (`Fixes #12`) in the PR description.
- Fill in the PR checklist (tests pass, no real data, read-only preserved, docs updated).
- CI runs `python -m pytest -q` on Python 3.11/3.12/3.13 for every push and PR — it must be green.

## Reporting a security issue

Do not open a public issue; see [SECURITY.md](SECURITY.md).
