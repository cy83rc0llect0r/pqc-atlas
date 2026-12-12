# Hands-on testing guide (browser)

A step-by-step walk through the hub in a real browser, on synthetic data only. About 30 minutes. Nothing leaves your machine and nothing real is probed.

## 0. Install

```bash
python3 -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip && python -m pip install .
pqc-atlas --version
```

## 1. Single-user mode with the demo estate

```bash
python examples/demo.py          # builds a throw-away estate, serves http://127.0.0.1:8765
```

Open the URL in the browser. Check each page loads without an error banner:

| Page | What to look for |
|---|---|
| Overview | counts, coverage bar, no empty-looking cards |
| Assets | demo hosts listed; open one: findings, evidence, coverage status |
| Findings → **By root cause** | one card per root cause with a `PQA-nnn` id; open a card: why it matters, where to fix, evidence, remediation, how to verify, affected endpoints, *Copy all endpoints* |
| Findings → chips | click P1/P2: the list filters; click again: it clears; the search box filters by title/endpoint; *Export CSV* downloads the filtered list |
| Findings → **By asset** | the triage view: status, owner, team, bulk updates |
| Coverage | stacked bar (fully / partly / not reached), the causes list with "What to do", assets that are not fully checked |
| Roadmap | phases with counts that match Findings |
| Reports | pick the group, *Generate*, then open report.html and download the PDF (PDF needs Chrome/Chromium on the machine; otherwise use *Print to PDF* on the printable report) |
| Settings, Connections, Activity | pages load; nothing asks for secrets you have not entered |

Dark mode: the sun/moon button in the top bar. Narrow the window below ~800 px: the sidebar becomes a drawer.

## 2. Add and assess your own (authorised) target

1. **Assets → Add assets**, choose *IP and port*, paste `host:port` lines, optionally type a group name (it is created if it does not exist), press *Add*.
2. In **Assets** press *Assess…* on a row, tick *I am authorised to test these targets*, give an authorisation reference, press *Start*. A progress bar shows per-target progress.
3. When it finishes: **Findings**, **Coverage** and **Reports** update. Confirm that the numbers in Coverage ("N endpoints probed, M fully assessed") match the first page of the generated report.

Only test systems you are authorised to test.

## 3. Multi-user mode

```bash
pqc-atlas serve --data ./hubdata --multi-user --port 8766
```

1. Open the **setup link** printed in the terminal (it works once). Create the administrator.
2. **Administration**: add a second user (*Generate password* gives a strong one), give them the password once.
3. In a private/incognito window log in as the second user. Confirm: they see an empty workspace (no assets of the first user), and no *Administration* entry.
4. As the second user: **Account** → change password, create an API token (shown once; copy it).
5. Back as admin: **Administration → Audit** shows logins, user creation and password changes; no secrets appear.
6. Disable the second user: their open session stops working on the next click.
7. Lock-out check: five wrong passwords for one user from one address lock that user for five minutes (HTTP 429).
8. API token: `curl -H "Authorization: Bearer <token>" http://127.0.0.1:8766/api/auth/state`.

Unattended start (no setup link): set `PQC_ATLAS_ADMIN_USER` and `PQC_ATLAS_ADMIN_PASSWORD` (or `PQC_ATLAS_ADMIN_PASSWORD_FILE`) before the first start.

## 4. Running without TLS

Without TLS leave `PQC_ATLAS_COOKIE_SECURE` unset (default): the session cookie is then sent over plain HTTP. Passwords and cookies travel in clear text, so use a VPN or an SSH tunnel (`ssh -L 8766:127.0.0.1:8766 host`), or put a TLS reverse proxy in front and then set `PQC_ATLAS_ALLOWED_HOSTS=your.host.name` and `PQC_ATLAS_COOKIE_SECURE=1`.

## 5. Health endpoints

`/api/health` and `/api/ready` need no login and return no data: use them for load balancer or Kubernetes probes.

## 6. Automated tests

```bash
python -m pip install pytest && python -m pytest -q       # about 5 minutes
```

## Known limits

- One hub process per data directory (SQLite per user): do not run two replicas on the same volume.
- Live CDN connectors, RC4/3DES lab coverage, and SSH inspection of real servers were not exercised end-to-end in the maintainers' lab.
- Roles are admin and user only; there is no SSO/OIDC yet.
