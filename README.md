<div align="center">

<img src="src/pqc_atlas/hub/static/logo.svg" width="96" alt="PQC Atlas logo">

# PQC Atlas

### Open-source post-quantum cryptography (PQC) inventory, risk & migration platform

Find every place your estate uses cryptography, see what is **quantum-vulnerable**, and get an evidence-backed **migration roadmap** — without touching a single system.

[![CI](https://github.com/cy83rc0llect0r/PQS-Atlas/actions/workflows/ci.yml/badge.svg)](https://github.com/cy83rc0llect0r/PQS-Atlas/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Made with Python](https://img.shields.io/badge/made%20with-Python-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Read-only](https://img.shields.io/badge/targets-read--only-success)](#-security-model)
[![Offline](https://img.shields.io/badge/works-offline-informational)](#-security-model)
[![No LLM required](https://img.shields.io/badge/LLM-optional-lightgrey)](#-optional-plain-language-report)
[![CBOM](https://img.shields.io/badge/export-CycloneDX%20CBOM%20%7C%20SARIF-orange)](#-exports)
[![GitHub stars](https://img.shields.io/github/stars/cy83rc0llect0r/PQS-Atlas?style=social)](https://github.com/cy83rc0llect0r/PQS-Atlas/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/cy83rc0llect0r/PQS-Atlas?style=social)](https://github.com/cy83rc0llect0r/PQS-Atlas/forks)
[![GitHub issues](https://img.shields.io/github/issues/cy83rc0llect0r/PQS-Atlas)](https://github.com/cy83rc0llect0r/PQS-Atlas/issues)
[![GitHub pull requests](https://img.shields.io/github/issues-pr/cy83rc0llect0r/PQS-Atlas)](https://github.com/cy83rc0llect0r/PQS-Atlas/pulls)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)
[![Last commit](https://img.shields.io/github/last-commit/cy83rc0llect0r/PQS-Atlas)](https://github.com/cy83rc0llect0r/PQS-Atlas/commits/main)

**[Quick start](#-quick-start-2-minutes)** · **[Features](#-features)** · **[Documentation](#-documentation)** · **[Issues](https://github.com/cy83rc0llect0r/PQS-Atlas/issues)** · **[Contributing](CONTRIBUTING.md)** · **[Security policy](SECURITY.md)** · **[Changelog](CHANGELOG.md)**

<img src="docs/img/overview.png" alt="PQC Atlas overview dashboard" width="900">

</div>

---

## 🔐 What is PQC Atlas?

Quantum computers running Shor's algorithm will break RSA, ECC and Diffie-Hellman. Attackers can already **harvest now, decrypt later (HNDL)**: record encrypted traffic today and decrypt it when the hardware arrives. NIST has standardised the first post-quantum algorithms (**FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA**), so the real question for every organisation is:

> **Where is our cryptography, which parts are vulnerable, and in what order do we fix them?**

**PQC Atlas answers that for what you can reach from the outside and from your CDN account** — IP addresses and ports, domains and subdomains, SSH hosts and CDN edges (ArvanCloud, Cloudflare, Sotoon) — in one local web app (or CLI), with every claim tied to evidence.

Most open-source PQC tools scan *source code*. PQC Atlas is built for the part that code scanners can't see: **what is actually deployed and reachable.**

## ✨ Features

| | |
|---|---|
| 🧭 **Cryptographic inventory (CBOM)** | TLS endpoints, SSH hosts, CDN zones, hostnames, origins and edge certificates. 57 built-in asset types plus your own custom types. |
| 🎯 **Coverage honesty** | Every asset is *assessed*, *partially assessed*, *inaccessible* or *failed*. Partial evidence never becomes "assessed", and **nothing is ever labelled "quantum-safe"** by absence of findings. |
| ⚖️ **No single magic score** | Classical risk, quantum risk, HNDL exposure, migration readiness, evidence quality and confidence stay separate. |
| 🔎 **Findings workflow** | Group by asset, filter, assign owner/team, set status, add notes. Every change is kept in an activity history. |
| 🛣️ **Migration roadmap** | Advisory, prioritised plan (P1–P4). Nothing is applied for you. |
| 🔌 **Sources** | IP and port, Domain (+ subdomains), SSH (read-only SFTP), CDN: ArvanCloud, Cloudflare and Sotoon by read-only API key/token. |
| 🧾 **Reports & exports** | Printable HTML report, Markdown, CSV, SARIF 2.1.0, CycloneDX 1.6 CBOM, SIEM JSONL, CMDB CSV. |
| 🤖 **Optional LLM report** | Tick a box per run to get a plain-language summary. Only counts, asset names and finding titles are sent — **never secrets**. |
| 🔒 **Encrypted vault** | Credentials stored encrypted, replaceable and deletable. Or keep nothing and enter keys per run. |
| 📴 **Works offline** | Local web UI on loopback, SQLite storage, no SaaS dependency. |

<table>
<tr>
<td width="50%"><img src="docs/img/assets.png" alt="Asset inventory"><br><sub><b>Asset inventory</b> — ports, coverage and findings per asset</sub></td>
<td width="50%"><img src="docs/img/findings.png" alt="Findings grouped by asset"><br><sub><b>Findings</b> — grouped per asset, with evidence and uncertainty</sub></td>
</tr>
<tr>
<td><img src="docs/img/coverage.png" alt="Coverage view"><br><sub><b>Coverage</b> — what was checked, what was not, and how to close the gap</sub></td>
<td><img src="docs/img/roadmap.png" alt="Migration roadmap"><br><sub><b>Roadmap</b> — prioritised, advisory migration plan</sub></td>
</tr>
</table>

## 🚀 Quick start (2 minutes)

Requirements: **Python 3.11+** and **git**. Nothing else — SSH support (`paramiko`) is installed with the package.

```bash
# 1. Get the code
git clone https://github.com/cy83rc0llect0r/PQS-Atlas.git
cd PQS-Atlas

# 2. Create a virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate          # Windows (PowerShell): .venv\Scripts\Activate.ps1

# 3. Install
python -m pip install --upgrade pip
python -m pip install .

# 4. Check it works, then try it on a safe, synthetic estate
pqc-atlas --version
python examples/demo.py
```

`demo.py` builds a fake estate (local test TLS servers, a sample firewall config, example hostnames), assesses what it can, and opens the web UI on `http://127.0.0.1:8765`. No real systems are touched.

### Run it on your own estate

```bash
pqc-atlas serve --data ./workspace --open
```

Then in the browser:

1. **Assets → Add assets** — choose *IP and port*, *Domain*, *SSH* or *CDN*.
2. **Assess** — pick what to probe. If you give no port, you are asked; with no answer, `443` is used. If you give ports, **only those** are probed.
3. **Connections** — add a CDN account (ArvanCloud, Cloudflare, Sotoon) for what can't be seen from outside. Hosts the zone reveals that are not assets yet (DNS-only and origin addresses, private ones too) are offered right away; private addresses are probed like any other target when this machine can route to them (for example over a VPN).
4. **Findings → Roadmap → Reports** — triage, assign, export.

Protect the credential vault with a passphrase that is never written to disk:

```bash
export PQC_ATLAS_PASSPHRASE='choose-a-long-passphrase'
pqc-atlas serve --data ./workspace --passphrase-env PQC_ATLAS_PASSPHRASE --open
```

## 🧩 How it works

```mermaid
flowchart LR
    A[Targets<br/>IP and port · domains · SSH] --> C
    B[CDN accounts<br/>ArvanCloud · Cloudflare · Sotoon] --> C
    C[Collectors<br/>read-only observations] --> D[Normalise<br/>assets + evidence + coverage]
    D --> E[Findings engine<br/>classical · quantum · HNDL]
    E --> F[(Local workspace<br/>SQLite + encrypted vault)]
    F --> G[Web UI<br/>assets · findings · coverage · roadmap]
    F --> H[Exports<br/>CBOM · SARIF · CSV · HTML]
    F -.optional.-> I[LLM plain-language report<br/>no secrets sent]
```

```mermaid
flowchart TD
    S[Evidence collected] --> Q{Everything needed<br/>was observed?}
    Q -- yes --> OK[Assessed]
    Q -- some --> P[Partially assessed<br/>missing items listed]
    Q -- blocked --> X[Inaccessible<br/>what you must grant]
    Q -- error --> Fa[Assessment failed<br/>reason kept]
    OK --> N[Still never called 'quantum-safe'<br/>absence of findings ≠ secure]
```

## 🔌 What you can add

| Source | What it does | Access |
|---|---|---|
| 🌍 **IP and port** | Probes TLS (and SSH banners) on the ports you give; ranges (CIDR) supported | Network handshakes only |
| 🔗 **Domain (+ subdomains)** | Same, for domains. Optionally adds subdomains found in public certificate-transparency logs | Handshakes; one public log lookup |
| 🖥️ **SSH** | Host key and `sshd` crypto settings through an allow-listed, read-only SFTP read | Read-only login; you confirm the host-key fingerprint |
| 🌐 **CDN** | **ArvanCloud**, **Cloudflare** and **Sotoon** via a read-only API key/token: zones, edge TLS settings (incl. HSTS and, on Cloudflare, the origin KEX policy), DNS records, edge-to-origin mode | Read-only API key |

AWS, Azure, GCP and Kubernetes/OpenShift collectors exist in the code base, but they are **not available in the web UI** and have not been validated against real accounts yet, so treat them as experimental. Details: [docs/CONNECTORS.md](docs/CONNECTORS.md).

## 🖥️ Command line

```bash
pqc-atlas scan   --scope examples/scope.toml --out out/run1 --store history.db
pqc-atlas query  --run out/run1/run.json --filter priority=P1,P2
pqc-atlas report --run out/run1/run.json
pqc-atlas diff   ...          # compare two runs
pqc-atlas merge  ...          # union sharded runs
pqc-atlas serve  --data ./workspace --open
```

Run `pqc-atlas <command> --help` for all options.

## 🧾 Exports

| Format | Use |
|---|---|
| **CycloneDX 1.6 CBOM** | Cryptographic bill of materials for compliance tooling |
| **SARIF 2.1.0** | CI/code-scanning dashboards |
| **CSV** (inventory, coverage, CMDB) | Spreadsheets and asset management |
| **JSONL** | SIEM ingestion |
| **HTML / Markdown** | Human-readable, printable report |

## 🤖 Optional plain-language report

Off by default, chosen **per run** in the Assess dialog. Supports OpenAI-style and Anthropic-style endpoints (any compatible gateway; give the base URL, key and model name). The model receives only counts, asset names, finding titles, priorities and coverage — never keys, tokens, configs or certificates. It rewrites findings; it is **not** an assessment. Results are kept under *Reports*.

## 🛡️ Security model

- **Read-only toward targets.** No config changes, key rotation, installs, restarts, exploitation or decryption. SSH is SFTP-only with an allow-list; private-key blocks and credential-looking values are stripped from anything stored.
- **Local by default.** The UI binds to loopback, uses a token cookie, Host/Origin checks and a strict content-security policy.
- **Encrypted credentials.** Stored in a local vault, replaceable and deletable; optional passphrase-derived key never stored on disk.
- **Offline-capable.** No telemetry, no SaaS. The core has no LLM.
- **Honest limits.** See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

> ⚠️ Only assess systems you are authorised to test. Active probing and API reads require your explicit confirmation inside the tool.

## 🆚 How is this different?

| | Source-code CBOM scanners | **PQC Atlas** |
|---|---|---|
| Looks at | Repositories, dependencies | **Deployed estate**: reachable endpoints, SSH hosts, CDN zones and certificates |
| Missing data | Often silent | **Explicit coverage status & gaps** |
| Output | Findings list | Findings + coverage + roadmap + workflow |
| Runs | CLI/CI | Local web app **and** CLI, offline |
| Writes to targets | No | **Never** |

They are complementary: use a code scanner for your repositories and PQC Atlas for what is running.

## 📚 Documentation

| Doc | Contents |
|---|---|
| [PLATFORM](docs/PLATFORM.md) | Web workspace, ports, SSH, LLM report |
| [CONNECTORS](docs/CONNECTORS.md) | Connector setup |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Design and pipeline |
| [DEPLOYMENT](docs/DEPLOYMENT.md) | Install, containers, integrations |
| [PERMISSIONS](docs/PERMISSIONS.md) | Least-privilege credentials |
| [RISK_METHODOLOGY](docs/RISK_METHODOLOGY.md) | How risk is expressed (no single score) |
| [COVERAGE_METHODOLOGY](docs/COVERAGE_METHODOLOGY.md) | How coverage is decided |
| [SUPPORTED](docs/SUPPORTED.md) | Platforms, protocols, formats |
| [LIMITATIONS](docs/LIMITATIONS.md) | What it cannot see |
| [ROADMAP](docs/ROADMAP.md) | What is next |

## 🧪 Development

```bash
git clone https://github.com/cy83rc0llect0r/PQS-Atlas.git && cd PQS-Atlas
python -m pip install -e ".[yaml,test]"
python -m pytest
```

## 🤝 Contributing

Issues and pull requests are welcome — new connectors, asset types, rule updates and docs. Please keep the core read-only, library-only (no OS programs required) and honest about coverage. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, ground rules and how to add a connector, and [CHANGELOG.md](CHANGELOG.md) for what changed.

## ⭐ Support the project

* **Star this repo** — [cy83rc0llect0r/PQS-Atlas](https://github.com/cy83rc0llect0r/PQS-Atlas), it helps others find it.
* **Report a bug** — [open a bug issue](https://github.com/cy83rc0llect0r/PQS-Atlas/issues/new?template=bug_report.yml) (never paste API keys or real exports; redact domains and IPs).
* **Request a feature** — [open a feature request](https://github.com/cy83rc0llect0r/PQS-Atlas/issues/new?template=feature_request.yml).
* **Request a connector** — [open a connector request](https://github.com/cy83rc0llect0r/PQS-Atlas/issues/new?template=connector_request.yml) with a link to the provider's API documentation.
* **Found something that should be a finding?** Open an issue — the rules are in [CONTRIBUTING.md](CONTRIBUTING.md); for vulnerabilities, follow [SECURITY.md](SECURITY.md) instead.

## 📄 License

[MIT](LICENSE)

---

<sub>**Keywords:** post-quantum cryptography, PQC, quantum-safe, quantum readiness, cryptographic inventory, CBOM, cryptographic bill of materials, crypto-agility, harvest now decrypt later, ML-KEM, ML-DSA, SLH-DSA, FIPS 203, FIPS 204, FIPS 205, TLS scanner, SSH audit, Cloudflare, ArvanCloud, CDN TLS audit, certificate inventory, cryptographic discovery, PQC migration.</sub>
