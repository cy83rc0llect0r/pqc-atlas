# Expansion roadmap

Ordered by how much each item reduces a *documented blind spot*, not by feature appeal.

| # | Item | Closes | Notes |
|---|---|---|---|
| 1 | Runtime evidence plugins (eBPF/uprobe TLS & crypto-API tracing; JVM/Go agents) as **separately authorised** collectors | runtime_instrumentation; k8s.runtime; `used_in_code` → `observed_in_use` | Must keep default read-only; privileged DaemonSet only behind explicit per-cluster authorisation |
| 2 | PCAP / Zeek / flow-log ingestion | passive_traffic_capture | Negotiated algorithms for internal S2S without probing |
| 3 | More protocol upgrades: RDP, MySQL, MSSQL, Oracle, IKEv2 probe, QUIC/DTLS | rdp_ldap_db_protocols; ike_ipsec_probe | Each emits `unsupported` until implemented |
| 4 | RPM database reader (sqlite + BDB headers) | rpm gap | |
| 5 | Live cloud collectors (AWS/GCP/Azure) incl. key-usage attribution from audit logs (CloudTrail etc.) | cloud_usage_attribution | Read-only roles; stays optional |
| 6 | Cross-module call-graph analysis for Java/Go/JS | source_dataflow_depth | Needs language toolchains; keep optional |
| 7 | Disassembly-assisted static-link detection | binary_analysis_depth | |
| 8 | Central store (PostgreSQL) and coordinator/worker service for scale-out beyond one hub replica | scale | Multi-user accounts exist today (one sealed SQLite workspace per user); preserve file/SQLite mode for air-gap |
| 9 | Push connectors (SIEM, CMDB, ticketing, vuln-management) | integration | Keep file exchange as baseline |
| 10 | Policy-as-code (org-specific "required algorithms by data class") and exceptions workflow | governance | |
| 11 | KB maintenance pipeline: signed KB updates, library PQ-capability matrix from vendor advisories | KB staleness | |
| 12 | Optional LLM *assistant* for triage notes only — never the source of findings | analyst productivity | Must be off by default and label output as non-authoritative |

## Migration roadmap output
`roadmap.json` / report section E groups findings into advisory phases (hygiene fixes, inventory/visibility gaps, hybrid key-establishment for long-lived confidentiality, signature/PKI planning, vendor engagement). **Nothing is applied automatically.** Phases are ordered by priority tier and dependency, not by date, and make no claim about when quantum computers will arrive.
