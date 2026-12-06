# Risk methodology

There is **deliberately no single numeric score**. Each finding carries separate dimensions; the priority tier is a documented ordering rule over them, not a weighted sum.

## Dimensions

| Field | Values | Meaning |
|---|---|---|
| `classical_risk` | none/low/medium/high/critical | Weakness against today's attackers (RSA-1024, SHA-1 signatures, MD5, TLS 1.0, static-RSA key exchange, plaintext, disabled verification) |
| `quantum_risk` | none/low/medium/high/critical/unknown | Exposure to quantum attack **given the role**: Shor-vulnerable public key (RSA/DH/ECC), Grover margin reduction for symmetric/hash, none for PQC |
| `quantum_class` | `shor_vulnerable`, `grover_reduced_margin`, `no_known_quantum_attack`, `hybrid_mitigates_key_establishment`, `post_quantum`, `not_applicable`, `unknown` | Why — not all algorithms carry the same quantum risk. AES-256 and SHA-256 are not "replace with PQC" items |
| `hndl` | none…critical/unknown | Harvest-now-decrypt-later: only for confidentiality (key establishment/encryption) of data with long retention. Driven by `retention_years`/`sensitivity` context; **unknown retention is stated as an assumption** |
| `exposure` | external/internal/unknown + basis | Operational exposure (address class, context rule). Never assumed |
| `migration_readiness` | class | e.g. `classical_migration_path_unknown`, `classical_upgradable`, `classical_blocked_vendor`, `classical_blocked_code_change`, `classical_requires_stack_upgrade`, `classical_fix_required`, `pqc_capable_not_confirmed_enabled`, `component_lacks_pqc_offering`, `pqc_disabled_by_configuration`, `pqc_test_only`, `no_pqc_migration_required` (symmetric/hash — explicitly *not* a quantum-safety claim), `not_applicable`, `unknown`; PQ/hybrid findings use `pqc_*`/`hybrid_*` levels that distinguish observed-in-use from configured/declared |
| `evidence_quality` | confirmed_observed … declared | Strength of the evidence |
| `confidence` | high/medium/low | Derived from evidence quality, corroboration by multiple methods, and limitations |
| `business_criticality` | critical/high/medium/low/unknown | From user context rules only |

## What counts as PQ

- `pqc` / `hybrid` credit is given only to algorithms the KB marks as such. `observed_in_use` requires confirmation on the wire or in a loaded process. A name in a config file is `configured`, a library capability is `supported_not_enabled`, a dependency is `declared_only`.
- A **hybrid key-exchange group does not make the certificate chain post-quantum**: signatures are reported as a separate function, and the readiness row carries that caveat.
- PQ explicitly disabled by config (e.g. `GODEBUG=tlsmlkem=0`) → `pqc_disabled_by_configuration`, quantum risk raised to medium, readiness `not_ready`.
- Non-final PQ algorithms (e.g. pre-standard Kyber draft names) are flagged as non-standard.

## Priority tiers (P0 most urgent … P4 informational)

Two tracks, the more urgent wins and the track is recorded:
- **classical_hygiene** — critical → P0 (external) / P1; high → P1 / P2; medium → P3.
- **quantum_migration** — Shor-vulnerable key establishment with high HNDL → P1; medium/unknown HNDL on external assets → P2; low/internal → P3; long-lived signatures/trust anchors with high quantum risk → P2; other signatures → P3; PQ/hybrid → P4 (P3 if non-standard); components with no PQC offering → P3; unresolved algorithms → P3 (analyst triage).
- **Business criticality** (high/critical) raises a tier by one (floor P1 for quantum, P0 for classical).
- **Evidence cap:** `heuristic` and `declared` evidence is capped at **P3** whatever the criticality, pending verification (a regression test enforces this).
- "Hard to migrate" is recorded as a reason and never used to hide a finding.
- **Positive observations** (PQ/hybrid in use, standard algorithm) are P4 with an explanatory reason, never an empty one: the reason states what was negotiated and that this is the expected outcome, recorded as proof of what was checked — not as a problem and not as a statement that the asset is secure overall.

### Why / Recommended text rule

Every finding's detail page has a "Why it was flagged" and a "Recommended" section. For any positive or informational finding:
- **Why** = what was observed, in one plain sentence, and why it is the expected/good outcome — never a claim that the asset is secure overall.
- **Recommended** = either "no action", plus the one boundary the observation does *not* cover (e.g. authentication is assessed separately), or the next verification step.
- If a finding type has nothing to say beyond its title, the hub omits both sections instead of rendering empty headers; it never invents recommendations to fill space.

## Timelines

The platform asserts **no** date for a cryptographically relevant quantum computer. `hndl_horizon_years` (default 10) is a configurable *planning assumption* used only to decide whether a confidentiality lifetime is "long"; the value used is printed in every report.

## Recommendations

Non-binding migration actions with dependencies, compatibility notes and a verification step ("re-run and `pqc-atlas diff`"). The tool never changes anything. It does **not** recommend replacing all classical crypto with PQC: symmetric/hash findings recommend at most optional hardening (e.g. AES-256 for very long-lived data), explicitly "no PQC replacement needed".
