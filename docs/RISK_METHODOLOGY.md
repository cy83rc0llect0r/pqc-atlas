# Risk methodology

There is **deliberately no single numeric score**. Each finding carries separate dimensions; the priority tier is a documented ordering rule over them, not a weighted sum.

## Dimensions

| Field | Values | Meaning |
|---|---|---|
| `classical_risk` | none/low/medium/high/critical | Weakness against today's attackers (RSA-1024, SHA-1 signatures, MD5, TLS 1.0, static-RSA key exchange, plaintext, disabled verification) |
| `quantum_risk` | none/low/medium/high/critical/unknown | Exposure to quantum attack **given the role**: Shor-vulnerable public key (RSA/DH/ECC), Grover margin reduction for symmetric/hash, none for PQC |
| `quantum_class` | `shor_vulnerable`, `grover_reduced_margin`, `no_known_quantum_attack`, `hybrid_mitigates_key_establishment`, `post_quantum`, `not_applicable`, `unknown` | Why — not all algorithms carry the same quantum risk. AES-256 and SHA-256 are not "replace with PQC" items |
| `hndl` | none…critical/unknown | Harvest-now-decrypt-later: only for confidentiality (key establishment/encryption) of data with long retention. Driven by `retention_years`/`sensitivity` context; **unknown retention is stated as unknown and never implies medium or high HNDL risk** |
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

Two tracks; each track gets its **own** evidence cap and business-critical modifier, and the final priority is the more urgent of the two *post-modifier* results. An unverified quantum finding therefore never overrides a valid classical priority.

- **classical_hygiene** — critical → P0 (external) / P1; high → P1 / P2; medium → P3. Weak classical evidence (heuristic/declared) caps this track at P3. Business criticality (high/critical) raises it by one tier, floor P0.
- **quantum_migration** —
  - unresolved algorithms → P3 (analyst triage);
  - components: no PQC offering → P3, capability unknown → P4;
  - **Rule C — Shor-vulnerable key establishment/encryption** (HNDL is collection happening *today* and therefore a near-term risk; a future quantum forgery alone never justifies P1):

    | HNDL (evidence-backed) | External | Internal |
    |---|---|---|
    | High (retention ≥ horizon, or stated sensitivity) | P1 | P2; P1 only with **top-class data sensitivity** ("secret" or "critical") |
    | Medium | P2 | P3 |
    | Low | P3 | P3 |
    | **Unknown** | **P3** | **P3** |

    Unknown retention or sensitivity **never** implies medium or high HNDL risk. Unknown-HNDL findings carry a visible **needs-context** flag and a recommendation to record retention/sensitivity; the dashboard counts them so they are not buried silently. Exposure alone never yields P1. Data sensitivity is a **separate field from asset business criticality**: its classes are ordered low < medium < high < critical/secret, where "critical" and "secret" are equally the top class; asset criticality is a different dimension and the two are never conflated.
  - **Rule D — Shor-vulnerable signatures/authentication** → P2 only when ALL hold: (a) long-lived — a trust role (root/intermediate CA, code signing, firmware, secure boot, device identity) or total validity ≥ 5 years; (b) remaining lifetime reaches past the active policy profile's deprecation date (or no expiry is recorded); (c) **active trust is confirmed** — certificates require `trust_status` `confirmed_trusted` (a verifying TLS handshake against the platform trust store or a user-supplied `ca_bundle`; or the certificate was found in a platform trust store), other trust components require observed use. Everything else — including a long-lived certificate merely *presented* by a server without confirmed trust-path relevance — is P3. Long validity alone never establishes active trust. Reason texts distinguish leaf from CA certificates (a publicly trusted leaf is at most ~398 days, so the 5-year rule realistically concerns CAs and private PKI).
  - PQ/hybrid in use → P4 (P3 if not a NIST final standard), with the explanatory reason.
- **Evidence caps are track-specific.** Levels map onto the existing vocabulary: *confirmed* = `confirmed_observed`/`confirmed_configured`; *partially confirmed* = `inferred` (algorithm observed, exact role/trust-path unverified) plus confirmed observations whose trust-path is unverified (tracked via `trust_status`, not a new evidence kind); *heuristic* and *declared-only* as-is. On the quantum track, partially confirmed/heuristic/declared findings are capped at P3 until verified. Weak **quantum** evidence never caps a separately confirmed **classical** risk: a confirmed classical critical finding still reaches P0/P1.
- **Business criticality** raises the quantum track by one tier only when the quantum risk is confirmed (never lifts an unverified-trust or needs-context finding), floors at **P2** — criticality alone never produces a P1; P1 comes only from the HNDL-high rule.
- "Hard to migrate" is recorded as a reason and never used to hide a finding.
- **Positive observations** (PQ/hybrid in use, standard algorithm) are P4 with an explanatory reason, never an empty one: the reason states what was negotiated and that this is the expected outcome, recorded as proof of what was checked — not as a problem and not as a statement that the asset is secure overall.

### Trust-path status

`confirmed_trusted | presented_unverified | not_trusted | not_checked`. The TLS probe performs a second, verifying handshake (`CERT_REQUIRED`, hostname checking off — the question is chain trust, not name matching) against the platform trust store or the scope's `ca_bundle`. On Python ≥ 3.13 the exact validated path confirms *which* presented certificates were trusted (per-certificate fingerprints); on 3.11/3.12 only chain-level success/failure is available and per-certificate confirmation is not claimed. If trust-path confirmation is not available, the P2 branch for TLS chain certificates is reachable only by explicit user-supplied confirmation; the tool does not fake confirmation.

### Reference timelines (policy profiles)

`policy_profile` (scope setting, default `nist-ir-8547`) selects the deprecation/disallow dates used by Rule D's remaining-lifetime gate:

- **nist-ir-8547** (default, and the only actively supported profile): verified against the final NIST IR 8547, published October 2026 — quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH/ECDH — all ≥112-bit strengths) are deprecated after **2030-12-31** and disallowed after **2035-12-31**, effectively regardless of key size. When no profile is set — or an unknown value is given — behaviour is exactly this profile.
- **cnsa-2.0** (**experimental**): per-category "exclusive use" dates — software/firmware signing 2030, networking equipment (VPN, routers) 2030, web servers/browsers/cloud services 2033, operating systems 2033, niche equipment and large PKI 2033. **Experimental: the dates could not be verified against the primary source** (media.defense.gov rejects automated access) **and the category mapping is a heuristic** (e.g. SSH/device identity → networking equipment), overridable per asset with a `cnsa_category` context attribute. Nothing depends on this profile by default; hub scans always use nist-ir-8547.
- **custom**: the user sets `deprecation_date` / `disallow_date`.

These dates are **reference timelines for planning, not a compliance determination**. Federal mandates (for example EO 14412 and NSA CNSA 2.0 for national security systems) bind only the organisations they apply to. No output claims compliance, certification, or safety. Reason texts may state that a component "outlives NIST's 2030 deprecation date" (and when it also outlives the 2035 disallow date).

### Certificate-identity findings (default/placeholder and hostname-mismatched certificates)

- A **self-signed non-CA certificate** (a default/placeholder, e.g. an ingress controller's fake certificate) and a **leaf certificate that does not cover the scanned hostname** are classical-track findings: the endpoint's TLS identity is broken (every name-verifying client rejects the handshake).
- **Tier: capped at P2, never P1, regardless of exposure.** Unlike a disabled verification switch (a client-side decision), a wrong certificate is a misconfiguration to fix; it is not an immediately exploitable weakness on its own.
- **Readiness:** an endpoint serving such a certificate is `incomplete_evidence` — the handshake probably reached a default vhost or another operator's server, so the PQC observations may not describe the intended service. The identity failure is stated as the reason, and the report's hybrid note gives the counted reasons (reasons may overlap). This extends the `incomplete_evidence` definition in Appendix A and here: it applies not only to partial coverage or unknown algorithms but also to identity failures.
- **Actionability:** both are fixed by the organisation (serve a proper certificate/secret; correct DNS/CDN configuration or the scope), so they are `yes_config_change` — never third-party-tracked.
- The check runs both at scan time (the TLS probe's name match) and at report time (recomputed from stored certificate names and endpoint hostnames), so runs scanned before the check existed still get the findings.

### Actionability and remediation owner

Every quantum-track finding carries an **actionability** value, separate from the tier (the tier never changes because of it): `yes_config_change` (e.g. the endpoint's TLS terminator does not offer a hybrid group; enabling it is a configuration or library upgrade on that server), `yes_replace_or_reissue` (private PKI, own code signing, own firmware, own SSH host keys), `no_third_party` (public CA chain, vendor-managed service: track the owner's migration plan), `none_yet_no_deployable_standard` (only when a deployable alternative provably does not exist — never auto-assigned), `unknown`. Whether public CAs can issue post-quantum certificates is **not claimed** (not verified from a primary source); leaf-certificate findings use `unknown`.

A separate **remediation owner** (`issuing_ca | third_party | organisation`) records who can actually migrate the component. Public CA ownership never lowers the technical tier; it changes only the remediation plan and the recommendation text ("track the CA's PQC migration plan" vs "plan your own PKI migration").

### Why / Recommended text rule

Every finding's detail page has a "Why it was flagged" and a "Recommended" section. For any positive or informational finding:
- **Why** = what was observed, in one plain sentence, and why it is the expected/good outcome — never a claim that the asset is secure overall.
- **Recommended** = either "no action", plus the one boundary the observation does *not* cover (e.g. authentication is assessed separately), or the next verification step.
- If a finding type has nothing to say beyond its title, the hub omits both sections instead of rendering empty headers; it never invents recommendations to fill space.

## Timelines

The platform asserts **no** date for a cryptographically relevant quantum computer. `hndl_horizon_years` (default 10) is a configurable *planning assumption* used only to decide whether a confidentiality lifetime is "long"; the value used is printed in every report. The policy-profile dates (deprecation/disallow) are reference timelines from public standards (see above), not predictions and not compliance determinations.

## Recommendations

Non-binding migration actions with dependencies, compatibility notes and a verification step ("re-run and `pqc-atlas diff`"). The tool never changes anything. It does **not** recommend replacing all classical crypto with PQC: symmetric/hash findings recommend at most optional hardening (e.g. AES-256 for very long-lived data), explicitly "no PQC replacement needed".
