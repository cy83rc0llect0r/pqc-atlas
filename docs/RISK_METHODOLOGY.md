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

## Priority tiers (P0 Critical … P4 Info)

Severity is a **rule table**, evaluated on structured fields only (never on prose). The table below is **generated from the same `SEVERITY_RULES` table the code uses** (`src/pqc_atlas/risk.py`); the report appendix is generated from it too, and a test keeps all three in sync. `P0`-`P4` mean `Critical/High/Medium/Low/Info`. Each rule states its external and internal tier; the final tier is the most urgent matched rule.

<!-- generated-from: risk.SEVERITY_RULES (tests/test_severity_rules.py enforces sync) -->
| Rule | Condition | External | Internal |
|---|---|---|---|
| **Expired certificate** (`expired-certificate`) | the certificate's validity window ended before the scan date | P0 | P1 |
| **Certificate not yet valid** (`not-yet-valid-certificate`) | the certificate's validity window starts after the scan date | P0 | P1 |
| **NULL / anonymous / EXPORT cipher suite accepted** (`null-anon-export-cipher`) | the server accepts a suite with no encryption (NULL), no authentication (anonymous DH), or deliberately weakened EXPORT-grade cryptography | P0 | P1 |
| **SSLv2 / SSLv3 accepted** (`sslv2-sslv3`) | the server accepts a cryptographically broken protocol version | P0 | P1 |
| **Hostname mismatch** (`hostname-mismatch`) | the presented certificate does not cover the scanned hostname | P1 | P1 |
| **Placeholder / self-signed certificate** (`self-signed-placeholder`) | a self-signed non-CA (default/placeholder) certificate is served | P1 | P1 |
| **Untrusted or incomplete chain** (`untrusted-chain`) | the presented chain failed certificate verification for a reason the leaf certificate does not already explain (unknown issuer, incomplete chain); the verify_error is recorded as evidence | P1 | P1 |
| **Expires within 14 days** (`expires-14-days`) | the certificate's remaining validity is 14 days or less | P1 | P1 |
| **Classical key below minimum strength** (`weak-classical-key`) | RSA < 2048 bits, finite-field DH < 2048 bits, EC curve < 224 bits, DSA < 2048 bits, or a symmetric key below 128 bits | P1 | P1 |
| **SHA-1 / MD5 certificate signature** (`sha1-md5-certificate-signature`) | a leaf or intermediate certificate is signed with SHA-1 or MD5 (a trust anchor's self-signature is hygiene only, not this rule) | P1 | P1 |
| **RC4, DES or 3DES accepted** (`rc4-3des`) | the server accepts a broken (RC4, DES) or deprecated (3DES) bulk cipher | P1 | P1 |
| **HMAC-MD5** (`hmac-md5`) | HMAC-MD5 is used as a record/connection MAC: MD5 is broken and HMAC-MD5 must not be used | P1 | P1 |
| **TLS 1.0 / TLS 1.1 enabled** (`tls10-tls11`) | the server accepts a deprecated protocol version (RFC 8996) | P2 | P2 |
| **Expires within 30 days** (`expires-30-days`) | the certificate's remaining validity is 15-30 days | P2 | P2 |
| **Static RSA key transport** (`static-rsa-key-transport`) | cipher suites without forward secrecy (static RSA key transport) are accepted | P2 | P2 |
| **No hybrid key exchange on an external endpoint** (`no-hybrid-external`) | an externally reachable endpoint negotiates classical key establishment only (no hybrid/PQ group observed on that endpoint) | P2 | — |
| **HNDL-high quantum-vulnerable key establishment** (`hndl-high-key-establishment`) | quantum-vulnerable key establishment protecting data with a long confidentiality requirement (Rule C: P1 external, P2 internal; P1 internal only with top-class data sensitivity) | P1 | P2 |
| **HNDL-medium quantum-vulnerable key establishment** (`hndl-medium-key-establishment`) | quantum-vulnerable key establishment with an evidence-backed medium confidentiality lifetime (Rule C: P2 external, P3 internal) | P2 | P3 |
| **Short confidentiality lifetime** (`hndl-low-key-establishment`) | quantum-vulnerable key establishment with an evidence-backed SHORT confidentiality lifetime (Rule C: P3) | P3 | P3 |
| **Unknown confidentiality lifetime (observation)** (`hndl-unknown-key-establishment`) | quantum-vulnerable key establishment whose confidentiality lifetime is UNKNOWN: an informational observation carrying the needs-context flag (record retention/sensitivity to rank it), not a ranked finding - the negotiated classical curve itself is not a defect | P4 | P4 |
| **Long-lived quantum-vulnerable signature / trust anchor** (`long-lived-quantum-signature`) | a Shor-vulnerable signature/trust anchor that is long-lived, reaches past the policy profile's deprecation date, and has CONFIRMED active trust (Rule D) | P2 | P2 |
| **CBC-mode cipher suites** (`cbc-suites`) | MAC-then-encrypt CBC suites are accepted (padding-oracle class attacks); prefer AEAD suites | P3 | P3 |
| **HMAC-SHA-1** (`hmac-sha1`) | HMAC-SHA-1 is used as a record/connection MAC | P3 | P3 |
| **Quantum-vulnerable signature, no urgent driver** (`quantum-signature-no-urgent-driver`) | a Shor-vulnerable signature/trust component that does not meet the long-lived + horizon-reaching + confirmed-trust criteria (Rule D) | P3 | P3 |
| **Other classical weakness (high/critical)** (`other-classical-weakness`) | any other classical high/critical weakness not covered by a specific rule above (fallback: the reason text states the weakness) | P1 | P1 |
| **Minor classical weakness (medium/low)** (`minor-classical-weakness`) | any other classical medium/low weakness not covered by a specific rule above (fallback: the reason text states the weakness) | P3 | P3 |
| **Unresolved algorithm** (`unresolved-algorithm`) | the algorithm could not be classified: analyst triage required | P3 | P3 |
| **Component without PQC offering** (`component-without-pqc-offering`) | a library/component whose version has no known PQC offering | P3 | P3 |
| **Component PQC capability unknown** (`component-capability-unknown`) | the component's PQC capability could not be determined | P4 | P4 |
| **PQC in use, not a NIST final standard** (`pqc-non-nist-standard`) | a post-quantum/hybrid algorithm is in use but is not a NIST final standard | P3 | P3 |
| **Positive observation** (`positive-observation`) | PQ/hybrid observed in use or a strong primitive: the expected, good outcome, recorded as proof of what was checked - never a statement that the asset is secure overall | P4 | P4 |
| **Informational observation** (`informational-observation`) | no actionable risk dimension identified (this is not a statement of PQC safety) | P4 | P4 |

Heuristic evidence caps a finding at P3 (a heuristic may be a false positive). Business criticality is a displayed dimension and does not modify the tier. Every finding carries exactly one rule from this table; reports order findings by severity, then by this table's rule order, then by affected-endpoint count.

Notes on the rules:

- **Exposure** (`external | internal | unknown`) comes from the scan target: IP addresses by address class, hostnames by DNS resolution (any public address = external; only private/loopback/link-local = internal; unresolvable = unknown, never guessed).
- **Certificate validity findings** (expired / not yet valid / expiring soon) are emitted per presented certificate as config findings with the real trust-path result; when the leaf certificate itself explains a verification failure (expired, not yet valid, self-signed placeholder, weak key, SHA-1/MD5 signature), that root cause's finding carries the `verify_error` as evidence and NO separate untrusted-chain finding is added. The untrusted-chain finding is reserved for failures nothing about the leaf explains (unknown issuer, incomplete chain). A placeholder certificate absorbs its hostname mismatch.
- The quantum rules in the table (`hndl-*`, `long-lived-quantum-signature`, `quantum-signature-no-urgent-driver`, `pqc-non-nist-standard`, `positive-observation`) are evaluated by the long-standing Rule C / Rule D logic:
  - **Rule C — Shor-vulnerable key establishment/encryption** (HNDL is collection happening *today* and therefore a near-term risk; a future quantum forgery alone never justifies P1):

    | HNDL (evidence-backed) | External | Internal |
    |---|---|---|
    | High (retention ≥ horizon, or stated sensitivity) | P1 | P2; P1 only with **top-class data sensitivity** ("secret" or "critical") |
    | Medium | P2 | P3 |
    | Low | P3 | P3 |
    | **Unknown** | **P4** (observation, needs-context) | **P4** (observation, needs-context) |

    Unknown retention or sensitivity **never** implies medium or high HNDL risk, and an unknown lifetime makes the negotiated-classical-curve observation P4 (informational), never a ranked finding. Unknown-HNDL observations carry a visible **needs-context** flag and a recommendation to record retention/sensitivity; the dashboard counts them so they are not buried silently. Exposure alone never yields P1. Data sensitivity is a **separate field from asset business criticality**: its classes are ordered low < medium < high < critical/secret, where "critical" and "secret" are equally the top class.
  - **Rule D — Shor-vulnerable signatures/authentication** → P2 only when ALL hold: (a) long-lived — a trust role (root/intermediate CA, code signing, firmware, secure boot, device identity) or total validity ≥ 5 years; (b) remaining lifetime reaches past the active policy profile's deprecation date (or no expiry is recorded); (c) **active trust is confirmed** — certificates require `trust_status` `confirmed_trusted` (a verifying TLS handshake against the platform trust store or a user-supplied `ca_bundle`; or the certificate was found in a platform trust store), other trust components require observed use. Everything else — including a long-lived certificate merely *presented* by a server without confirmed trust-path relevance — is P3 (`quantum-signature-no-urgent-driver`). Long validity alone never establishes active trust.
- **Evidence caps**: heuristic evidence caps any finding at P3 (a heuristic may be a false positive). On the quantum track, heuristic/declared/inferred evidence caps urgent tiers at P3 until verified; weak **quantum** evidence never caps a separately confirmed **classical** rule hit.
- "Hard to migrate" is recorded as a reason and never used to hide a finding.
- **Positive observations** (PQ/hybrid in use, standard algorithm) are P4 with an explanatory reason, never an empty one: the reason states what was negotiated and that this is the expected outcome, recorded as proof of what was checked — not as a problem and not as a statement that the asset is secure overall.
- **Grouping invariant** (report layer): a finding group never mixes occurrences with different severity or different facts — the group key includes the tier and the fact-distinguishing parameters, so a group's tier, "why" and recommendation hold for every endpoint it lists.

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
- **Tier: P1** (`self-signed-placeholder`, `hostname-mismatch` in the severity table). Unlike a disabled verification switch (a client-side decision), a wrong certificate is a misconfiguration on YOUR server or DNS/CDN configuration - it is actionable by the organisation.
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
