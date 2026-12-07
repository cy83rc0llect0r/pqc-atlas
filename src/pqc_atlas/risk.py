"""Deterministic risk, readiness and prioritisation engine.

No numeric score is produced. Each finding carries separate, explained ratings:
classical risk, quantum risk, HNDL exposure, operational exposure, migration
readiness, evidence quality and confidence. Priority is a rule-derived tier
(P0..P4) with listed reasons; the rules are documented in docs/RISK_METHODOLOGY.md.

Hard rules enforced here (and by tests):
  * A readiness class that implies PQC protection requires POSITIVE evidence.
  * Absence of a detected classical algorithm never yields a ready/safe state.
  * Quantum risk is expressed as a class of attack on the primitive, not as a date.
  * Currently-exploitable weakness (classical risk) is kept apart from quantum risk.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import kb
from .model import EVIDENCE_RANK, Finding, Rating

LONG_LIVED_PURPOSE_TAGS = {"root_ca", "intermediate_ca", "code_signing", "firmware_signing", "secure_boot", "device_identity"}
CONF_LEVELS = ["low", "medium", "high"]

USAGE_RANK = {"observed_in_use": 0, "used_in_code": 1, "configured": 2, "supported_not_enabled": 3,
              "declared_only": 4, "unknown": 5, "test_or_dev": 6}


@dataclass
class Settings:
    hndl_horizon_years: int = 10          # PLANNING ASSUMPTION for long-lived confidentiality, not a forecast
    long_lived_cert_years: int = 5        # cert/key validity considered "long-lived" for signature trust risk


def pqc_state_of(algo_id: str, category: str) -> str:
    a = kb.get(algo_id)
    if category in ("library", "dependency"):
        return "component"
    if not a:
        return "unknown"
    if a["kind"] == "protocol":
        return "protocol_version"
    if a["hybrid"]:
        return "hybrid"
    if a["pqc"]:
        return "pqc"
    k = a["kind"]
    if k == "asymmetric":
        return "classical_public_key"
    return {"symmetric": "symmetric_primitive", "hash": "hash_primitive", "mac": "kdf_or_mac",
            "kdf": "kdf_or_mac", "rng": "kdf_or_mac"}.get(k, "unknown")


def quantum_class_of(algo_id: str, params: dict) -> str:
    a = kb.get(algo_id)
    if not a:
        return "unknown"
    if a["kind"] == "protocol":
        return "not_applicable"
    if a["hybrid"]:
        return "hybrid_mitigates_key_establishment"
    if a["pqc"]:
        return "post_quantum"
    if a["quantum"] == "shor":
        return "shor_vulnerable"
    if a["quantum"] == "grover":
        bits = params.get("key_bits") or params.get("output_bits")
        if a["kind"] == "symmetric":
            if isinstance(bits, int) and bits >= 192:
                return "no_known_quantum_attack"
            return "grover_reduced_margin"
        if a["kind"] == "hash":
            if algo_id in ("SHA-224", "SHA-1", "MD5", "MD4", "MD2", "RIPEMD-160"):
                return "grover_reduced_margin"
            return "no_known_quantum_attack"
        return "no_known_quantum_attack"
    if a["quantum"] == "none_known":
        return "post_quantum"
    return "unknown"


def _long_lived(f: Finding, s: Settings) -> list[str]:
    reasons = []
    tags = set(f.attrs.get("trust_tags", []) or [])
    if tags & LONG_LIVED_PURPOSE_TAGS:
        reasons.append("long-lived trust role: " + ",".join(sorted(tags & LONG_LIVED_PURPOSE_TAGS)))
    vy = f.attrs.get("validity_years")
    if isinstance(vy, (int, float)) and vy >= s.long_lived_cert_years:
        reasons.append(f"validity {vy:.1f} years >= {s.long_lived_cert_years}")
    return reasons


def assess(f: Finding, asset_ctx: dict, asset_exposure: str, exposure_basis: str, s: Settings | None = None) -> Finding:
    s = s or Settings()
    a = kb.get(f.algorithm)
    params = f.params
    purposes = f.purpose.split("|")

    component = f.category in ("library", "dependency")
    # --- classical risk --------------------------------------------------------
    if component:
        lvl, reasons = "none", ["component inventory item: classical weaknesses (CVE/EOL) are out of scope here unless flagged"]
    else:
        lvl, reasons = kb.classical_assessment(f.algorithm, params, f.purpose)
    if (f.category == "hash" and f.purpose == "hash" and not f.attrs.get("security_context") and lvl in ("critical", "high")
            and f.algorithm in ("MD5", "SHA-1", "MD4", "MD2")):
        lvl = "medium"
        reasons.append("used as a plain hash: collision weakness matters for signatures/integrity/password storage; security context not established")
    if f.attrs.get("protocol_version"):
        pv = f.attrs["protocol_version"]
        from .kb.data import PROTOCOLS
        if pv in PROTOCOLS:
            plv = {"broken": "critical", "deprecated": "high", "acceptable": "none"}[PROTOCOLS[pv]["classical"]]
            if plv != "none":
                lvl = kb.max_level(lvl, plv) if lvl != "unknown" else plv
                reasons.append(f"protocol {pv} is {PROTOCOLS[pv]['classical']}")
    for extra in f.attrs.get("classical_flags", []) or []:
        lvl_x, why = extra
        lvl = kb.max_level(lvl if lvl != "unknown" else "none", lvl_x)
        reasons.append(why)
    f.classical_risk = Rating(lvl, reasons)

    # --- quantum --------------------------------------------------------------------
    f.pqc_state = pqc_state_of(f.algorithm, f.category)
    f.quantum_class = quantum_class_of(f.algorithm, params) if f.pqc_state != "component" else f.attrs.get("component_quantum_class", "unknown")
    qr = Rating()
    qc = f.quantum_class
    conf_purpose = [p for p in purposes if p in ("key_establishment", "encryption")]
    sig_purpose = [p for p in purposes if p == "signature"]
    if qc == "shor_vulnerable":
        if conf_purpose and not sig_purpose:
            qr = Rating("high", [f"{f.algorithm} {'/'.join(conf_purpose)} is breakable by Shor's algorithm on a sufficiently capable quantum computer"])
        elif sig_purpose and not conf_purpose:
            ll = _long_lived(f, s)
            qr = Rating("high" if ll else "medium",
                        [f"{f.algorithm} signatures are forgeable by Shor's algorithm once such a computer exists (no HNDL for signatures)"] + ll)
        else:
            qr = Rating("medium", [f"{f.algorithm} is Shor-vulnerable; exact purpose ({f.purpose}) not determined"])
    elif qc == "grover_reduced_margin":
        qr = Rating("low", ["Grover's algorithm reduces effective strength; margin is thinner but this is not a PQC-migration item"])
    elif component:
        qr = Rating("unknown", ["component capability is not usage; quantum exposure is carried by the primitives it implements"])
    elif qc == "no_known_quantum_attack":
        qr = Rating("none", ["no known quantum attack beyond generic Grover with adequate margin (not a guarantee)"])
    elif qc == "hybrid_mitigates_key_establishment":
        qr = Rating("none", ["hybrid key establishment protects session keys if BOTH peers use it; authentication/certificates are assessed separately"])
    elif qc == "not_applicable":
        qr = Rating("none", ["protocol-version finding; quantum relevance is carried by the key-establishment and signature findings of the same asset"])
    elif qc == "post_quantum":
        qr = Rating("none", ["post-quantum algorithm; check standardisation status and implementation maturity"])
        if a and a["std_status"] in ("experimental", "non_nist", "draft", "unknown"):
            qr.reasons.append(f"standardisation status: {a['std_status']}")
    else:
        qr = Rating("unknown", ["quantum relevance undetermined"])
    f.quantum_risk = qr

    # --- HNDL -------------------------------------------------------------------------
    ret = f.attrs.get("retention_years", asset_ctx.get("retention_years"))
    sens = f.attrs.get("sensitivity", asset_ctx.get("sensitivity"))
    if qc == "shor_vulnerable" and conf_purpose:
        if isinstance(ret, (int, float)):
            if ret >= s.hndl_horizon_years:
                h = Rating("high", [f"data must stay confidential {ret}y >= planning horizon {s.hndl_horizon_years}y (planning assumption, not a forecast)"])
            elif ret >= s.hndl_horizon_years / 2:
                h = Rating("medium", [f"confidentiality lifetime {ret}y is within half of the planning horizon"])
            else:
                h = Rating("low", [f"confidentiality lifetime {ret}y is short relative to the planning horizon"])
        elif sens in ("high", "critical", "secret"):
            h = Rating("high", [f"data sensitivity {sens}; retention not specified"])
        else:
            h = Rating("unknown", ["data confidentiality lifetime not provided; add retention_years via context rules"])
        if f.attrs.get("passive_collection_possible") is False:
            h.reasons.append("path not observable by third parties (declared)")
        f.hndl = h
    elif qc == "shor_vulnerable":
        f.hndl = Rating("none", ["not a confidentiality mechanism: harvest-now-decrypt-later does not apply to signatures"])
    elif qc in ("hybrid_mitigates_key_establishment", "post_quantum"):
        f.hndl = Rating("none", ["post-quantum/hybrid key establishment in use or configured" + ("" if f.usage_state == "observed_in_use" else " (runtime use not confirmed)")])
    else:
        f.hndl = Rating("none" if f.pqc_state in ("symmetric_primitive", "hash_primitive", "kdf_or_mac", "protocol_version") else "unknown",
                        ["no public-key confidentiality mechanism in this finding"])

    # --- exposure -------------------------------------------------------------------------
    f.exposure = Rating(asset_exposure or "unknown", [exposure_basis] if exposure_basis else ["no exposure information"])

    # --- criticality ------------------------------------------------------------------------
    f.business_criticality = str(asset_ctx.get("criticality", f.attrs.get("criticality", "unknown")))

    # --- migration readiness ---------------------------------------------------------------------
    f.migration_readiness = _readiness(f)
    if f.attrs.get("pqc_disabled_by_config"):
        f.quantum_risk = Rating("medium", ["post-quantum hybrid group disabled by configuration: this component negotiates classical key exchange only (Shor-vulnerable); confidentiality of recorded traffic depends on the classical group"])

    # --- evidence quality / confidence ----------------------------------------------------------------
    f.evidence_quality = min((e.kind for e in f.evidence), key=lambda k: EVIDENCE_RANK[k], default="declared")
    f.methods = sorted({e.method for e in f.evidence})
    f.confidence = _confidence(f)

    # --- status ---------------------------------------------------------------------------------------
    f.status = "unresolved" if (not component and (f.algorithm == kb.UNKNOWN or f.pqc_state == "unknown")) else "open"

    # --- priority ---------------------------------------------------------------------------------------
    f.priority = _priority(f)
    return f


def _readiness(f: Finding) -> Rating:
    st, us, at = f.pqc_state, f.usage_state, f.attrs
    if at.get("pqc_disabled_by_config"):
        return Rating("pqc_disabled_by_configuration", ["a post-quantum key-exchange group is explicitly disabled by configuration; key establishment falls back to classical groups"])
    if f.algorithm == "INTERNAL-PLAINTEXT-HOP":
        return Rating("not_applicable", ["transport-protection gap; not a PQC migration item (fix the transport gap first)"])
    if st == "component":
        cap = at.get("pqc_capability", "unknown")
        if cap == "capable":
            return Rating("pqc_capable_not_confirmed_enabled", ["component offers PQC; no evidence it is enabled or used (capability is not usage)"])
        if cap == "not_capable":
            return Rating("component_lacks_pqc_offering", ["component version has no known PQC offering; upgrade or replacement needed before migration"])
        return Rating("unknown", ["component PQC capability could not be determined"])
    if st in ("pqc", "hybrid"):
        a = kb.get(f.algorithm) or {}
        tag = "hybrid" if st == "hybrid" else "pqc"
        caveat = []
        if a.get("std_status") in ("experimental", "non_nist", "unknown"):
            caveat.append(f"algorithm status '{a.get('std_status')}' - not a NIST final standard")
        if us == "observed_in_use":
            return Rating(f"{tag}_in_use" if not caveat else f"{tag}_in_use_nonstandard", [f"{tag} algorithm observed in actual use"] + caveat)
        if us in ("configured", "used_in_code"):
            return Rating(f"{tag}_configured_unverified", ["configured/present in code but negotiated/runtime use not confirmed"] + caveat)
        if us == "test_or_dev":
            return Rating("pqc_test_only", ["found only in test/dev paths"])
        return Rating(f"{tag}_declared_only", ["declared/supported only; no evidence of use"] + caveat)
    if st == "classical_public_key":
        if at.get("vendor_managed") or at.get("third_party_controlled"):
            return Rating("classical_blocked_vendor", ["cryptography controlled by a vendor/third party; migration depends on them"])
        if at.get("hardcoded") or at.get("custom_implementation"):
            return Rating("classical_blocked_code_change", ["hard-coded/custom implementation requires code change"])
        if at.get("stack_pqc_capable") is True:
            return Rating("classical_upgradable", ["underlying stack has a PQC offering; configuration/rollout change may suffice"])
        if at.get("stack_pqc_capable") is False:
            return Rating("classical_requires_stack_upgrade", ["underlying stack lacks a PQC offering"])
        return Rating("classical_migration_path_unknown", ["PQC capability of the underlying implementation not determined"])
    if st == "protocol_version":
        if f.classical_risk.level in ("high", "critical"):
            return Rating("classical_fix_required", ["deprecated/broken protocol version: disable irrespective of quantum migration"])
        return Rating("not_applicable", ["protocol-version finding; readiness is carried by key-establishment/signature findings"])
    if st in ("symmetric_primitive", "hash_primitive", "kdf_or_mac"):
        if f.classical_risk.level in ("high", "critical"):
            return Rating("classical_fix_required", ["not a PQC item, but classically weak: fix irrespective of quantum migration"])
        return Rating("no_pqc_migration_required", ["symmetric/hash/MAC primitive; no PQC replacement needed. This is NOT a statement that the asset is quantum-safe"])
    return Rating("unknown", ["insufficient information"])


def _confidence(f: Finding) -> str:
    q = f.evidence_quality
    base = {"confirmed_observed": 2, "confirmed_configured": 2, "inferred": 1, "heuristic": 0, "declared": 1}[q]
    families = {m.split(".")[0] for m in f.methods}
    if len(families) >= 2 and base < 2:
        base += 1
    if f.attrs.get("ambiguous"):
        base = max(0, base - 1)
    if any(e.limitations for e in f.evidence) and base == 2 and f.usage_state not in ("observed_in_use",):
        base = 2
    return CONF_LEVELS[base]


TIERS = ["P0", "P1", "P2", "P3", "P4"]


def _bump(tier: str, n: int, floor: str = "P0") -> str:
    i = max(TIERS.index(floor), TIERS.index(tier) - n)
    return TIERS[i]


def _priority(f: Finding) -> dict:
    ext = f.exposure.level == "external"
    reasons: list[str] = []
    crit = f.business_criticality in ("high", "critical")
    # classical track ---------------------------------------------------------
    cl = f.classical_risk.level
    classical_tier = None
    if cl == "critical":
        classical_tier = "P0" if ext else "P1"
    elif cl == "high":
        classical_tier = "P1" if ext else "P2"
    elif cl == "medium":
        classical_tier = "P3"
    # quantum track -------------------------------------------------------------------
    qtier = None
    if f.pqc_state == "unknown" or f.algorithm == kb.UNKNOWN:
        qtier = "P3"
        reasons.append("unresolved algorithm: analyst triage required")
    elif f.pqc_state == "component":
        cap = f.attrs.get("pqc_capability")
        if cap == "not_capable":
            qtier = "P3"
            reasons.append("component without PQC offering")
        elif cap == "unknown":
            qtier = "P4"
    elif f.quantum_class == "shor_vulnerable":
        purposes = f.purpose.split("|")
        conf = any(p in ("key_establishment", "encryption") for p in purposes) and "signature" not in purposes
        if conf:
            if f.hndl.level == "high":
                qtier = "P1"
                reasons.append("quantum-vulnerable key establishment/encryption with long confidentiality requirement (HNDL high)")
            elif f.hndl.level in ("medium", "unknown") and ext:
                qtier = "P2"
                reasons.append("quantum-vulnerable key establishment on externally exposed asset; confidentiality lifetime " + f.hndl.level)
            elif f.hndl.level == "low":
                qtier = "P3"
                reasons.append("short confidentiality lifetime")
            else:
                qtier = "P3"
                reasons.append("internal quantum-vulnerable key establishment; confidentiality lifetime " + f.hndl.level)
        else:
            if f.quantum_risk.level == "high":
                qtier = "P2"
                reasons.append("long-lived quantum-vulnerable signature/trust anchor: " + "; ".join(f.quantum_risk.reasons[1:]))
            else:
                qtier = "P3"
                reasons.append("quantum-vulnerable signature/authentication; plan with PKI roadmap")
        if f.migration_readiness.level.startswith("classical_blocked"):
            # difficulty is recorded in the reasons, never used to hide a finding
            reasons.append("migration blocked by " + f.migration_readiness.level.replace("classical_blocked_", ""))
    elif f.pqc_state in ("pqc", "hybrid"):
        qtier = "P4"
        if f.migration_readiness.level.endswith("_nonstandard"):
            qtier = "P3"
            reasons.append("PQC in use but algorithm is not a NIST final standard")
        else:
            # a positive observation still needs an explanation: never an empty "why"
            kind = "a hybrid key exchange that combines classical and post-quantum cryptography" if f.pqc_state == "hybrid" else "a post-quantum algorithm"
            if "key_establishment" in f.purpose.split("|"):
                reasons.append(f"Our handshake with this service negotiated {f.algorithm}, {kind}. "
                               "This is the expected, good outcome; it is recorded here as proof of what was checked, not as a problem.")
            else:
                reasons.append(f"This service uses {f.algorithm}, {kind}. "
                               "This is the expected, good outcome; it is recorded here as proof of what was checked, not as a problem.")
        if f.usage_state != "observed_in_use":
            reasons.append("PQC presence not confirmed as negotiated/used")
    # choose ------------------------------------------------------------------------------------
    cand = [(t, tr) for t, tr in ((classical_tier, "classical_hygiene"), (qtier, "quantum_migration")) if t]
    if not cand:
        reasons = ["no actionable risk dimension identified (this is not a statement of PQC safety)"]
        why = str(f.attrs.get("why") or "").strip()
        if why:
            reasons = [why] + reasons
        return {"tier": "P4", "track": "informational", "reasons": reasons}
    tier, track = min(cand, key=lambda x: TIERS.index(x[0]))
    if track == "classical_hygiene":
        reasons = [f"classical weakness: {'; '.join(f.classical_risk.reasons)}"] + (["externally exposed"] if ext else [])
    if crit and tier not in ("P0", "P4"):
        floor = "P1" if track == "quantum_migration" else "P0"
        nt = _bump(tier, 1, floor)
        if nt != tier:
            reasons.append(f"business criticality {f.business_criticality}: raised {tier}->{nt}")
            tier = nt
    if f.evidence_quality in ("heuristic", "declared") and TIERS.index(tier) < TIERS.index("P3"):
        reasons.append(f"evidence quality '{f.evidence_quality}': capped at P3 pending verification")
        tier = "P3"
    return {"tier": tier, "track": track, "reasons": reasons}


# --- recommendations -----------------------------------------------------------------------------

def recommend(f: Finding) -> list[dict]:
    recs: list[dict] = []
    if f.algorithm == "CDN-EDGE":
        # informational attribution, never empty: what to do about a result that describes a CDN edge
        prov = str(f.attrs.get("provider") or "the CDN")
        return [dict(action="Assess the origin server separately if it is reachable (for example over a VPN)",
                     target=f"{prov}'s edge TLS settings can be reviewed with the {prov} connector if configured",
                     dependencies=["a route to the origin (for example VPN, office network, allowlisted source IP)"],
                     compatibility=["the origin's TLS may differ completely from the edge's; both views are needed"],
                     verification=["probe the origin address directly (authorised) and compare it with the edge result"],
                     track="informational")]
    st = f.pqc_state
    algo = f.algorithm
    cat = f.category
    purposes = f.purpose.split("|")
    ver_generic = ["Re-run pqc_atlas against the asset and confirm the finding is resolved (compare runs with `pqc-atlas diff`)."]

    if f.classical_risk.level in ("high", "critical"):
        recs.append(dict(
            action=f"Fix classical weakness now: {'; '.join(f.classical_risk.reasons)}",
            target=(kb.get(algo) or {}).get("migration") or "Use a currently recommended algorithm/parameter set",
            dependencies=["change window", "client compatibility review"],
            compatibility=["legacy clients may stop connecting; inventory them first"],
            verification=ver_generic, track="classical_hygiene"))
    if st == "classical_public_key":
        a = kb.get(algo) or {}
        if "key_establishment" in purposes or "encryption" in purposes:
            if f.attrs.get("protocol") == "ssh":
                recs.append(dict(action="Enable hybrid post-quantum SSH key exchange",
                                 target="mlkem768x25519-sha256 (OpenSSH >= 9.9); sntrup761x25519-sha512 as interim (non-NIST)",
                                 dependencies=["OpenSSH >= 9.9 on both client and server", "jump hosts / bastions / network devices in path"],
                                 compatibility=["clients without support fall back to classical KEX unless you restrict KexAlgorithms - restricting breaks them"],
                                 verification=["`pqc-atlas scan` active SSH probe should list the hybrid KEX as preferred", "check `ssh -vv` shows the negotiated kex on real clients"],
                                 track="quantum_migration"))
            elif cat == "data_at_rest" or f.attrs.get("key_wrapping"):
                recs.append(dict(action="Remove public-key wrapping of long-lived data keys, or re-wrap under a PQC-capable scheme",
                                 target="Wrap DEKs with a symmetric AES-256 KEK in KMS/HSM, or ML-KEM-based HPKE (FIPS 203)",
                                 dependencies=["KMS/HSM algorithm support", "access to the data and keys to re-encrypt", "retention/legal-hold review"],
                                 compatibility=["re-wrapping DEKs does not require re-encrypting bulk data; changing the data cipher does"],
                                 verification=["decrypt-and-verify sample objects after re-wrap", "confirm old wrapped keys are destroyed per policy"],
                                 track="quantum_migration"))
            else:
                recs.append(dict(action="Adopt hybrid post-quantum key establishment",
                                 target="X25519MLKEM768 (TLS 1.3 group 0x11EC); SecP384r1MLKEM1024 for CNSA-2.0-aligned environments",
                                 dependencies=["TLS library with ML-KEM groups (e.g. OpenSSL >= 3.5, Go >= 1.24, BoringSSL/AWS-LC, rustls+aws-lc-rs)",
                                               "every TLS terminator/proxy/load balancer in the path", "client population support"],
                                 compatibility=["ML-KEM hybrid key shares enlarge the ClientHello (~1.2 KB); some middleboxes/old LBs mishandle large or fragmented hellos",
                                                "keep classical groups enabled until client support is measured"],
                                 verification=["active TLS probe shows hybrid group selected (HelloRetryRequest or ServerHello)",
                                               "negotiate with representative clients and confirm group in logs"],
                                 track="quantum_migration"))
        if "signature" in purposes:
            recs.append(dict(action="Plan authentication/signature migration (certificates, code signing, tokens)",
                             target="ML-DSA-65/87 (FIPS 204) or SLH-DSA (FIPS 205); LMS/XMSS (SP 800-208) for firmware/code signing; hybrid/composite where relying parties require classical fallback",
                             dependencies=["CA/PKI software and HSM firmware support", "relying-party trust stores and verifiers", "size limits (certificates, tokens, protocol records)"],
                             compatibility=["PQ signatures/keys are much larger than RSA/ECDSA; check TLS handshake size, JWT header limits, firmware-image slots",
                                            "a PQ-capable key exchange does NOT make the certificate chain post-quantum"],
                             verification=["issue a test PQ certificate in a non-production PKI and validate with every relying party", "verify revocation/transparency tooling copes"],
                             track="quantum_migration"))
    elif st in ("pqc", "hybrid"):
        a = kb.get(algo) or {}
        if a.get("std_status") in ("experimental", "non_nist", "unknown"):
            recs.append(dict(action="Replace non-final PQC algorithm with the NIST-standardised equivalent",
                             target=a.get("migration") or "FIPS 203/204/205 algorithms",
                             dependencies=["peer support"], compatibility=["pre-standard variants are not interoperable with final standards"],
                             verification=ver_generic, track="quantum_migration"))
        elif f.usage_state == "observed_in_use":
            # a positive observation: the honest "recommendation" is no action, with the boundary stated
            action = ("No action needed for this finding. Session protection depends on both sides using the hybrid exchange, "
                      "and the certificate (authentication) is assessed separately: see the certificate findings on this asset."
                      if st == "hybrid" else
                      "No action needed for this finding. Other protections on this asset (authentication, certificates, classical "
                      "fallbacks) are assessed separately: see the related findings.")
            recs.append(dict(action=action, target="n/a (positive observation)", dependencies=[], compatibility=[],
                             verification=["Re-run pqc-atlas against the asset and confirm the post-quantum/hybrid choice is still negotiated."],
                             track="informational"))
        if f.usage_state != "observed_in_use":
            recs.append(dict(action="Confirm PQC is actually negotiated/used at runtime",
                             target="Observe an actual handshake/operation (active probe, packet capture, library logging)",
                             dependencies=["authorised active scan or log access"], compatibility=[],
                             verification=["finding evidence upgraded to confirmed_observed"], track="verification"))
    elif st == "component":
        cap = f.attrs.get("pqc_capability")
        if cap == "not_capable":
            recs.append(dict(action=f"Upgrade or replace {f.raw_algorithm} to a release that offers PQC",
                             target=f.attrs.get("pqc_note", "PQC-capable release"),
                             dependencies=["vendor/distro package availability", "application compatibility testing"],
                             compatibility=["major library upgrades can change defaults and remove legacy algorithms"],
                             verification=["re-run scan; component should report pqc_capable", "then verify actual use separately"],
                             track="quantum_migration"))
        elif cap == "capable":
            recs.append(dict(action="Enable and verify PQC in configuration; capability alone is not use",
                             target="Configure hybrid groups / PQC providers per library docs",
                             dependencies=["configuration management change", "peer support"], compatibility=[],
                             verification=["active probe or runtime evidence shows PQC negotiated"], track="quantum_migration"))
        else:
            recs.append(dict(action="Determine PQC capability of component (version/build options unknown)",
                             target="Collect exact version, build flags and providers", dependencies=[], compatibility=[],
                             verification=ver_generic, track="verification"))
    elif st == "symmetric_primitive" and f.quantum_class == "grover_reduced_margin" and f.classical_risk.level not in ("high", "critical"):
        recs.append(dict(action="Consider AES-256 for data with long confidentiality requirements (no PQC replacement needed)",
                         target="AES-256-GCM", dependencies=["key management able to issue 256-bit keys"],
                         compatibility=["re-encryption of existing data is needed to change the data key size"],
                         verification=ver_generic, track="optional_hardening"))
    elif st == "unknown":
        recs.append(dict(action="Manually identify the algorithm; scanner could not classify it",
                         target="n/a", dependencies=["code owner / vendor documentation"], compatibility=[],
                         verification=["add alias to the knowledge base or resolve dynamic value"], track="verification"))
    if f.attrs.get("hardcoded"):
        recs.append(dict(action="Remove hard-coded key material from code/config; rotate the exposed secret and store in KMS/secret manager",
                         target="KMS/HSM or secrets manager", dependencies=["secret rotation procedure"],
                         compatibility=["rotation invalidates data/tokens protected by the old key"],
                         verification=["re-scan shows no key material; confirm old key revoked"], track="classical_hygiene"))
    if f.attrs.get("vendor_managed"):
        recs.append(dict(action="Request the vendor's PQC roadmap and written confirmation of supported algorithms",
                         target=f"Vendor: {f.attrs.get('vendor', 'unknown')}", dependencies=["vendor contract/support channel"],
                         compatibility=[], verification=["vendor attestation recorded; re-test when released"], track="governance"))
    return recs
