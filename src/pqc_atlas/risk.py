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
from datetime import date, datetime

from . import kb
from .model import EVIDENCE_RANK, Finding, Rating

LONG_LIVED_PURPOSE_TAGS = {"root_ca", "intermediate_ca", "code_signing", "firmware_signing", "secure_boot", "device_identity"}
CONF_LEVELS = ["low", "medium", "high"]

USAGE_RANK = {"observed_in_use": 0, "used_in_code": 1, "configured": 2, "supported_not_enabled": 3,
              "declared_only": 4, "unknown": 5, "test_or_dev": 6}

# Certificate trust status: was the certificate/trust component confirmed to be on an ACTIVE trust path?
#   confirmed_trusted     - chain validated against the platform trust store or a user-supplied CA bundle
#                          (TLS verified handshake), or the certificate was found IN a platform trust store.
#   presented_unverified  - presented by a server during a handshake; trust-path validation not performed.
#   not_trusted          - a verifying handshake against the trust store/bundle FAILED (error recorded).
#   not_checked          - file/secret material; no trust-path statement made.
TRUST_STATUSES = ("confirmed_trusted", "presented_unverified", "not_trusted", "not_checked")

# Reference transition timelines (maintainer-reviewable defaults). These are PLANNING REFERENCES, not
# compliance determinations: federal mandates (e.g. EO 14412, NSA CNSA 2.0 for national security systems)
# bind only the organisations they apply to.
#   nist-ir-8547: verified against the final NIST IR 8547 (published October 2026): quantum-vulnerable
#     public-key algorithms (RSA, ECDSA, EdDSA, DH/ECDH - all >= 112-bit strengths) are DEPRECATED after
#     2030-12-31 and DISALLOWED after 2035-12-31, effectively regardless of key size.
#   cnsa-2.0: per-category "exclusive use" dates from the NSA CNSA 2.0 advisory/FAQ. NOT re-verified
#     against the primary source (media.defense.gov rejects automated access): software/firmware signing
#     2030, networking equipment (VPN, routers) 2030, web servers/browsers/cloud services 2033,
#     operating systems 2033, niche equipment and large PKI 2033.
POLICY_PROFILES = ("nist-ir-8547", "cnsa-2.0", "custom")
NIST_IR_8547 = {"deprecation": "2030-12-31", "disallow": "2035-12-31",
                "label": "NIST IR 8547 (Oct 2026): quantum-vulnerable public-key algorithms deprecated after 2030-12-31, disallowed after 2035-12-31"}
CNSA_2_0_CATEGORIES = {   # category -> exclusive-use date (per the CNSA 2.0 FAQ; unverified against the primary PDF)
    "software_firmware_signing": "2030-12-31",
    "networking_equipment": "2030-12-31",
    "web_servers_cloud": "2033-12-31",
    "operating_systems": "2033-12-31",
    "niche_equipment_large_pki": "2033-12-31",
}


# Data-sensitivity classification (a SEPARATE field from asset business criticality): the classes are
# ordered low < medium < high < critical/secret, where "critical" and "secret" are equally the TOP
# class. Business criticality (asset context "criticality") is a different dimension and is never
# derived from or confused with data sensitivity.
SENSITIVITY_TOP_CLASSES = ("secret", "critical")
SENSITIVITY_HIGH_CLASSES = ("high",) + SENSITIVITY_TOP_CLASSES   # any of these without retention => HNDL high


@dataclass
class Settings:
    hndl_horizon_years: int = 10          # PLANNING ASSUMPTION for long-lived confidentiality, not a forecast
    long_lived_cert_years: int = 5        # cert/key validity considered "long-lived" for signature trust risk
    policy_profile: str = "nist-ir-8547"  # reference timeline profile for the signature horizon gate;
                                         # nist-ir-8547 is the default and the only actively supported
                                         # profile; cnsa-2.0 is EXPERIMENTAL (dates not verified against
                                         # the primary source, category mapping heuristic); any unset or
                                         # unknown value behaves exactly like nist-ir-8547
    deprecation_date: str = "2030-12-31"  # used when policy_profile == "custom"
    disallow_date: str = "2035-12-31"     # used when policy_profile == "custom" ("" = none stated)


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


def _trust_status(f: Finding) -> str:
    ts = f.attrs.get("trust_status")
    if ts in TRUST_STATUSES:
        return ts
    # default: TLS-presented chains are explicitly unverified; everything else was not checked
    return "presented_unverified" if f.attrs.get("chain_source") else "not_checked"


def _remediation_owner(f: Finding) -> str:
    """Who can actually migrate this trust component. Does NOT change the technical tier - only the
    remediation plan/recommendation text and the actionability field."""
    if f.attrs.get("vendor_managed") or f.attrs.get("third_party_controlled"):
        return "third_party"
    tags = set(f.attrs.get("trust_tags") or [])
    if tags & {"root_ca", "intermediate_ca"} and f.attrs.get("chain_source"):
        return "issuing_ca"      # a CA certificate presented in a server's TLS chain is operated by the issuing CA
    return "organisation"        # internal PKI, own code signing, own trust stores, SSH host keys


def _parse_day(v) -> date | None:
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00")).date()
        except ValueError:
            return None


def _cnsa_category(f: Finding) -> tuple[str, str]:
    """(category, basis) for the CNSA 2.0 profile. Heuristic mapping - a documented, maintainer-reviewable
    default; users can override with attrs/context 'cnsa_category'."""
    if f.attrs.get("cnsa_category") in CNSA_2_0_CATEGORIES:
        return f.attrs["cnsa_category"], "user-specified category"
    tags = set(f.attrs.get("trust_tags") or [])
    if tags & {"code_signing", "firmware_signing", "secure_boot"}:
        return "software_firmware_signing", "code/firmware signing or secure-boot trust role"
    if f.attrs.get("protocol") == "ssh" or "device_identity" in tags:
        return "networking_equipment", "SSH/networking context (VPN, routers)"
    if tags & {"root_ca", "intermediate_ca"}:
        return "niche_equipment_large_pki", "PKI trust anchor"
    return "web_servers_cloud", "TLS/web context; category not otherwise determined"


def _profile_dates(f: Finding, s: Settings) -> tuple[date | None, date | None, str]:
    """(deprecation_date, disallow_date_or_None, reason) for this finding under the active policy profile.
    Reference timelines only - never a compliance determination."""
    if s.policy_profile == "custom":
        d1, d2 = _parse_day(s.deprecation_date), (_parse_day(s.disallow_date) if s.disallow_date else None)
        return d1, d2, (f"custom policy profile: deprecation {s.deprecation_date}"
                        + (f", disallow {s.disallow_date}" if s.disallow_date else ""))
    if s.policy_profile == "cnsa-2.0":
        cat, basis = _cnsa_category(f)
        d1 = _parse_day(CNSA_2_0_CATEGORIES[cat])
        return d1, None, f"CNSA 2.0 (experimental profile) exclusive-use date for {cat} ({basis}): {CNSA_2_0_CATEGORIES[cat]} - dates not verified against the primary source; category mapping is heuristic"
    return _parse_day(NIST_IR_8547["deprecation"]), _parse_day(NIST_IR_8547["disallow"]), NIST_IR_8547["label"]


def _signature_trust(f: Finding, s: Settings) -> tuple[bool, list[str], str]:
    """Rule D core. Returns (p2_qualifies, reasons, remediation_owner).

    A Shor-vulnerable signature/trust component reaches quantum risk HIGH (-> P2) only when ALL hold:
      * long-lived: a long-lived trust role (root/intermediate CA, code signing, firmware, secure boot,
        device identity) OR total validity >= long_lived_cert_years (threshold unchanged, default 5);
      * remaining lifetime reaches past the policy profile's deprecation date (or no expiry is recorded);
      * active trust is CONFIRMED: certificates require trust_status confirmed_trusted (verified
        handshake / found in a trust store); other trust components require observed use.
    Long validity alone never establishes active trust. The tier never depends on the remediation owner.
    """
    tags = set(f.attrs.get("trust_tags") or [])
    owner = _remediation_owner(f)
    ts = _trust_status(f)
    vy = f.attrs.get("validity_years")
    depr, disallow, prof_reason = _profile_dates(f, s)
    is_ca = bool(tags & {"root_ca", "intermediate_ca"})
    if is_ca:
        role_txt = ("root CA" if "root_ca" in tags else "intermediate CA") + " certificate"
    elif f.category == "certificate":
        role_txt = "leaf certificate"
    else:
        role_txt = "authentication identity"
    # long-lived by total validity / trust role
    long_role = sorted(tags & LONG_LIVED_PURPOSE_TAGS)
    long_total = isinstance(vy, (int, float)) and vy >= s.long_lived_cert_years
    long_lived = bool(long_role) or long_total
    # remaining-lifetime gate against the profile's deprecation date
    na = _parse_day(f.attrs.get("not_after"))
    if na is None:
        beyond, beyond_txt = True, "no expiry recorded"
    elif depr is None:
        beyond, beyond_txt = False, "profile has no deprecation date"
    else:
        beyond = na > depr
        beyond_txt = ("outlives the deprecation date " + depr.isoformat()) if beyond else ("expires " + na.isoformat() + ", before the deprecation date " + depr.isoformat())
    # confirmed active trust
    if f.category in ("certificate", "trust_store"):
        confirmed = ts == "confirmed_trusted"
        trust_txt = {"confirmed_trusted": "active trust confirmed (" + str(f.attrs.get("trust_basis") or "validated against a trust store") + ")",
                     "presented_unverified": "presented by the server; trust-path relevance not verified",
                     "not_trusted": "chain did not validate against the trust store" + ((": " + str(f.attrs.get("verify_error"))) if f.attrs.get("verify_error") else ""),
                     "not_checked": "trust-path relevance not checked"}[ts]
    else:
        confirmed = f.usage_state == "observed_in_use" and ts != "not_trusted"
        trust_txt = "actively used" if confirmed else ("not trusted: " + str(f.attrs.get("verify_error") or ts) if ts == "not_trusted" else "active use not confirmed")
    reasons = []
    if long_lived:
        vy_txt = f" ({vy:.1f}-year validity)" if isinstance(vy, (int, float)) else ""
        reasons.append(f"long-lived {role_txt}{vy_txt}: " + (",".join(long_role) if long_role else f"validity >= {s.long_lived_cert_years} years"))
    reasons.append(trust_txt + ", so " + ("P2" if (long_lived and beyond and confirmed) else "P3"))
    reasons.append(beyond_txt + (" [" + prof_reason + "]" if depr is not None else ""))
    if disallow and beyond and na is not None and na > disallow:
        reasons[-1] += f"; also outlives the disallow date {disallow.isoformat()}"
    reasons.append("remediation owner: " + owner)
    return long_lived and beyond and confirmed, reasons, owner


def _actionability(f: Finding, owner: str, track: str = "") -> str:
    """Who can act and how - separate from the tier; the tier NEVER changes because of it.
    yes_config_change        - enable/upgrade a hybrid group or library, or fix a classical weakness, on this server
    yes_replace_or_reissue    - the organisation's own certificate, key material, PKI or code signing:
                                reissue/replace. Anything on the organisation's own server or certificate
                                is actionable by you - it never lands under "track the third party".
    no_third_party           - public CA chain or vendor-managed service: track the owner's migration plan
    none_yet_no_deployable_standard - only when a deployable alternative provably does not exist
                              (never auto-assigned: the tool cannot prove a negative; manual/context use only)
    unknown                  - not determined. No claim is made about whether public CAs can issue
                              post-quantum certificates (not verified from a primary source)."""
    purposes = f.purpose.split("|")
    if "signature" in purposes and f.quantum_class == "shor_vulnerable":
        # the organisation's own certificate, key material or signing identity is actionable by you
        # (reissue/replace - defect: own weak keys never land under "track the third party");
        # a public CA chain or vendor-managed identity is the third party's to migrate
        return "no_third_party" if owner in ("issuing_ca", "third_party") else "yes_replace_or_reissue"
    if track == "classical_hygiene":
        # a classical weakness (deprecated protocol, broken cipher, expired/wrong certificate) is fixed
        # by a change on that server - actionable even though it is not a PQC-migration item
        return "yes_config_change"
    if f.quantum_class != "shor_vulnerable":
        return "unknown"
    if any(p in ("key_establishment", "encryption") for p in purposes):
        rl = f.migration_readiness.level
        if rl in ("classical_upgradable", "classical_requires_stack_upgrade", "classical_blocked_code_change"):
            return "yes_config_change"
        if rl == "classical_blocked_vendor":
            return "no_third_party"
        return "unknown"
    return "unknown"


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
    if (f.category in ("certificate", "trust_store") and "signature" in f.purpose.split("|")
            and "root_ca" in (f.attrs.get("trust_tags") or []) and f.attrs.get("self_signed")
            and f.params.get("hash") and lvl in ("critical", "high")):
        # A trust anchor's SELF-signature is not validated by relying parties (path validation starts AT the
        # anchor), so a weak signature HASH on a self-signed root is hygiene, not an exploitable weakness.
        # Only the signature-algorithm finding (it carries the hash param) is downgraded; a weak root KEY
        # keeps its full level - clients DO use the root's public key to verify intermediates.
        # Intermediates and leaves are path-validated and keep their full level.
        lvl = "medium"
        reasons.append("self-signature of a root trust anchor: relying parties do not verify a trust anchor's self-signature, "
                       "so the weak signature is recorded as hygiene, not an exploitable weakness; replace the anchor on its own schedule")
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
            p2, ll_reasons, owner = _signature_trust(f, s)
            f.attrs["remediation_owner"] = owner
            qr = Rating("high" if p2 else "medium",
                        [f"{f.algorithm} signatures are forgeable by Shor's algorithm once such a computer exists (no HNDL for signatures)"] + ll_reasons)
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
    if sens:
        f.attrs.setdefault("sensitivity", sens)   # effective sensitivity (attrs or asset context) for the priority rules
    if qc == "shor_vulnerable" and conf_purpose:
        if isinstance(ret, (int, float)):
            if ret >= s.hndl_horizon_years:
                h = Rating("high", [f"data must stay confidential {ret}y >= planning horizon {s.hndl_horizon_years}y (planning assumption, not a forecast)"])
            elif ret >= s.hndl_horizon_years / 2:
                h = Rating("medium", [f"confidentiality lifetime {ret}y is within half of the planning horizon"])
            else:
                h = Rating("low", [f"confidentiality lifetime {ret}y is short relative to the planning horizon"])
        elif sens in SENSITIVITY_HIGH_CLASSES:
            h = Rating("high", [f"data sensitivity {sens} (top class)" if sens in SENSITIVITY_TOP_CLASSES else f"data sensitivity {sens}; retention not specified"])
        else:
            h = Rating("unknown", ["data confidentiality lifetime not provided; unknown retention or sensitivity never implies medium or high HNDL risk - record retention_years/sensitivity via context rules to refine this priority (needs context)"])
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
        if f.algorithm == "CERT-DEFAULT-FAKE":
            return Rating("classical_fix_required", ["the endpoint presents a default placeholder certificate; its identity cannot be authenticated"])
        if f.algorithm == "CERT-HOSTNAME-MISMATCH":
            return Rating("classical_fix_required", ["the presented certificate does not cover the requested hostname"])
        if f.algorithm in ("CERT-EXPIRED", "CERT-NOT-YET-VALID", "CERT-EXPIRING-SOON"):
            return Rating("classical_fix_required", ["the certificate's validity window is broken or ending: renew before it blocks the service"])
        if f.algorithm == "CERT-UNTRUSTED-CHAIN":
            return Rating("classical_fix_required", ["the presented chain does not validate: every verifying client rejects the handshake"])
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

# P0-P4 = Critical/High/Medium/Low/Info. The single source of truth for severity: docs/RISK_METHODOLOGY.md
# and the report appendix are GENERATED from this table (tests enforce they stay in sync).
SEVERITY_LABELS = {"P0": "Critical", "P1": "High", "P2": "Medium", "P3": "Low", "P4": "Info"}

# Each rule states its (external, internal) tier. "external_only": True means the condition itself
# requires external reachability (the internal tier is never applied). EVERY finding ends up with
# exactly one rule from this table (out["rule"]): the quantum rules and the fallback rules are
# evaluated by the Rule C / Rule D / fallback logic below rather than by a predicate, but their
# tiers come from THIS table so the documentation can never drift from the engine.
SEVERITY_RULES = [
    {"id": "expired-certificate", "label": "Expired certificate",
     "condition": "the certificate's validity window ended before the scan date", "tiers": ("P0", "P1")},
    {"id": "not-yet-valid-certificate", "label": "Certificate not yet valid",
     "condition": "the certificate's validity window starts after the scan date", "tiers": ("P0", "P1")},
    {"id": "null-anon-export-cipher", "label": "NULL / anonymous / EXPORT cipher suite accepted",
     "condition": "the server accepts a suite with no encryption (NULL), no authentication (anonymous DH), "
                  "or deliberately weakened EXPORT-grade cryptography", "tiers": ("P0", "P1")},
    {"id": "sslv2-sslv3", "label": "SSLv2 / SSLv3 accepted",
     "condition": "the server accepts a cryptographically broken protocol version", "tiers": ("P0", "P1")},
    {"id": "hostname-mismatch", "label": "Hostname mismatch",
     "condition": "the presented certificate does not cover the scanned hostname", "tiers": ("P1", "P1")},
    {"id": "self-signed-placeholder", "label": "Placeholder / self-signed certificate",
     "condition": "a self-signed non-CA (default/placeholder) certificate is served", "tiers": ("P1", "P1")},
    {"id": "untrusted-chain", "label": "Untrusted or incomplete chain",
     "condition": "the presented chain failed certificate verification for a reason the leaf certificate does "
                  "not already explain (unknown issuer, incomplete chain); the verify_error is recorded as evidence",
     "tiers": ("P1", "P1")},
    {"id": "expires-14-days", "label": "Expires within 14 days",
     "condition": "the certificate's remaining validity is 14 days or less", "tiers": ("P1", "P1")},
    {"id": "weak-classical-key", "label": "Classical key below minimum strength",
     "condition": "RSA < 2048 bits, finite-field DH < 2048 bits, EC curve < 224 bits, DSA < 2048 bits, "
                  "or a symmetric key below 128 bits", "tiers": ("P1", "P1")},
    {"id": "sha1-md5-certificate-signature", "label": "SHA-1 / MD5 certificate signature",
     "condition": "a leaf or intermediate certificate is signed with SHA-1 or MD5 "
                  "(a trust anchor's self-signature is hygiene only, not this rule)", "tiers": ("P1", "P1")},
    {"id": "rc4-3des", "label": "RC4, DES or 3DES accepted",
     "condition": "the server accepts a broken (RC4, DES) or deprecated (3DES) bulk cipher", "tiers": ("P1", "P1")},
    {"id": "hmac-md5", "label": "HMAC-MD5",
     "condition": "HMAC-MD5 is used as a record/connection MAC: MD5 is broken and HMAC-MD5 must not be used",
     "tiers": ("P1", "P1")},
    {"id": "tls10-tls11", "label": "TLS 1.0 / TLS 1.1 enabled",
     "condition": "the server accepts a deprecated protocol version (RFC 8996)", "tiers": ("P2", "P2")},
    {"id": "expires-30-days", "label": "Expires within 30 days",
     "condition": "the certificate's remaining validity is 15-30 days", "tiers": ("P2", "P2")},
    {"id": "static-rsa-key-transport", "label": "Static RSA key transport",
     "condition": "cipher suites without forward secrecy (static RSA key transport) are accepted", "tiers": ("P2", "P2")},
    {"id": "no-hybrid-external", "label": "No hybrid key exchange on an external endpoint",
     "condition": "an externally reachable endpoint negotiates classical key establishment only "
                  "(no hybrid/PQ group observed on that endpoint)", "tiers": ("P2", "P2"), "external_only": True},
    {"id": "hndl-high-key-establishment", "label": "HNDL-high quantum-vulnerable key establishment",
     "condition": "quantum-vulnerable key establishment protecting data with a long confidentiality requirement "
                  "(Rule C: P1 external, P2 internal; P1 internal only with top-class data sensitivity)",
     "tiers": ("P1", "P2")},
    {"id": "hndl-medium-key-establishment", "label": "HNDL-medium quantum-vulnerable key establishment",
     "condition": "quantum-vulnerable key establishment with an evidence-backed medium confidentiality lifetime "
                  "(Rule C: P2 external, P3 internal)", "tiers": ("P2", "P3")},
    {"id": "hndl-low-key-establishment", "label": "Short confidentiality lifetime",
     "condition": "quantum-vulnerable key establishment with an evidence-backed SHORT confidentiality lifetime "
                  "(Rule C: P3)", "tiers": ("P3", "P3")},
    {"id": "hndl-unknown-key-establishment", "label": "Unknown confidentiality lifetime (observation)",
     "condition": "quantum-vulnerable key establishment whose confidentiality lifetime is UNKNOWN: an informational "
                  "observation carrying the needs-context flag (record retention/sensitivity to rank it), not a "
                  "ranked finding - the negotiated classical curve itself is not a defect", "tiers": ("P4", "P4")},
    {"id": "long-lived-quantum-signature", "label": "Long-lived quantum-vulnerable signature / trust anchor",
     "condition": "a Shor-vulnerable signature/trust anchor that is long-lived, reaches past the policy profile's "
                  "deprecation date, and has CONFIRMED active trust (Rule D)", "tiers": ("P2", "P2")},
    {"id": "cbc-suites", "label": "CBC-mode cipher suites",
     "condition": "MAC-then-encrypt CBC suites are accepted (padding-oracle class attacks); prefer AEAD suites",
     "tiers": ("P3", "P3")},
    {"id": "hmac-sha1", "label": "HMAC-SHA-1",
     "condition": "HMAC-SHA-1 is used as a record/connection MAC", "tiers": ("P3", "P3")},
    {"id": "quantum-signature-no-urgent-driver", "label": "Quantum-vulnerable signature, no urgent driver",
     "condition": "a Shor-vulnerable signature/trust component that does not meet the long-lived + "
                  "horizon-reaching + confirmed-trust criteria (Rule D)", "tiers": ("P3", "P3")},
    {"id": "other-classical-weakness", "label": "Other classical weakness (high/critical)",
     "condition": "any other classical high/critical weakness not covered by a specific rule above "
                  "(fallback: the reason text states the weakness)", "tiers": ("P1", "P1")},
    {"id": "minor-classical-weakness", "label": "Minor classical weakness (medium/low)",
     "condition": "any other classical medium/low weakness not covered by a specific rule above "
                  "(fallback: the reason text states the weakness)", "tiers": ("P3", "P3")},
    {"id": "unresolved-algorithm", "label": "Unresolved algorithm",
     "condition": "the algorithm could not be classified: analyst triage required", "tiers": ("P3", "P3")},
    {"id": "component-without-pqc-offering", "label": "Component without PQC offering",
     "condition": "a library/component whose version has no known PQC offering", "tiers": ("P3", "P3")},
    {"id": "component-capability-unknown", "label": "Component PQC capability unknown",
     "condition": "the component's PQC capability could not be determined", "tiers": ("P4", "P4")},
    {"id": "pqc-non-nist-standard", "label": "PQC in use, not a NIST final standard",
     "condition": "a post-quantum/hybrid algorithm is in use but is not a NIST final standard", "tiers": ("P3", "P3")},
    {"id": "positive-observation", "label": "Positive observation",
     "condition": "PQ/hybrid observed in use or a strong primitive: the expected, good outcome, recorded as "
                  "proof of what was checked - never a statement that the asset is secure overall",
     "tiers": ("P4", "P4")},
    {"id": "informational-observation", "label": "Informational observation",
     "condition": "no actionable risk dimension identified (this is not a statement of PQC safety)",
     "tiers": ("P4", "P4")},
]

SEVERITY_RULES_BY_ID = {r["id"]: r for r in SEVERITY_RULES}
RULE_ORDER = {r["id"]: i for i, r in enumerate(SEVERITY_RULES)}   # report ordering: severity, then rule order
_QUANTUM_RULES = {"no-hybrid-external", "hndl-high-key-establishment", "hndl-medium-key-establishment",
                  "hndl-low-key-establishment", "hndl-unknown-key-establishment", "long-lived-quantum-signature",
                  "quantum-signature-no-urgent-driver", "unresolved-algorithm",
                  "component-without-pqc-offering", "component-capability-unknown",
                  "pqc-non-nist-standard", "positive-observation"}


def severity_rules_markdown() -> str:
    """The rules section used verbatim in docs/RISK_METHODOLOGY.md and checked by tests, so the
    documented rules can never drift from the code's table."""
    rows = ["| Rule | Condition | External | Internal |", "|---|---|---|---|"]
    for r in SEVERITY_RULES:
        int_tier = "—" if r.get("external_only") else r["tiers"][1]
        rows.append(f"| **{r['label']}** (`{r['id']}`) | {r['condition']} | {r['tiers'][0]} | {int_tier} |")
    rows.append("")
    rows.append("Heuristic evidence caps a finding at P3 (a heuristic may be a false positive). Business "
                "criticality is a displayed dimension and does not modify the tier. Every finding carries "
                "exactly one rule from this table; reports order findings by severity, then by this "
                "table's rule order, then by affected-endpoint count.")
    return "\n".join(rows)


# ------------------------------------------------------------------ rule predicates (structured fields only)

def _r_expired(f: Finding):
    return f.algorithm == "CERT-EXPIRED", "the certificate's validity window ended before the scan date"


def _r_not_yet_valid(f: Finding):
    return f.algorithm == "CERT-NOT-YET-VALID", "the certificate's validity window starts after the scan date"


def _r_weak_suite(f: Finding):
    cls = f.attrs.get("weak_suite_class")
    if cls in ("null", "anon", "export"):
        return True, {"null": "a NULL cipher suite is accepted: the connection has no confidentiality",
                      "anon": "an anonymous (unauthenticated) suite is accepted: the handshake can be man-in-the-middled",
                      "export": "an EXPORT-grade suite is accepted: deliberately weakened cryptography"}[cls]
    return f.algorithm == "NULL-CIPHER", "a NULL cipher suite is accepted: the connection has no confidentiality"


def _r_sslv23(f: Finding):
    if f.attrs.get("protocol_version") in ("SSLv2", "SSLv3") or f.algorithm in ("SSLv2", "SSLv3"):
        return True, "the server accepts a cryptographically broken protocol version"
    return False, ""


def _r_hostname_mismatch(f: Finding):
    return f.algorithm == "CERT-HOSTNAME-MISMATCH", "the presented certificate does not cover the scanned hostname"


def _r_placeholder(f: Finding):
    return f.algorithm == "CERT-DEFAULT-FAKE", "a self-signed non-CA (default/placeholder) certificate is served"


def _r_untrusted_chain(f: Finding):
    return f.algorithm == "CERT-UNTRUSTED-CHAIN", "the presented chain failed certificate verification"


def _r_expires_14(f: Finding):
    days = f.attrs.get("days_remaining")
    if f.algorithm == "CERT-EXPIRING-SOON" and isinstance(days, int) and 0 <= days <= 14:
        return True, f"the certificate expires in {days} day(s)"
    return False, ""


def _r_expires_30(f: Finding):
    days = f.attrs.get("days_remaining")
    if f.algorithm == "CERT-EXPIRING-SOON" and isinstance(days, int) and 14 < days <= 30:
        return True, f"the certificate expires in {days} day(s)"
    return False, ""


def weak_classical_key(f: Finding) -> tuple[bool, str]:
    """A classical key below today's minimum strength. Shared by the severity rule and the
    recommendation builder so the two can never disagree."""
    bits = f.params.get("key_bits")
    if f.algorithm == "RSA" and isinstance(bits, int) and bits < 2048:
        return True, f"RSA-{bits} is below the 2048-bit minimum"
    if f.algorithm == "DH" and isinstance(bits, int) and bits < 2048:
        return True, f"finite-field DH {bits} bits is below the 2048-bit minimum"
    if f.algorithm in ("ECDSA", "ECDH", "EC-KEYTYPE") and isinstance(bits, int) and bits < 224:
        return True, f"EC curve strength {bits} bits is below 224"
    if f.algorithm == "DSA" and isinstance(bits, int) and bits < 2048:
        return True, f"DSA {bits} bits is below the 2048-bit minimum"
    if f.algorithm == "AES" and isinstance(bits, int) and bits < 128:
        return True, "AES key below 128 bits"
    return False, ""


def _r_sha1_md5_cert_sig(f: Finding):
    if f.category not in ("certificate", "trust_store") or "signature" not in f.purpose.split("|"):
        return False, ""
    h = f.params.get("hash")
    if h not in ("SHA-1", "MD5", "MD2", "MD4"):
        return False, ""
    tags = set(f.attrs.get("trust_tags") or [])
    if "root_ca" in tags and f.attrs.get("self_signed"):
        return False, ""   # a trust anchor's self-signature is not path-validated: hygiene, not this rule
    return True, f"the certificate signature uses {h} (leaf/intermediate certificates are path-validated)"


def _r_rc4_3des(f: Finding):
    if f.algorithm in ("RC4", "3DES", "DES"):
        return True, f"{f.algorithm} is a broken or deprecated bulk cipher accepted/offered by the server"
    return False, ""


def _r_tls10_11(f: Finding):
    if f.attrs.get("protocol_version") in ("TLSv1.0", "TLSv1.1"):
        return True, f"{f.attrs['protocol_version']} is deprecated (RFC 8996)"
    return False, ""


def _r_static_rsa(f: Finding):
    if f.attrs.get("static_rsa_key_transport"):
        return True, "static RSA key transport: no forward secrecy; recorded sessions are exposed if the key ever leaks"
    return False, ""


def _r_no_hybrid_external(f: Finding):
    if f.exposure.level != "external" or f.pqc_state != "classical_public_key":
        return False, ""
    if "key_establishment" not in f.purpose.split("|"):
        return False, ""
    if f.attrs.get("endpoint_hybrid_observed") is not False:
        return False, ""   # only findings that carry the structured observation
    if f.usage_state not in ("observed_in_use", "configured"):
        return False, ""
    return True, "no hybrid/PQ key exchange observed on this externally reachable endpoint; the negotiated key establishment is quantum-vulnerable (HNDL)"


def _r_cbc(f: Finding):
    if f.category == "symmetric" and f.params.get("mode") == "CBC":
        return True, "CBC-mode cipher suites: MAC-then-encrypt is vulnerable to padding-oracle class attacks; prefer AEAD suites"
    return False, ""


def _r_hmac_sha1(f: Finding):
    if (f.algorithm == "HMAC" and f.params.get("hash") == "SHA-1") or (f.algorithm == "SHA-1" and f.attrs.get("hmac")):
        return True, "HMAC-SHA-1 used as a record/connection MAC (not a collision use)"
    return False, ""


def _r_hmac_md5(f: Finding):
    if (f.algorithm == "HMAC" and f.params.get("hash") == "MD5") or (f.algorithm == "MD5" and f.attrs.get("hmac")):
        return True, "HMAC-MD5 used as a record/connection MAC: MD5 is broken and HMAC-MD5 must not be used"
    return False, ""


_RULE_MATCHES = {
    "expired-certificate": _r_expired,
    "not-yet-valid-certificate": _r_not_yet_valid,
    "null-anon-export-cipher": _r_weak_suite,
    "sslv2-sslv3": _r_sslv23,
    "hostname-mismatch": _r_hostname_mismatch,
    "self-signed-placeholder": _r_placeholder,
    "untrusted-chain": _r_untrusted_chain,
    "expires-14-days": _r_expires_14,
    "expires-30-days": _r_expires_30,
    "weak-classical-key": weak_classical_key,
    "sha1-md5-certificate-signature": _r_sha1_md5_cert_sig,
    "rc4-3des": _r_rc4_3des,
    "tls10-tls11": _r_tls10_11,
    "static-rsa-key-transport": _r_static_rsa,
    "no-hybrid-external": _r_no_hybrid_external,
    "cbc-suites": _r_cbc,
    "hmac-sha1": _r_hmac_sha1,
    "hmac-md5": _r_hmac_md5,
}


def _priority(f: Finding) -> dict:
    """Rule-driven severity (SEVERITY_RULES is the single documented table) combined with the
    quantum track (Rule C / Rule D / components / unresolved), whose behaviour is unchanged.
    The final tier is the most urgent matched rule; the winning candidate's track decides the
    remediation track and its rule id is recorded (out["rule"]) so reports can order findings by
    severity, then by the table's rule order. Business criticality is a displayed dimension and
    does NOT modify the tier; heuristic evidence caps a finding at P3 (a heuristic may be a false
    positive). Every outcome carries a rule from the table."""
    ext = f.exposure.level == "external"
    cand: list[tuple[str, str, list[str], str]] = []   # (tier, track, reasons, rule_id)

    # --- condition rules (the documented table) ------------------------------------------------
    for rule in SEVERITY_RULES:
        pred = _RULE_MATCHES.get(rule["id"])
        if pred is None:
            continue          # quantum / fallback rules are produced by the branches below
        ok, why = pred(f)
        if ok:
            track = "quantum_migration" if rule["id"] in _QUANTUM_RULES else "classical_hygiene"
            cand.append((rule["tiers"][0 if ext else 1], track, [why], rule["id"]))

    # --- quantum track (Rule C / Rule D / components / unresolved) ------------------------------
    qtier = None
    qrule = ""
    qreasons: list[str] = []
    quantum_unconfirmed = False   # True when the quantum risk is NOT confirmed (weak evidence, unverified
                                  # trust, or unknown HNDL): such findings stay at P3 pending context
    if f.pqc_state == "unknown" or f.algorithm == kb.UNKNOWN:
        qtier, qrule = "P3", "unresolved-algorithm"
        qreasons.append("unresolved algorithm: analyst triage required")
    elif f.pqc_state == "component":
        cap = f.attrs.get("pqc_capability")
        if cap == "not_capable":
            qtier, qrule = "P3", "component-without-pqc-offering"
            qreasons.append("component without PQC offering")
        elif cap == "unknown":
            qtier, qrule = "P4", "component-capability-unknown"
    elif f.quantum_class == "shor_vulnerable":
        purposes = f.purpose.split("|")
        conf = any(p in ("key_establishment", "encryption") for p in purposes) and "signature" not in purposes
        if conf:
            # Rule C: HNDL and unknown retention. HNDL is collection happening TODAY and therefore a
            # near-term risk; a future quantum forgery alone never justifies P1. Unknown retention or
            # sensitivity never implies medium or high HNDL risk.
            hl = f.hndl.level
            if hl in ("high", "critical"):
                qrule = "hndl-high-key-establishment"
                if ext:
                    qtier = "P1"
                    qreasons.append("quantum-vulnerable key establishment/encryption with long confidentiality requirement (HNDL high) on an externally exposed asset; the data is collectable today")
                elif str(f.attrs.get("sensitivity", "")) in SENSITIVITY_TOP_CLASSES:
                    qtier = "P1"
                    qreasons.append("quantum-vulnerable key establishment/encryption with long confidentiality requirement (HNDL high) and top-class data sensitivity ("
                                     + str(f.attrs.get("sensitivity")) + " - a separate field from asset business criticality)")
                else:
                    qtier = "P2"
                    qreasons.append("internal quantum-vulnerable key establishment with long confidentiality requirement (HNDL high); P1 requires top-class data sensitivity (secret or critical)")
            elif hl == "medium":
                qrule = "hndl-medium-key-establishment"
                if ext:
                    qtier = "P2"
                    qreasons.append("quantum-vulnerable key establishment on an externally exposed asset; confidentiality lifetime medium (evidence-backed)")
                else:
                    qtier = "P3"
                    qreasons.append("internal quantum-vulnerable key establishment; confidentiality lifetime medium (evidence-backed)")
            elif hl == "low":
                qrule = "hndl-low-key-establishment"
                qtier = "P3"
                qreasons.append("short confidentiality lifetime")
            else:
                # unknown (or none without context): an informational OBSERVATION, not a ranked
                # finding - the negotiated classical curve itself is not a defect. It carries the
                # needs-context flag so recording retention/sensitivity can rank it later.
                qrule = "hndl-unknown-key-establishment"
                qtier = "P4"
                quantum_unconfirmed = True
                qreasons.append("classical key establishment observed (quantum-vulnerable; confidentiality lifetime unknown) - "
                                "record the data's retention period and sensitivity to rank its harvest-now-decrypt-later priority (needs context)")
        else:
            # Rule D: quantum risk level was set by _signature_trust (high only for long-lived,
            # horizon-reaching, CONFIRMED-trust components; everything else stays medium -> P3)
            if f.quantum_risk.level == "high":
                qrule = "long-lived-quantum-signature"
                qtier = "P2"
                qreasons.append("long-lived quantum-vulnerable signature/trust anchor: " + "; ".join(f.quantum_risk.reasons[1:]))
            else:
                qrule = "quantum-signature-no-urgent-driver"
                qtier = "P3"
                quantum_unconfirmed = True   # trust/long-lived test not met
                extra = "; ".join(f.quantum_risk.reasons[1:])
                qreasons.append((extra + "; plan with the PKI roadmap") if extra else "quantum-vulnerable signature/authentication; plan with the PKI roadmap")
        if f.migration_readiness.level.startswith("classical_blocked"):
            # difficulty is recorded in the reasons, never used to hide a finding
            qreasons.append("migration blocked by " + f.migration_readiness.level.replace("classical_blocked_", ""))
    elif f.pqc_state in ("pqc", "hybrid"):
        if (kb.get(f.algorithm) or {}).get("std_status") in ("experimental", "non_nist", "unknown"):
            # structured check (KB standardisation status), never a readiness-level suffix match.
            # IETF hybrid DRAFTS (X25519MLKEM768 & co: FIPS 203 components) are the recommended
            # deployment and stay positive observations - only pre-standard/non-NIST algorithms are P3.
            qrule = "pqc-non-nist-standard"
            qtier = "P3"
            qreasons.append("PQC in use but algorithm is not a NIST final standard")
        else:
            qrule = "positive-observation"
            qtier = "P4"
            # a positive observation still needs an explanation: never an empty "why"
            kind = "a hybrid key exchange that combines classical and post-quantum cryptography" if f.pqc_state == "hybrid" else "a post-quantum algorithm"
            if "key_establishment" in f.purpose.split("|"):
                qreasons.append(f"Our handshake with this service negotiated {f.algorithm}, {kind}. "
                               "This is the expected, good outcome; it is recorded here as proof of what was checked, not as a problem.")
            else:
                qreasons.append(f"This service uses {f.algorithm}, {kind}. "
                               "This is the expected, good outcome; it is recorded here as proof of what was checked, not as a problem.")
        if f.usage_state != "observed_in_use":
            qreasons.append("PQC presence not confirmed as negotiated/used")
    if qtier:
        cand.append((qtier, "quantum_migration", qreasons, qrule))

    # --- fallbacks when no rule matched (their tiers come from the same table) --------------------
    if not cand:
        cl = f.classical_risk.level
        if cl in ("critical", "high"):
            r = SEVERITY_RULES_BY_ID["other-classical-weakness"]
            cand.append((r["tiers"][0 if ext else 1], "classical_hygiene",
                         [f"classical weakness: {'; '.join(f.classical_risk.reasons)}"], r["id"]))
        elif cl in ("medium", "low"):
            r = SEVERITY_RULES_BY_ID["minor-classical-weakness"]
            cand.append((r["tiers"][0 if ext else 1], "classical_hygiene",
                         [f"classical weakness: {'; '.join(f.classical_risk.reasons)}"], r["id"]))

    if not cand:
        r = SEVERITY_RULES_BY_ID["informational-observation"]
        reasons = ["no actionable risk dimension identified (this is not a statement of PQC safety)"]
        why = str(f.attrs.get("why") or "").strip()
        if why:
            reasons = [why] + reasons
        return {"tier": "P4", "track": "informational", "reasons": reasons, "actionability": "unknown",
                "rule": r["id"]}

    # --- evidence caps ------------------------------------------------------------------------------
    # A heuristic may be a false positive: it caps ANY finding at P3. The quantum track keeps its
    # stricter cap (heuristic/declared/inferred cap urgent quantum tiers at P3 until verified).
    if f.evidence_quality == "heuristic":
        cand = [(("P3", tr, rs + [f"heuristic evidence: capped at P3 (a heuristic may be a false positive)"], rid))
                if TIERS.index(t) < TIERS.index("P3") else (t, tr, rs, rid) for t, tr, rs, rid in cand]
    if qtier and f.evidence_quality in ("heuristic", "declared", "inferred") and TIERS.index(qtier) < TIERS.index("P3"):
        cand = [(("P3", tr, rs + [f"quantum evidence '{f.evidence_quality}' (algorithm observed, role/trust-path unverified): capped at P3 until verified"], rid))
                if tr == "quantum_migration" else (t, tr, rs, rid) for t, tr, rs, rid in cand]
        quantum_unconfirmed = True

    # --- choose the most urgent candidate (severity first; ties keep the table's rule order) --------
    tier, track, reasons, rule_id = min(cand, key=lambda x: (TIERS.index(x[0]), RULE_ORDER.get(x[3], 999)))
    if track == "classical_hygiene" and ext:
        reasons = reasons + ["externally exposed"]
    out = {"tier": tier, "track": track, "reasons": reasons, "rule": rule_id,
           "actionability": _actionability(f, f.attrs.get("remediation_owner") or _remediation_owner(f), track)}
    if track == "quantum_migration" and f.hndl.level == "unknown" and f.quantum_class == "shor_vulnerable" \
            and any(p in ("key_establishment", "encryption") for p in f.purpose.split("|")) and "signature" not in f.purpose.split("|"):
        out["needs_context"] = True
    return out


# --- recommendations -----------------------------------------------------------------------------

# Concrete, per-weakness fix steps with a verification command that must FAIL once the fix is in
# place. `<endpoint>` is a placeholder the reader fills with the affected host:port - the command
# itself is the standard openssl s_client probe. No generic "fix this weakness" text exists.
_PROTO_VERIFY = {
    "SSLv2": "-ssl2", "SSLv3": "-ssl3", "TLSv1.0": "-tls1", "TLSv1.1": "-tls1_1",
}


def _concrete_classical_fix(f: Finding) -> dict | None:
    """One concrete remediation per weakness type (never a generic 'fix this'), each with a
    verification command that must fail after the change. Internal rule/KB ids NEVER appear in
    the text: pseudo-findings (which have a KB label) use their KB migration text as the
    instruction, and the dedicated CERT-* recommendations live in recommend() itself."""
    algo, p, a = f.algorithm, f.params, f.attrs
    if algo.startswith("CERT-"):
        return None          # expired/not-yet-valid/expiring/untrusted/mismatch/placeholder have
                              # their own dedicated, concrete recommendations in recommend()
    pv = a.get("protocol_version") or algo
    if pv in _PROTO_VERIFY:
        return dict(action=f"Disable {pv} in the server or CDN TLS settings; set the minimum supported version to TLS 1.2",
                    target="TLS 1.2 minimum (prefer TLS 1.3)",
                    dependencies=["TLS terminator or CDN configuration", "client compatibility review"],
                    compatibility=["legacy clients may stop connecting; inventory them first"],
                    verification=[f"`openssl s_client -connect <endpoint> {_PROTO_VERIFY[pv]}` must FAIL after the change; re-scan to confirm"],
                    track="classical_hygiene")
    if algo == "RC4":
        return dict(action="Disable all RC4 cipher suites (RFC 7465 prohibits RC4 in TLS)",
                    target="AEAD suites only (AES-GCM, ChaCha20-Poly1305)",
                    dependencies=["TLS terminator configuration"],
                    compatibility=["legacy clients without AEAD support fall back or fail; inventory them first"],
                    verification=["`openssl s_client -connect <endpoint> -cipher RC4` must FAIL after the change; re-scan to confirm"],
                    track="classical_hygiene")
    if algo in ("3DES", "DES"):
        return dict(action=f"Disable {algo} cipher suites (64/56-bit block and key sizes are deprecated)",
                    target="AEAD suites only (AES-GCM, ChaCha20-Poly1305)",
                    dependencies=["TLS terminator configuration"],
                    compatibility=["legacy clients without AEAD support fall back or fail; inventory them first"],
                    verification=[f"`openssl s_client -connect <endpoint> -cipher {'3DES' if algo == '3DES' else 'DES'}` must FAIL after the change; re-scan to confirm"],
                    track="classical_hygiene")
    if algo == "NULL-CIPHER" or a.get("weak_suite_class") == "null":
        return dict(action="Never accept NULL cipher suites: enable authenticated encryption on the terminator",
                    target="AEAD suites only (AES-GCM, ChaCha20-Poly1305)",
                    dependencies=["TLS terminator configuration"],
                    compatibility=["traffic is currently unencrypted; fixing this changes the security posture immediately"],
                    verification=["`openssl s_client -connect <endpoint> -cipher NULL` must FAIL after the change; re-scan to confirm"],
                    track="classical_hygiene")
    if a.get("weak_suite_class") == "anon":
        return dict(action="Never accept anonymous (unauthenticated) suites: require certificate authentication",
                    target="ECDHE suites with certificate authentication only",
                    dependencies=["TLS terminator configuration", "a server certificate"],
                    compatibility=["clients currently connect without any authentication (trivially intercepted)"],
                    verification=["re-scan: no DH_anon suite can be negotiated"],
                    track="classical_hygiene")
    if a.get("weak_suite_class") == "export":
        return dict(action="Never accept EXPORT-grade suites: disable them on the terminator",
                    target="AEAD suites only (AES-GCM, ChaCha20-Poly1305)",
                    dependencies=["TLS terminator configuration"],
                    compatibility=["none: EXPORT suites are deliberately weakened cryptography"],
                    verification=["re-scan: no EXPORT suite can be negotiated"],
                    track="classical_hygiene")
    if (algo == "HMAC" and p.get("hash") == "MD5") or (algo == "MD5" and a.get("hmac")):
        return dict(action="Disable cipher suites that use an MD5 MAC (e.g. TLS_RSA_WITH_NULL_MD5); use HMAC-SHA-256 or AEAD",
                    target="HMAC-SHA-256 or AEAD",
                    dependencies=["TLS/SSH terminator configuration"],
                    compatibility=["drop-in for most protocol stacks"],
                    verification=["`openssl s_client -connect <endpoint> -cipher MD5` must FAIL after the change; re-scan to confirm"],
                    track="classical_hygiene")
    if (algo == "HMAC" and p.get("hash") == "SHA-1") or (algo == "SHA-1" and a.get("hmac")):
        return dict(action="Disable cipher suites that use an HMAC-SHA-1 MAC; use HMAC-SHA-256 or AEAD",
                    target="HMAC-SHA-256 or AEAD",
                    dependencies=["TLS/SSH terminator configuration"],
                    compatibility=["drop-in for most protocol stacks"],
                    verification=["re-scan: no HMAC-SHA-1 advertised or negotiated"],
                    track="classical_hygiene")
    if p.get("hash") in ("SHA-1", "MD5", "MD2", "MD4") and "signature" in purposes_of(f):
        return dict(action=f"Replace the {p['hash']}-based signature with SHA-256 or stronger",
                    target="SHA-256 / SHA-384 based signatures",
                    dependencies=["signing configuration or code change"],
                    compatibility=["verify all relying parties accept the stronger hash"],
                    verification=["re-scan: no SHA-1/MD5-based signature is produced"],
                    track="classical_hygiene")
    if algo in ("MD5", "SHA-1", "MD2", "MD4") and f.category == "hash" and not a.get("hmac"):
        return dict(action=f"Replace this {algo} usage with SHA-256",
                    target="SHA-256 or stronger",
                    dependencies=["code or configuration change"],
                    compatibility=["drop-in for most uses; check signature contexts first"],
                    verification=["re-scan: the usage is gone"],
                    track="classical_hygiene")
    if f.classical_risk.level in ("high", "critical"):
        entry = kb.get(algo) or {}
        target = entry.get("migration") or "a currently recommended algorithm/parameter set"
        if entry.get("label") or target.split(" ")[0].lower().rstrip(";,") in _IMPERATIVE:
            # pseudo-findings and imperative KB migration texts ARE the instruction:
            # never wrap them in "Replace <internal-id> with ..."
            action = target.rstrip(".")
        else:
            action = f"Replace {algo} with {target}".rstrip(".")
        return dict(action=action,
                    target=target,
                    dependencies=["change window", "client compatibility review"],
                    compatibility=["legacy clients may stop connecting; inventory them first"],
                    verification=["re-run the assessment and confirm the finding is resolved (compare runs with `pqc-atlas diff`)"],
                    track="classical_hygiene")
    return None


# KB migration texts that already read as an instruction (used as the action verbatim)
_IMPERATIVE = ("use", "enable", "disable", "replace", "reissue", "renew", "move", "migrate", "serve",
               "check", "set", "prefer", "adopt", "remove", "plan", "fix", "correct", "never", "rotate", "re-encrypt")


def purposes_of(f: Finding) -> list[str]:
    return f.purpose.split("|")


def recommend(f: Finding) -> list[dict]:
    recs: list[dict] = []
    st = f.pqc_state
    algo = f.algorithm
    cat = f.category
    purposes = f.purpose.split("|")
    ver_generic = ["Re-run pqc-atlas against the asset and confirm the finding is resolved (compare runs with `pqc-atlas diff`)."]

    weak_key, weak_why = weak_classical_key(f)
    if weak_key:
        # the URGENT fix for a weak classical key is a classical reissue - not a PQC migration.
        # The PQC migration stays as the separate quantum_migration item below.
        recs.insert(0, dict(action=f"Reissue with RSA >= 2048 or ECDSA P-256 now: {weak_why}. "
                                  "This is a classical weakness, independent of quantum migration",
                            target="RSA-2048+ or ECDSA P-256 certificate/key",
                            dependencies=["certificate reissuance or key rotation procedure"],
                            compatibility=["clients must trust the reissued certificate; RSA-2048 and ECDSA P-256 are universally supported"],
                            verification=["re-scan: the presented certificate/key uses RSA >= 2048 or ECDSA P-256"],
                            track="classical_hygiene"))
    if algo not in ("CERT-HOSTNAME-MISMATCH", "CERT-DEFAULT-FAKE") and not weak_key:
        concrete = _concrete_classical_fix(f)
        if concrete:
            recs.append(concrete)
    if f.category == "symmetric" and f.params.get("mode") == "CBC":
        # CBC findings recommend disabling CBC in favour of AEAD - never "consider AES-256"
        recs.insert(0, dict(action="Disable CBC-mode cipher suites in favour of AEAD suites (AES-GCM, ChaCha20-Poly1305)",
                            target="AEAD suites only: AES-128-GCM/AES-256-GCM, ChaCha20-Poly1305",
                            dependencies=["TLS terminator or SSH server configuration"],
                            compatibility=["legacy clients without AEAD support fall back or fail; inventory them first"],
                            verification=["re-scan: no CBC suites offered or negotiated"],
                            track="classical_hygiene"))
    if f.attrs.get("static_rsa_key_transport"):
        # the real fix is classical hygiene (disable the static-RSA suites); the hybrid PQ key
        # establishment stays as the separate second action below
        recs.insert(0, dict(action="Disable cipher suites that use static RSA key transport; prefer ECDHE suites with forward secrecy",
                            target="ECDHE/DHE suites only (forward secrecy for TLS 1.2)",
                            dependencies=["TLS terminator configuration"],
                            compatibility=["clients without ECDHE support fall back or fail; inventory them first"],
                            verification=["re-scan: no static-RSA key-transport suites offered"],
                            track="classical_hygiene"))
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
            owner = f.attrs.get("remediation_owner") or _remediation_owner(f)
            if owner in ("issuing_ca", "third_party"):
                recs.append(dict(action=("Track the issuing CA's / vendor's PQC migration plan: this trust component is operated by a third party, so the remediation is their migration "
                                         "(and your vendor management), not a change you can make unilaterally"),
                                 target="Vendor roadmap; composite/PQC certificates when the CA offers them (issuance capability not verified by this tool)",
                                 dependencies=["vendor contract/support channel", "relying-party trust stores"],
                                 compatibility=["a PQ-capable key exchange does NOT make the certificate chain post-quantum"],
                                 verification=["re-scan after the CA migrates; confirm the served chain carries PQC signatures"],
                                 track="governance", actionability="no_third_party"))
            else:
                recs.append(dict(action="Plan your own PKI / signing migration (certificates, code signing, tokens)",
                                 target="ML-DSA-65/87 (FIPS 204) or SLH-DSA (FIPS 205); LMS/XMSS (SP 800-208) for firmware/code signing; hybrid/composite where relying parties require classical fallback",
                                 dependencies=["CA/PKI software and HSM firmware support", "relying-party trust stores and verifiers", "size limits (certificates, tokens, protocol records)"],
                                 compatibility=["PQ signatures/keys are much larger than RSA/ECDSA; check TLS handshake size, JWT header limits, firmware-image slots",
                                                "a PQ-capable key exchange does NOT make the certificate chain post-quantum"],
                                 verification=["issue a test PQ certificate in a non-production PKI and validate with every relying party", "verify revocation/transparency tooling copes"],
                                 track="quantum_migration", actionability="yes_replace_or_reissue"))
        if "key_establishment" in purposes or "encryption" in purposes:
            if (f.priority or {}).get("needs_context"):
                recs.append(dict(action="Record the data's retention period and sensitivity (context rules) to refine this priority: the confidentiality lifetime is unknown, so the HNDL-driven tier cannot be sharpened",
                                 target="context rule with retention_years / sensitivity for this asset", dependencies=["data-owner input"], compatibility=[],
                                 verification=["re-run the assessment; the finding's HNDL level and tier update from the context"],
                                 track="verification"))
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
    elif st in ("symmetric_primitive", "hash_primitive", "kdf_or_mac") and f.classical_risk.level == "medium":
        recs.append(dict(action="Replace with a SHA-256-based primitive at the next maintenance window (the weakness is theoretical, not urgent; not a PQC item)",
                         target="HMAC-SHA-256 / SHA-256-based construction", dependencies=["maintenance window"],
                         compatibility=["drop-in for most protocol stacks"], verification=ver_generic, track="optional_hardening"))
    elif st == "symmetric_primitive" and f.quantum_class == "grover_reduced_margin" and f.classical_risk.level not in ("high", "critical") \
            and f.params.get("mode") != "CBC":
        # CBC findings get the dedicated disable-CBC recommendation above instead
        recs.append(dict(action="Consider AES-256 for data with long confidentiality requirements (no PQC replacement needed)",
                         target="AES-256-GCM", dependencies=["key management able to issue 256-bit keys"],
                         compatibility=["re-encryption of existing data is needed to change the data key size"],
                         verification=ver_generic, track="optional_hardening"))
    elif st == "unknown":
        recs.append(dict(action="Manually identify the algorithm; scanner could not classify it",
                         target="n/a", dependencies=["code owner / vendor documentation"], compatibility=[],
                         verification=["add alias to the knowledge base or resolve dynamic value"], track="verification"))
    if algo == "CERT-HOSTNAME-MISMATCH":
        recs.append(dict(action=("Check DNS/CDN configuration and confirm the target is in scope: the presented certificate does not cover "
                                 "the scanned hostname (the evidence lists the names that were presented); a name-verifying client rejects this handshake"),
                         target="Correct DNS record / CDN SNI configuration / scope definition",
                         dependencies=["DNS or CDN administration access", "scope review with the asset owner"],
                         compatibility=["if the target is genuinely out of scope, remove it from the scan instead"],
                         verification=["re-scan: the presented certificate must cover the scanned hostname"],
                         track="classical_hygiene"))
    if algo == "CERT-DEFAULT-FAKE":
        recs.append(dict(action="Serve a proper TLS certificate or secret for this host, or remove the DNS record if the host is unused: a self-signed or default placeholder certificate is being presented",
                         target="A certificate for this hostname from your CA (or the correct ingress TLS secret)",
                         dependencies=["certificate issuance or the correct Kubernetes secret", "ingress/load-balancer configuration"],
                         compatibility=["clients currently see certificate errors; replacing the certificate changes nothing for them"],
                         verification=["re-scan: the endpoint presents a certificate that covers its hostname and chains to a trusted CA"],
                         track="classical_hygiene"))
    if algo == "CERT-EXPIRED":
        recs.append(dict(action="Renew the certificate now: it expired, so every verifying client rejects the handshake",
                         target="A renewed certificate for this hostname from your CA",
                         dependencies=["certificate renewal procedure"],
                         compatibility=["clients already see errors; renewal restores service"],
                         verification=["re-scan: the certificate's validity window covers the scan date"],
                         track="classical_hygiene"))
    if algo == "CERT-NOT-YET-VALID":
        recs.append(dict(action="Check the issuing host's clock and reissue with correct validity dates: the certificate is not valid yet, so every verifying client rejects the handshake",
                         target="A certificate whose validity window covers the current date",
                         dependencies=["NTP/clock check on the issuing host", "certificate reissuance"],
                         compatibility=["clients see errors until the start date; this is usually a rollover or clock-skew mistake"],
                         verification=["re-scan: the certificate's validity window covers the scan date"],
                         track="classical_hygiene"))
    if algo == "CERT-EXPIRING-SOON":
        recs.append(dict(action="Renew the certificate before it expires, and automate renewal (the recorded expiry date is in the finding evidence)",
                         target="A renewed certificate for this hostname from your CA",
                         dependencies=["certificate renewal procedure", "automated renewal (ACME or a scheduled manual process)"],
                         compatibility=["renew early to avoid an outage window"],
                         verification=["re-scan: the certificate's remaining validity is back above 30 days"],
                         track="classical_hygiene"))
    if algo == "CERT-UNTRUSTED-CHAIN":
        recs.append(dict(action="Serve the complete chain from a CA that relying parties trust: the presented chain failed verification (the recorded verify_error states the exact reason)",
                         target="The full certificate chain (leaf + intermediates) from a trusted CA",
                         dependencies=["the correct intermediate certificates on the endpoint", "the CA's issuance state"],
                         compatibility=["some clients trust a partial chain via cached intermediates - never rely on that"],
                         verification=["re-scan: the chain validates against the trust store (no verify_error)"],
                         track="classical_hygiene"))
    if not recs and f.pqc_state in ("symmetric_primitive", "hash_primitive", "kdf_or_mac", "protocol_version") and f.classical_risk.level == "none":
        recs.append(dict(action="No action needed: this is a positive observation, recorded as proof of what was checked - not a statement that the asset is secure overall",
                         target="n/a (positive observation)", dependencies=[], compatibility=[], verification=["re-run the assessment to confirm it still holds"], track="informational"))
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
