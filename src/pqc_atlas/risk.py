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
    yes_config_change        - enable/upgrade a hybrid group or library on this server (config or library upgrade)
    yes_replace_or_reissue    - own PKI, own code signing, own firmware, own SSH host keys: reissue/replace
    no_third_party           - public CA chain or vendor-managed service: track the owner's migration plan
    none_yet_no_deployable_standard - only when a deployable alternative provably does not exist
                              (never auto-assigned: the tool cannot prove a negative; manual/context use only)
    unknown                  - not determined. No claim is made about whether public CAs can issue
                              post-quantum certificates (not verified from a primary source)."""
    if f.quantum_class != "shor_vulnerable":
        # a CLASSICAL weakness (deprecated protocol, broken cipher) is fixed by a configuration change
        # on that server - it is actionable even though it is not a PQC-migration item
        if track == "classical_hygiene" and f.classical_risk.level in ("high", "critical"):
            return "yes_config_change"
        return "unknown"
    purposes = f.purpose.split("|")
    if any(p in ("key_establishment", "encryption") for p in purposes):
        rl = f.migration_readiness.level
        if rl in ("classical_upgradable", "classical_requires_stack_upgrade", "classical_blocked_code_change"):
            return "yes_config_change"
        if rl == "classical_blocked_vendor":
            return "no_third_party"
        return "unknown"
    if "signature" in purposes:
        if owner in ("issuing_ca", "third_party"):
            return "no_third_party"
        tags = set(f.attrs.get("trust_tags") or [])
        if tags & {"code_signing", "firmware_signing", "secure_boot", "device_identity"} or tags & {"root_ca", "intermediate_ca"}:
            return "yes_replace_or_reissue"
        return "unknown"       # e.g. a leaf certificate: reissue depends on the CA's PQC offering (unknown)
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
    qreasons: list[str] = []
    quantum_unconfirmed = False   # True when the quantum risk is NOT confirmed (weak evidence, unverified trust,
                                  # or unknown HNDL): business criticality must not lift such a finding to P2
    if f.pqc_state == "unknown" or f.algorithm == kb.UNKNOWN:
        qtier = "P3"
        qreasons.append("unresolved algorithm: analyst triage required")
    elif f.pqc_state == "component":
        cap = f.attrs.get("pqc_capability")
        if cap == "not_capable":
            qtier = "P3"
            qreasons.append("component without PQC offering")
        elif cap == "unknown":
            qtier = "P4"
    elif f.quantum_class == "shor_vulnerable":
        purposes = f.purpose.split("|")
        conf = any(p in ("key_establishment", "encryption") for p in purposes) and "signature" not in purposes
        if conf:
            # Rule C: HNDL and unknown retention. HNDL is collection happening TODAY and therefore a
            # near-term risk; a future quantum forgery alone never justifies P1. Unknown retention or
            # sensitivity never implies medium or high HNDL risk.
            hl = f.hndl.level
            if hl in ("high", "critical"):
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
            elif hl == "medium" and ext:
                qtier = "P2"
                qreasons.append("quantum-vulnerable key establishment on an externally exposed asset; confidentiality lifetime medium (evidence-backed)")
            elif hl == "medium":
                qtier = "P3"
                qreasons.append("internal quantum-vulnerable key establishment; confidentiality lifetime medium (evidence-backed)")
            elif hl == "low":
                qtier = "P3"
                qreasons.append("short confidentiality lifetime")
            else:
                # unknown (or none without context): never P2 by default - flagged for context instead
                qtier = "P3"
                quantum_unconfirmed = True
                qreasons.append("quantum-vulnerable key establishment; confidentiality lifetime unknown - record the data's retention period and sensitivity to refine this priority (needs context)")
        else:
            # Rule D: quantum risk level was set by _signature_trust (high only for long-lived,
            # horizon-reaching, CONFIRMED-trust components; everything else stays medium -> P3)
            if f.quantum_risk.level == "high":
                qtier = "P2"
                qreasons.append("long-lived quantum-vulnerable signature/trust anchor: " + "; ".join(f.quantum_risk.reasons[1:]))
            else:
                qtier = "P3"
                quantum_unconfirmed = True   # trust/long-lived test not met: criticality must not lift it
                extra = "; ".join(f.quantum_risk.reasons[1:])
                qreasons.append((extra + "; plan with the PKI roadmap") if extra else "quantum-vulnerable signature/authentication; plan with the PKI roadmap")
        if f.migration_readiness.level.startswith("classical_blocked"):
            # difficulty is recorded in the reasons, never used to hide a finding
            qreasons.append("migration blocked by " + f.migration_readiness.level.replace("classical_blocked_", ""))
    elif f.pqc_state in ("pqc", "hybrid"):
        qtier = "P4"
        if f.migration_readiness.level.endswith("_nonstandard"):
            qtier = "P3"
            qreasons.append("PQC in use but algorithm is not a NIST final standard")
        else:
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
    # per-track evidence caps ----------------------------------------------------------------
    # Weak CLASSICAL evidence caps only the classical track; weak QUANTUM evidence caps only the quantum
    # track. A confirmed classical critical finding therefore still reaches P0/P1 even when the same
    # finding's quantum side is weakly evidenced. "Partially confirmed" maps onto the existing
    # vocabulary as 'inferred' (algorithm observed, exact role/trust-path unverified). The cap only
    # DEMOTES urgent tiers (P0-P2) to P3; positive observations (P4) are not risks and are never demoted.
    classical_capped = False
    if classical_tier and f.evidence_quality in ("heuristic", "declared"):
        classical_tier = "P3"
        classical_capped = True
    quantum_capped = bool(quantum_unconfirmed)
    if qtier and f.evidence_quality in ("heuristic", "declared", "inferred") and TIERS.index(qtier) < TIERS.index("P3"):
        qreasons.append(f"quantum evidence '{f.evidence_quality}' (algorithm observed, role/trust-path unverified): capped at P3 until verified")
        qtier = "P3"
        quantum_capped = True
    # per-track business-critical modifier ----------------------------------------------------------------
    # Classical: bump one tier, floor P0 (unchanged; never lifts a capped track). Quantum: lifts only a
    # CONFIRMED P3 to P2 - criticality alone never produces a P1 (P1 comes only from the HNDL-high rule),
    # never lifts an unverified/needs-context finding, and never touches positive observations (P4).
    if crit:
        if classical_tier and not classical_capped and classical_tier != "P0":
            classical_tier = _bump(classical_tier, 1, "P0")
        if qtier == "P3" and not quantum_capped:
            qreasons.append(f"business criticality {f.business_criticality}: raised P3->P2 (confirmed quantum risk on a critical asset; never to P1 by criticality alone)")
            qtier = "P2"
    # choose ------------------------------------------------------------------------------------
    cand = [(t, tr) for t, tr in ((classical_tier, "classical_hygiene"), (qtier, "quantum_migration")) if t]
    capped = any(t == "P1" and f.algorithm in ("CERT-DEFAULT-FAKE", "CERT-HOSTNAME-MISMATCH") for t, _tr in cand)
    if capped:
        # a placeholder or hostname-mismatched certificate is a misconfiguration to fix, not an
        # immediately exploitable weakness: capped at P2 regardless of exposure (never P1)
        cand = [("P2" if t == "P1" else t, tr) for t, tr in cand]
    if not cand:
        reasons = ["no actionable risk dimension identified (this is not a statement of PQC safety)"]
        why = str(f.attrs.get("why") or "").strip()
        if why:
            reasons = [why] + reasons
        return {"tier": "P4", "track": "informational", "reasons": reasons, "actionability": "unknown"}
    tier, track = min(cand, key=lambda x: TIERS.index(x[0]))
    cap_reason = "capped at P2: a wrong or placeholder certificate is a misconfiguration to fix, not an immediately exploitable weakness"
    reasons = qreasons if track == "quantum_migration" else ([cap_reason] if capped else []) + [f"classical weakness: {'; '.join(f.classical_risk.reasons)}"] + (["externally exposed"] if ext else [])
    out = {"tier": tier, "track": track, "reasons": reasons, "actionability": _actionability(f, f.attrs.get("remediation_owner") or _remediation_owner(f), track)}
    if track == "quantum_migration" and f.hndl.level == "unknown" and f.quantum_class == "shor_vulnerable" \
            and any(p in ("key_establishment", "encryption") for p in f.purpose.split("|")) and "signature" not in f.purpose.split("|"):
        out["needs_context"] = True
    return out


# --- recommendations -----------------------------------------------------------------------------

def recommend(f: Finding) -> list[dict]:
    recs: list[dict] = []
    st = f.pqc_state
    algo = f.algorithm
    cat = f.category
    purposes = f.purpose.split("|")
    ver_generic = ["Re-run pqc_atlas against the asset and confirm the finding is resolved (compare runs with `pqc-atlas diff`)."]

    if f.classical_risk.level in ("high", "critical") and algo not in ("CERT-HOSTNAME-MISMATCH", "CERT-DEFAULT-FAKE"):
        recs.append(dict(
            action="Fix this classical weakness now",
            target=(kb.get(algo) or {}).get("migration") or "Use a currently recommended algorithm/parameter set",
            dependencies=["change window", "client compatibility review"],
            compatibility=["legacy clients may stop connecting; inventory them first"],
            verification=ver_generic, track="classical_hygiene"))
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
    elif st == "symmetric_primitive" and f.quantum_class == "grover_reduced_margin" and f.classical_risk.level not in ("high", "critical"):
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
                                 "the scanned hostname (the group block lists which names were presented); a name-verifying client rejects this handshake"),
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
