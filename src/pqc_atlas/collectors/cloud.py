"""Cloud KMS / HSM / certificate inventory ingestion from read-only CLI/API exports (agentless, air-gap friendly).

The scanner never holds cloud credentials. `examples/collect_cloud_exports.sh` shows the read-only
commands that produce the inputs. Exports describe key SPECIFICATIONS; they say nothing about which workloads
use a key, so every key stays 'partially assessed' (cloud.key_usage unsupported) unless usage attribution
(e.g. CloudTrail/audit-log analysis) is added. Provider-supported algorithm lists are recorded as supported,
never as used.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .. import kb
from ..model import Asset, Observation, make_asset
from .base import Ctx, read_text_safe
from . import x509

AWS_KEYSPEC = {"SYMMETRIC_DEFAULT": ("AES", {"key_bits": 256, "mode": "GCM"}), "RSA_2048": ("RSA", {"key_bits": 2048}), "RSA_3072": ("RSA", {"key_bits": 3072}),
               "RSA_4096": ("RSA", {"key_bits": 4096}), "ECC_NIST_P256": ("EC-KEYTYPE", {"curve": "P-256", "key_bits": 256}), "ECC_NIST_P384": ("EC-KEYTYPE", {"curve": "P-384", "key_bits": 384}),
               "ECC_NIST_P521": ("EC-KEYTYPE", {"curve": "P-521", "key_bits": 521}), "ECC_SECG_P256K1": ("EC-KEYTYPE", {"curve": "secp256k1", "key_bits": 256}),
               "ECC_NIST_EDWARDS25519": ("Ed25519", {}), "HMAC_224": ("HMAC", {"hash": "SHA-224"}), "HMAC_256": ("HMAC", {"hash": "SHA-256"}),
               "HMAC_384": ("HMAC", {"hash": "SHA-384"}), "HMAC_512": ("HMAC", {"hash": "SHA-512"}), "ML_DSA_44": ("ML-DSA-44", {}), "ML_DSA_65": ("ML-DSA-65", {}), "ML_DSA_87": ("ML-DSA-87", {})}
GCP_ALGO_RE = [(r"^GOOGLE_SYMMETRIC_ENCRYPTION$", ("AES", {"key_bits": 256, "mode": "GCM"})), (r"^RSA_(?:SIGN|DECRYPT)_\w+?_(\d{4})_", "RSA"), (r"^EC_SIGN_P256", ("ECDSA", {"curve": "P-256", "key_bits": 256})),
               (r"^EC_SIGN_P384", ("ECDSA", {"curve": "P-384", "key_bits": 384})), (r"^EC_SIGN_SECP256K1", ("ECDSA", {"curve": "secp256k1", "key_bits": 256})),
               (r"^EC_SIGN_ED25519", ("Ed25519", {})), (r"^HMAC_(SHA\d+)", "HMAC"), (r"^(?:PQ_SIGN_)?ML_DSA_(44|65|87)", "MLDSA"), (r"^(?:PQ_SIGN_)?SLH_DSA", ("SLH-DSA-SHA2-128s", {})),
               (r"^(?:KEM_)?ML_KEM_(512|768|1024)", "MLKEM"), (r"^(?:KEM_)?X_WING", ("HYBRID-UNSPECIFIED", {}))]


def _emit_key(ctx: Ctx, parent: Asset, provider: str, key_id: str, algo: str, params: dict, purpose: str, attrs: dict, detail: dict, loc: str, title: str, lim: list):
    ka = ctx.add_asset(make_asset("kms_key", f"{provider}:{key_id}", parent.id, provider=provider, key_id=key_id), "cloud.inventory")
    cat = "data_at_rest" if purpose == "encryption" else "key_material"
    ctx.emit(Observation(asset_id=ka.id, category=cat, algorithm=algo, method="cloud.inventory", evidence_kind="confirmed_configured", location=loc, usage_state="configured",
                         role=purpose, params=params, api=f"kms:{provider}", title=title, attrs=attrs, detail=detail,
                         limitations=["key specification from a provider inventory export; which workloads use the key and what it protects is unknown",
                                      "provider support for an algorithm does not mean workloads use it"] + lim))
    ctx.cov.record(ka.id, "cloud.inventory", "success", "key metadata ingested", plane="cloud")
    ctx.cov.record(ka.id, "cloud.key_usage", "unsupported", "usage attribution (which workload/data/operations) is not available from the inventory export; requires audit-log ingestion", plane="cloud")
    return ka


def aws_kms(ctx: Ctx, parent: Asset, data, loc: str):
    items = data if isinstance(data, list) else data.get("KeyMetadata") and [data["KeyMetadata"]] or data.get("Keys") or data.get("keys") or []
    n = 0
    for k in items:
        k = k.get("KeyMetadata", k)
        spec = k.get("KeySpec") or k.get("CustomerMasterKeySpec")
        if not spec:
            continue
        algo, params = AWS_KEYSPEC.get(spec, (kb.UNKNOWN, {}))
        usage = k.get("KeyUsage", "")
        purpose = {"ENCRYPT_DECRYPT": "encryption", "SIGN_VERIFY": "signature", "GENERATE_VERIFY_MAC": "mac", "KEY_AGREEMENT": "key_establishment"}.get(usage, "")
        if algo == "EC-KEYTYPE" and purpose == "key_establishment":
            algo = "ECDH"
        elif algo == "EC-KEYTYPE" and purpose == "signature":
            algo = "ECDSA"
        if algo == "RSA" and purpose == "encryption":
            purpose = "encryption"
        mgr = (k.get("KeyManager") or "").upper()
        origin = k.get("Origin", "")
        attrs = {"key_management": f"AWS KMS ({'AWS-managed' if mgr == 'AWS' else 'customer-managed'}; origin {origin or 'AWS_KMS'})",
                 "vendor_managed": mgr == "AWS", "third_party_controlled": True, "vendor": "AWS", "key_origin": origin, "key_exportable": origin == "EXTERNAL",
                 "hsm_backed": origin == "AWS_CLOUDHSM" or k.get("KeyManager") == "CUSTOMER" and origin == "AWS_CLOUDHSM", "key_wrapping": algo == "RSA" and purpose == "encryption",
                 "multi_region": k.get("MultiRegion", False), "key_state": k.get("KeyState")}
        detail = {"key_spec": spec, "key_usage": usage, "supported_encryption_algorithms": k.get("EncryptionAlgorithms"), "supported_signing_algorithms": k.get("SigningAlgorithms"),
                  "key_agreement_algorithms": k.get("KeyAgreementAlgorithms"), "arn": k.get("Arn")}
        _emit_key(ctx, parent, "aws", k.get("KeyId", k.get("Arn", "?")), algo if algo != kb.UNKNOWN else spec, params, purpose, attrs, detail, loc,
                  f"AWS KMS key {k.get('KeyId', '?')[:12]} spec {spec} usage {usage}",
                  ["AWS-managed key: algorithm fixed by provider"] if mgr == "AWS" else [])
        n += 1
    return n


def aws_acm(ctx: Ctx, parent: Asset, data, loc: str):
    certs = data.get("CertificateSummaryList") or ([data["Certificate"]] if "Certificate" in data else [])
    n = 0
    for c in certs:
        ka = c.get("KeyAlgorithm")
        sa = c.get("SignatureAlgorithm")
        if not ka:
            continue
        algo = "RSA" if ka.startswith("RSA") else "ECDSA" if ka.startswith("EC") else kb.UNKNOWN
        params = {}
        m = re.search(r"(\d{4})", ka)
        if m and algo == "RSA":
            params["key_bits"] = int(m.group(1))
        if "prime256" in ka:
            params.update(curve="P-256", key_bits=256)
        if "secp384" in ka:
            params.update(curve="P-384", key_bits=384)
        hs = re.search(r"(SHA\d+)", sa or "")
        a = ctx.add_asset(make_asset("certificate", f"aws-acm:{c.get('CertificateArn', c.get('DomainName'))}", parent.id, domain=c.get("DomainName"), provider="aws"), "cloud.inventory")
        base_attrs = {"vendor_managed": c.get("Type") == "AMAZON_ISSUED", "third_party_controlled": True, "vendor": "AWS ACM", "in_use_by": (c.get("InUseBy") or [])[:5],
                      "not_after": str(c.get("NotAfter")), "trust_tags": []}
        ctx.emit(Observation(asset_id=a.id, category="certificate", algorithm=algo if algo != kb.UNKNOWN else ka, method="cloud.inventory", evidence_kind="confirmed_configured", location=loc,
                             usage_state="configured", role="signature", params=params, api="acm.key_algorithm", title=f"ACM certificate {c.get('DomainName')} key {ka}", attrs=base_attrs,
                             limitations=["ACM-managed certificate: algorithm chosen at issuance by AWS/CA; PQ certificate support is a provider roadmap item"]))
        if hs:
            ctx.emit(Observation(asset_id=a.id, category="certificate", algorithm=algo if algo != kb.UNKNOWN else ka, method="cloud.inventory", evidence_kind="confirmed_configured", location=loc,
                                 usage_state="configured", role="signature", params={"hash": kb.normalize(hs.group(1))[0]}, api="acm.signature_algorithm",
                                 title=f"ACM certificate {c.get('DomainName')} signature {sa}", attrs=base_attrs))
        ctx.cov.record(a.id, "cloud.inventory", "success", "certificate metadata ingested", plane="cloud")
        n += 1
    return n


def gcp_kms(ctx: Ctx, parent: Asset, data, loc: str):
    items = data if isinstance(data, list) else data.get("cryptoKeys") or data.get("keys") or [data]
    n = 0
    for k in items:
        alg = (k.get("versionTemplate") or {}).get("algorithm") or k.get("algorithm")
        if not alg:
            continue
        algo, params = kb.UNKNOWN, {}
        for rx, res in GCP_ALGO_RE:
            m = re.match(rx, alg)
            if m:
                if isinstance(res, tuple):
                    algo, params = res
                elif res == "RSA":
                    algo, params = "RSA", {"key_bits": int(m.group(1))}
                elif res == "HMAC":
                    algo, params = "HMAC", {"hash": kb.normalize(m.group(1))[0]}
                elif res == "MLDSA":
                    algo = f"ML-DSA-{m.group(1)}"
                elif res == "MLKEM":
                    algo = f"ML-KEM-{m.group(1)}"
                break
        purpose = {"ENCRYPT_DECRYPT": "encryption", "ASYMMETRIC_SIGN": "signature", "ASYMMETRIC_DECRYPT": "encryption", "MAC": "mac", "KEY_ENCAPSULATION": "key_establishment"}.get(k.get("purpose", ""), "")
        prot = (k.get("versionTemplate") or {}).get("protectionLevel", "SOFTWARE")
        attrs = {"key_management": f"Cloud KMS ({prot})", "vendor_managed": False, "third_party_controlled": True, "vendor": "Google Cloud", "hsm_backed": prot == "HSM",
                 "key_exportable": False, "key_wrapping": algo == "RSA" and purpose == "encryption", "protection_level": prot}
        _emit_key(ctx, parent, "gcp", k.get("name", "?").split("/cryptoKeys/")[-1], algo if algo != kb.UNKNOWN else alg, params, purpose, attrs,
                  {"algorithm": alg, "purpose": k.get("purpose"), "protection_level": prot, "rotation_period": k.get("rotationPeriod")}, loc,
                  f"GCP KMS key {k.get('name', '?').split('/')[-1]} {alg}", [])
        n += 1
    return n


def azure_kv(ctx: Ctx, parent: Asset, data, loc: str):
    items = data if isinstance(data, list) else data.get("value") or [data]
    n = 0
    for k in items:
        key = k.get("key", k)
        kty = (key.get("kty") or "").upper()
        if not kty:
            continue
        hsm = kty.endswith("-HSM")
        base = kty.replace("-HSM", "")
        crv = key.get("crv")
        ops = key.get("key_ops") or key.get("keyOps") or []
        purpose = "signature" if "sign" in ops else "encryption" if ({"encrypt", "wrapKey"} & set(ops)) else ""
        if base == "RSA":
            nb = key.get("n")
            bits = None
            try:
                import base64
                bits = len(base64.urlsafe_b64decode(nb + "=" * (-len(nb) % 4))) * 8
            except Exception:  # noqa: BLE001
                pass
            algo, params = "RSA", ({"key_bits": bits} if bits else {})
        elif base == "EC":
            algo = "ECDSA" if purpose == "signature" else "EC-KEYTYPE"
            params = {"curve": {"P-256": "P-256", "P-384": "P-384", "P-521": "P-521", "P-256K": "secp256k1"}.get(crv, crv), "key_bits": int(re.sub(r"\D", "", crv or "") or 0) or None}
        elif base == "OCT":
            algo, params = "AES", {"key_bits": 256}
        else:
            algo, params = kb.UNKNOWN, {}
        attrs = {"key_management": f"Azure Key Vault ({'Managed HSM/HSM-backed' if hsm else 'software'})", "third_party_controlled": True, "vendor": "Microsoft Azure",
                 "hsm_backed": hsm, "key_exportable": bool(k.get("attributes", {}).get("exportable")), "key_wrapping": base == "RSA" and "wrapKey" in ops, "vendor_managed": False}
        _emit_key(ctx, parent, "azure", (key.get("kid") or key.get("name") or "?").split("/")[-1], algo if algo != kb.UNKNOWN else kty, {k2: v for k2, v in params.items() if v}, purpose, attrs,
                  {"kty": kty, "crv": crv, "key_ops": ops}, loc, f"Azure Key Vault key {kty}{' ' + str(crv) if crv else ''}", [])
        n += 1
    return n


PARSERS = {"aws-kms": aws_kms, "aws-acm": aws_acm, "gcp-kms": gcp_kms, "azure-keyvault": azure_kv}


def collect(ctx: Ctx):
    for t in ctx.scope.targets.get("cloud", []):
        prov = t.get("provider", "")
        name = t.get("name") or f"{prov}:{t.get('account', 'account')}"
        if not ctx.scope.in_shard(f"cloud:{name}"):
            continue
        parent = ctx.add_asset(make_asset("cloud_resource", name, None, provider=prov, account=t.get("account")), "cloud.inventory")
        for k in ("criticality", "retention_years", "sensitivity"):
            if k in t:
                parent.context[k] = t[k]
        if t.get("unavailable"):
            ctx.cov.record(parent.id, "cloud.inventory", "inaccessible", f"live collection failed: {t['unavailable']}", plane="cloud")
            continue
        if prov not in PARSERS:
            ctx.cov.record(parent.id, "cloud.inventory", "unsupported", f"provider/service '{prov}' has no ingestion parser (supported: {', '.join(sorted(PARSERS))})", plane="cloud")
            continue
        p = Path(t.get("export", ""))
        text = read_text_safe(p, 200_000_000) if p.is_file() else None
        if text is None:
            ctx.cov.record(parent.id, "cloud.inventory", "inaccessible", f"export file {p} missing/unreadable; live cloud API access is not performed by the scanner", plane="cloud")
            continue
        try:
            n = PARSERS[prov](ctx, parent, json.loads(text), str(p.name))
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError) as e:
            ctx.cov.record(parent.id, "cloud.inventory", "failed", f"could not parse {p.name}: {e}", plane="cloud")
            continue
        ctx.cov.record(parent.id, "cloud.inventory", "success" if n else "partial", f"{n} {prov} resources ingested from {p.name}; provider exposes specifications only, not workload usage" if n else
                       f"{p.name} contained no recognisable {prov} resources", plane="cloud")
        ctx.cov.record(parent.id, "cloud.key_usage", "unsupported", "usage attribution not available from inventory exports", plane="cloud")
