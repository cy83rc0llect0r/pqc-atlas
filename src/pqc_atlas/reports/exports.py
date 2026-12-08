"""Machine-readable exports: JSON, CSV, SARIF 2.1.0, CycloneDX 1.6 (CBOM), SIEM JSONL, CMDB CSV. All derive from a RunResult; none re-assess."""
from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter, defaultdict

from .. import TOOL_NAME, __version__
from ..model import dumps, now_iso
from ..run import RunResult
from . import core

CSV_FIELDS = ["finding_id", "asset_id", "asset_name", "asset_type", "asset_status", "algorithm", "raw_algorithm", "category", "purpose", "params", "pqc_state", "usage_state", "classical_risk",
              "quantum_risk", "quantum_class", "hndl", "operational_exposure", "migration_readiness", "evidence_quality", "confidence", "business_criticality", "priority", "track", "location",
              "methods", "title", "status", "evidence_count", "last_observed", "tool_version",
              "cdn_provider", "cdn_ranges",   # appended (additive): CDN edge attribution, empty when none
              "actionability", "trust_status", "remediation_owner", "needs_context"]   # appended (additive): who can act / trust-path status / context gap


def to_json(run: RunResult) -> str:
    return dumps(run.to_dict())


def inventory_csv(run: RunResult) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for r in core.inventory_rows(run):
        w.writerow({k: _csv_safe(r.get(k, "")) for k in CSV_FIELDS})
    return buf.getvalue()


def _csv_safe(v):
    """Neutralise spreadsheet formula injection from scanned content."""
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def coverage_csv(run: RunResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["asset_id", "asset_name", "asset_type", "status", "required_methods", "missing_methods", "problems", "discovered_by", "exposure", "inherited_from"])
    for aid, a in run.assets.items():
        st = run.statuses.get(aid, {})
        d = st.get("detail", {})
        w.writerow([aid, _csv_safe(a.name), a.type, st.get("status", "unknown"), ";".join(d.get("required", [])), ";".join(d.get("missing", [])),
                    _csv_safe(" | ".join(f"{p['method']}={p['result']}: {p.get('reason', '')[:100]}" for p in d.get("problems", []))), ";".join(a.discovered_by), a.exposure, d.get("inherited_from", "")])
    return buf.getvalue()


def cmdb_csv(run: RunResult) -> str:
    rd = {r["asset_id"]: r for r in core.readiness_by_asset(run)}
    cnt: dict[str, Counter] = defaultdict(Counter)
    for f in run.findings.values():
        cnt[core.root_of(run, f.asset_id)][(f.priority or {}).get("tier", "P4")] += 1
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["ci_id", "name", "type", "coverage_status", "pqc_readiness_class", "exposure", "business_criticality", "owner", "P0", "P1", "P2", "P3", "P4", "last_assessed", "run_id"])
    for aid, a in run.assets.items():
        if a.type not in core.TOP_TYPES or aid not in rd:
            continue
        c = cnt.get(aid, Counter())
        w.writerow([aid, _csv_safe(a.name), a.type, run.statuses.get(aid, {}).get("status", ""), rd[aid]["readiness_class"], a.exposure, a.context.get("criticality", "unknown"), _csv_safe(a.context.get("owner", "")),
                    c["P0"], c["P1"], c["P2"], c["P3"], c["P4"], run.finished, run.run_id])
    return buf.getvalue()


def siem_jsonl(run: RunResult) -> str:
    lines = []
    for r in core.inventory_rows(run):
        lines.append(json.dumps({"@timestamp": r["last_observed"] or run.finished, "event": {"kind": "state", "category": ["configuration"], "type": ["info"], "dataset": "pqc_atlas.finding", "id": r["finding_id"],
                                                                                          "severity": {"P0": 100, "P1": 80, "P2": 60, "P3": 40, "P4": 20}.get(r["priority"], 0)},
                                 "host": {"name": r["asset_name"], "type": r["asset_type"]}, "message": r["title"],
                                 "pqc_atlas": {k: r[k] for k in ("algorithm", "purpose", "pqc_state", "usage_state", "classical_risk", "quantum_risk", "quantum_class", "hndl", "operational_exposure", "migration_readiness",
                                                                   "evidence_quality", "confidence", "business_criticality", "priority", "track", "location", "asset_status",
                                                                   "actionability", "trust_status", "remediation_owner", "needs_context")},
                                 "observer": {"product": TOOL_NAME, "version": __version__}, "run": {"id": run.run_id}}, default=str))
    return "\n".join(lines) + ("\n" if lines else "")


# ---------------------------------------------------------------- SARIF 2.1.0
def sarif(run: RunResult) -> str:
    rules, results = {}, []
    lvl = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note", "P4": "note"}
    for r in core.inventory_rows(run):
        rid = f"pqc_atlas/{r['pqc_state']}/{r['track'] or 'none'}"
        rules.setdefault(rid, {"id": rid, "name": rid.replace("/", "."), "shortDescription": {"text": f"{r['pqc_state']} ({r['track']})"},
                               "fullDescription": {"text": "Cryptographic inventory finding. Classical risk, quantum risk, HNDL exposure, operational exposure, migration readiness, evidence quality and confidence are separate properties; see docs/RISK_METHODOLOGY.md."},
                               "helpUri": "https://csrc.nist.gov/projects/post-quantum-cryptography", "defaultConfiguration": {"level": "note"}})
        loc = r["location"] or ""
        m = re.match(r"^(?P<path>[^:]+?)(?::(?P<line>\d+))?$", loc)
        res = {"ruleId": rid, "level": lvl.get(r["priority"], "note"),
               "message": {"text": f"{r['title']} [{r['algorithm']}/{r['purpose']}; usage={r['usage_state']}; evidence={r['evidence_quality']}; confidence={r['confidence']}]"},
               "partialFingerprints": {"pqc_atlasFinding/v1": r["finding_id"]},
               # honest caveats and the CDN attribution travel with the finding into the export (additive properties)
               "properties": {**{k: r[k] for k in ("classical_risk", "quantum_risk", "quantum_class", "hndl", "operational_exposure", "migration_readiness", "evidence_quality",
                                                   "confidence", "business_criticality", "priority", "track", "usage_state", "asset_status", "cdn_provider", "cdn_ranges",
                                                   "actionability", "trust_status", "remediation_owner", "needs_context")},
                               **({"limitations": r["limitations"]} if r.get("limitations") else {})},
               "logicalLocations": [{"name": r["asset_name"], "kind": r["asset_type"]}]}
        if m and ("/" in loc or "." in (m.group("path") or "")) and not loc.startswith(("k8s:", "tls:", "ssh:")) and " " not in (m.group("path") or ""):
            pl = {"artifactLocation": {"uri": m.group("path").replace("\\", "/")}}
            if m.group("line"):
                pl["region"] = {"startLine": int(m.group("line"))}
            res["locations"] = [{"physicalLocation": pl, "logicalLocations": [{"name": r["asset_name"]}]}]
        else:
            res["locations"] = [{"logicalLocations": [{"name": r["asset_name"], "fullyQualifiedName": loc, "kind": r["asset_type"]}]}]
        results.append(res)
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": TOOL_NAME, "version": __version__, "semanticVersion": __version__, "informationUri": "https://example.invalid/pqc_atlas", "rules": list(rules.values())}},
                     "invocations": [{"executionSuccessful": True, "startTimeUtc": run.started, "endTimeUtc": run.finished}], "automationDetails": {"id": run.run_id}, "results": results,
                     "properties": {"kb_version": run.kb_version, "coverage_totals": dict(Counter(v.get("status") for v in run.statuses.values()))}}]}
    return json.dumps(doc, indent=1, default=str)


# ---------------------------------------------------------------- CycloneDX 1.6 CBOM
NIST_LEVEL = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}
PRIMITIVE = {"key_establishment": "key-agree", "signature": "signature", "encryption": "ae", "hash": "hash", "mac": "mac", "kdf": "kdf", "rng": "drbg", "password_hash": "kdf"}


def _primitive(f) -> str:
    if f.pqc_state in ("pqc",) and f.purpose.startswith("key_establishment"):
        return "kem"
    if f.algorithm in ("RSA",) and f.purpose.startswith("encryption"):
        return "pke"
    if f.pqc_state == "symmetric_primitive":
        return "block-cipher" if f.algorithm in ("AES", "3DES", "DES", "Camellia", "ARIA") else "stream-cipher"
    return PRIMITIVE.get(f.purpose.split("|")[0], "other")


def cbom(run: RunResult) -> str:
    comps: dict[str, dict] = {}
    for f in run.findings.values():
        a = run.assets.get(f.asset_id)
        if f.pqc_state == "component":
            ref = f"lib:{f.raw_algorithm}"
            c = comps.setdefault(ref, {"type": "library", "bom-ref": ref, "name": f.raw_algorithm, "properties": [], "_occ": []})
            for k, v in (("pqc_atlas:pqc_capability", f.attrs.get("pqc_capability", "unknown")), ("pqc_atlas:usage_state", f.usage_state)):
                if {"name": k, "value": v} not in c["properties"]:
                    c["properties"].append({"name": k, "value": v})
            c["_occ"].append({"location": f.first_location, "asset": a.name if a else f.asset_id})
            continue
        pkey = ",".join(f"{k}={v}" for k, v in sorted(f.params.items()))
        ref = "crypto:" + re.sub(r"[^A-Za-z0-9_.:=,-]", "_", f"{f.algorithm}:{f.purpose}:{pkey}:{f.pqc_state}")
        if f.category in ("certificate", "trust_store"):
            atype, cp = "certificate", {"assetType": "certificate", "certificateProperties": {"subjectPublicKeyAlgorithmRef": ref, "certificateFormat": "X.509"}}
        elif f.pqc_state == "protocol_version" or f.category == "protocol":
            atype, cp = "protocol", {"assetType": "protocol", "protocolProperties": {"type": "tls" if f.algorithm.startswith(("TLS", "SSL")) else ("ssh" if "SSH" in f.algorithm else "other"), "version": f.algorithm.replace("TLSv", "")}}
        elif f.category in ("key_material", "data_at_rest") and f.purpose == "key_material":
            atype, cp = "related-crypto-material", {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key" if "private" in f.title.lower() else "key"}}
        else:
            ap = {"primitive": _primitive(f), "cryptoFunctions": [{"key_establishment": "keygen", "signature": "sign", "encryption": "encrypt", "hash": "digest", "mac": "tag"}.get(f.purpose.split("|")[0], "other")],
                  "classicalSecurityLevel": f.params.get("key_bits"), "nistQuantumSecurityLevel": NIST_LEVEL.get(f.algorithm, 0 if f.quantum_class in ("shor_vulnerable",) else None)}
            if f.params.get("curve"):
                ap["curve"] = f.params["curve"]
            if f.params.get("mode"):
                ap["mode"] = str(f.params["mode"]).lower()
            if f.params.get("parameter_set"):
                ap["parameterSetIdentifier"] = str(f.params["parameter_set"])
            atype, cp = "algorithm", {"assetType": "algorithm", "algorithmProperties": {k: v for k, v in ap.items() if v is not None}, "oid": f.attrs.get("oid")}
            cp = {k: v for k, v in cp.items() if v}
        c = comps.setdefault(ref, {"type": "cryptographic-asset", "bom-ref": ref, "name": f"{f.algorithm}" + (f"-{f.params['key_bits']}" if f.params.get("key_bits") and f.algorithm in ("RSA", "AES", "DH") else ""),
                                   "cryptoProperties": cp, "properties": [{"name": "pqc_atlas:quantum_class", "value": f.quantum_class}, {"name": "pqc_atlas:pqc_state", "value": f.pqc_state}], "_occ": []})
        c["_occ"].append({"location": f.first_location, "asset": a.name if a else f.asset_id, "usage_state": f.usage_state, "evidence": f.evidence_quality, "confidence": f.confidence,
                          "readiness": f.migration_readiness.level, "priority": (f.priority or {}).get("tier")})
    out = []
    for c in comps.values():
        occ = c.pop("_occ")
        c["evidence"] = {"occurrences": [{"location": o["location"], "additionalContext": json.dumps({k: v for k, v in o.items() if k != "location"}, default=str)} for o in occ[:50]]}
        c["properties"].append({"name": "pqc_atlas:occurrence_count", "value": str(len(occ))})
        out.append(c)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{_uuid(run.run_id)}", "version": 1,
           "metadata": {"timestamp": run.finished or now_iso(), "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": __version__}]},
                        "properties": [{"name": "pqc_atlas:run_id", "value": run.run_id}, {"name": "pqc_atlas:kb_version", "value": run.kb_version},
                                       {"name": "pqc_atlas:note", "value": "A CBOM lists cryptography OBSERVED or CONFIGURED; it is not a statement of PQC readiness. Coverage gaps are in the coverage report."}]},
           "components": out}
    return json.dumps(bom, indent=1, default=str)


def _uuid(seed: str) -> str:
    import hashlib
    h = hashlib.sha256(seed.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


FORMATS = {"json": ("run.json", to_json), "inventory.csv": ("inventory.csv", inventory_csv), "coverage.csv": ("coverage.csv", coverage_csv), "sarif": ("findings.sarif", sarif),
           "cbom": ("cbom.cdx.json", cbom), "siem": ("findings.siem.jsonl", siem_jsonl), "cmdb": ("cmdb.csv", cmdb_csv)}
