"""Explicit coverage tracking. Nothing is silently omitted.

Every asset gets an explicit assessment status derived from the discovery
methods that are *required* for its type versus the methods that actually ran.
Platform-level blind spots (methods this platform does not implement) are always
reported, so a clean-looking run can never be mistaken for complete visibility.
"""
from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field

from .model import ASSESSMENT_STATUSES, COVERAGE_RESULTS, Asset, now_iso


@dataclass
class CoverageRecord:
    asset_id: str
    method: str
    result: str
    reason: str = ""
    plane: str = ""          # k8s: control_plane | workload | node | infrastructure | network | storage | identity
    detail: dict = field(default_factory=dict)
    timestamp: str = field(default_factory=now_iso)

    def __post_init__(self):
        if self.result not in COVERAGE_RESULTS:
            raise ValueError(f"bad coverage result {self.result}")

    def to_dict(self):
        return asdict(self)


# Methods required before an asset of a given type may be called "assessed".
def required_methods(asset: Asset) -> list[str]:
    t = asset.type
    ident = asset.identifiers
    if t == "network_endpoint":
        proto = ident.get("protocol", "tls")
        if proto == "ssh":
            return ["net.ssh_kexinit"]
        if proto == "postgres-ssl":
            return ["net.tls_handshake", "net.pq_group_probe"]
        return ["net.tls_handshake", "net.pq_group_probe"]
    if t == "host":
        base = ["host.inventory", "host.config", "host.binaries", "host.certs", "src.analysis", "deps.manifests"]
        if ident.get("mode") == "live":
            base.append("host.runtime")
        return base
    if t == "repository":
        return ["src.analysis", "deps.manifests", "cicd.pipelines", "host.config"]
    if t == "container_image":
        return ["image.layers", "host.inventory", "host.binaries", "host.certs", "deps.manifests", "host.config"]
    if t == "k8s_cluster":
        return ["k8s.api_version", "k8s.controlplane", "k8s.workloads", "k8s.networking", "k8s.storage",
                "k8s.identity", "k8s.node_inspection", "k8s.runtime", "k8s.images"]
    if t == "k8s_node":
        return ["k8s.node_object", "k8s.node_inspection"]
    if t in ("kms_key", "cloud_resource"):
        return ["cloud.inventory", "cloud.key_usage"]
    if t == "sbom":
        return ["deps.sbom"]
    if t == "config_file":      # an uploaded configuration says what is CONFIGURED; nothing observes the running system
        return ["artifact.parse", "runtime.observation"]
    if t == "network_appliance":
        return ["appliance.config", "appliance.negotiation"]
    if t == "cdn_zone":         # edge settings alone never make a CDN zone assessed: the edge->origin leg needs its own evidence
        return ["cdn.edge_config", "cdn.origin_discovery", "cdn.origin_tls"]
    if t in ("storage", "volume"):
        return ["atrest.inspect"]
    if t in ("certificate", "ssh_key"):
        return []   # leaf artefacts are covered by their parent's methods
    return []


# What this platform cannot do. Always printed in the coverage report.
PLATFORM_BLIND_SPOTS = [
    dict(id="runtime_instrumentation", description="Dynamic instrumentation (eBPF/uprobes/ltrace/JVM agents) to observe real cryptographic API calls is NOT implemented. Only passive /proc inspection of the local live host is available.",
         impact="Application-level algorithms are known from code/config/binaries only; production use of an API is not proven."),
    dict(id="passive_traffic_capture", description="Passive packet-capture analysis (PCAP ingestion) is not implemented. Negotiated algorithms come from active probes only.",
         impact="TLS/SSH between internal services that are not probed is invisible; service-mesh mTLS inside the mesh is only visible from configuration."),
    dict(id="tls13_certificate_verify_signature", description="The signature scheme actually used in a TLS 1.3 CertificateVerify is encrypted and not observed; it is inferred from the leaf certificate key type.",
         impact="Handshake signature evidence is 'inferred', not 'confirmed_observed'."),
    dict(id="ike_ipsec_probe", description="Active IKEv2/IPsec negotiation probing is not implemented; IPsec/WireGuard/OpenVPN are assessed from configuration files only.",
         impact="VPN algorithms negotiated at runtime are unknown unless configuration pins them."),
    dict(id="rdp_ldap_db_protocols", description="Protocol-specific TLS upgrade is implemented for direct TLS, SMTP/IMAP/POP3 STARTTLS and PostgreSQL SSLRequest only. RDP, LDAP StartTLS, MySQL, MSSQL, Oracle and others are not probed.",
         impact="Those endpoints are reported as unsupported_protocol coverage gaps rather than guessed."),
    dict(id="saas_visibility", description="SaaS and third-party hosted services expose no cryptographic configuration to this scanner beyond externally observable TLS.",
         impact="Vendor-managed cryptography is recorded as a coverage gap with the responsible vendor, never as safe."),
    dict(id="firmware_analysis", description="Embedded firmware and device image unpacking is not implemented.", impact="Firmware-embedded cryptography and signing are unassessed unless a filesystem is provided."),
    dict(id="cloud_usage_attribution", description="Cloud key exports describe key specifications, not which workloads use them or what they sign/encrypt.",
         impact="KMS keys are 'partially assessed': provider-supported algorithms are distinguished from workload usage, which stays unknown without audit-log ingestion."),
    dict(id="source_dataflow_depth", description="Source analysis uses AST (Python) or lexical import-aware analysis (other languages) with intra-file constant propagation. Whole-program call graphs and cross-module data flow are not computed.",
         impact="Reachability of a cryptographic call from a production entry point is 'unknown'; wrapper libraries are followed only within a file."),
    dict(id="binary_analysis_depth", description="Binary analysis inspects headers, dynamic dependencies, symbol tables, strings and algorithm constants. It does not disassemble or decompile.",
         impact="Static-linked crypto is detected by heuristic constants/strings (evidence 'heuristic')."),
]


class CoverageTracker:
    def __init__(self):
        self.records: list[CoverageRecord] = []
        self._lock = threading.Lock()
        self.failed_methods: list[dict] = []

    def record(self, asset_id: str, method: str, result: str, reason: str = "", plane: str = "", **detail) -> CoverageRecord:
        r = CoverageRecord(asset_id, method, result, reason, plane, detail)
        with self._lock:
            self.records.append(r)
            if result in ("failed", "timeout"):
                self.failed_methods.append({"asset_id": asset_id, "method": method, "result": result, "reason": reason})
        return r

    def asset_status(self, asset: Asset, extra_required: list[str] | None = None) -> tuple[str, dict]:
        """Return (status, detail). Never returns 'assessed' unless every required method succeeded."""
        req = required_methods(asset) + (extra_required or [])
        recs = [r for r in self.records if r.asset_id == asset.id]
        by_method: dict[str, str] = {}
        rank = {"success": 5, "partial": 4, "timeout": 3, "failed": 2, "inaccessible": 2, "unsupported": 1, "excluded": 1, "not_attempted": 0}
        for r in recs:
            cur = by_method.get(r.method)
            if cur is None or rank[r.result] > rank[cur]:
                by_method[r.method] = r.result
        detail = {"required": req, "by_method": by_method, "missing": [], "problems": []}
        if recs and all(r.result == "excluded" for r in recs):
            return "excluded", detail
        if not req:
            vals = set(by_method.values())
            if not vals:
                return "unknown", detail
            if vals == {"success"}:
                return "assessed", detail
            if vals & {"failed", "timeout"}:
                return "assessment_failed", detail
            if vals <= {"inaccessible"}:
                return "inaccessible", detail
            if vals <= {"excluded"}:
                return "excluded", detail
            if vals <= {"unsupported", "not_attempted"}:
                return "not_assessed", detail
            return "partially_assessed", detail
        succeeded = [m for m in req if by_method.get(m) == "success"]
        partial = [m for m in req if by_method.get(m) == "partial"]
        for m in req:
            v = by_method.get(m)
            if v != "success":
                detail["missing"].append(m)
                detail["problems"].append({"method": m, "result": v or "not_attempted",
                                           "reason": next((r.reason for r in reversed(recs) if r.method == m), "")})
        if len(succeeded) == len(req):
            return "assessed", detail
        if succeeded or partial:
            return "partially_assessed", detail
        results = set(by_method.get(m) or "not_attempted" for m in req)
        if "inaccessible" in results and results <= {"inaccessible", "not_attempted"}:
            return "inaccessible", detail
        if results <= {"excluded"}:
            return "excluded", detail
        if results & {"failed", "timeout"}:
            return "assessment_failed", detail
        if results <= {"unsupported", "not_attempted"}:
            return "not_assessed", detail
        return "unknown", detail


def summarize(assets: list[Asset], statuses: dict[str, tuple[str, dict]]) -> dict:
    counts = {s: 0 for s in ASSESSMENT_STATUSES}
    for a in assets:
        counts[statuses.get(a.id, ("unknown", {}))[0]] += 1
    return {"total_assets": len(assets), "by_status": counts}
