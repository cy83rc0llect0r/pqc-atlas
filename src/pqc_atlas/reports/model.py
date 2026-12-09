"""ReportModel: the report's single source of truth, computed ONCE from a RunResult.

Markdown, HTML and summary.md are dumb renderers of this model, so no number can disagree
between sections or formats. Grouping is a REPORT-LAYER concept only (the stored data model
keeps every finding untouched): a *group* is one distinct fact, an *occurrence* is one
asset/location where it was observed. Nothing is dropped - every occurrence stays listed,
capped lists always say "showing N of M" and point at the full export.

Group keys are deterministic functions of the FACT (certificate identity or normalized
title), never of the occurrence set: the same fact keeps the same key across runs.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from ..run import RunResult
from . import core

TIER_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}

# Failure-cause mapping, verified against the strings the collectors really produce
# (netprobe.open_conn: socket.create_connection OSError texts; ssl_certs: "ssl handshake failed: ...").
# "Network is unreachable" with no route established is usually the SCANNING machine's own network,
# so it is labelled scanner-side; transient DNS failures are worth a re-scan.
CAUSE_MAP: list[tuple[str, list[str], str, str]] = [
    ("does not resolve", ["name or service not known", "no address associated with hostname"],
     "The hostname has no DNS record (or the scanning machine's resolvers cannot see it).",
     "Check the name is correct and still in DNS; verify from the scanning machine's network."),
    ("transient DNS failure", ["temporary failure in name resolution"],
     "DNS failed in a way that is often transient (resolver timeout, rate limit).",
     "Re-scan recommended: this often resolves on its own."),
    ("connection refused", ["connection refused"],
     "The host answered but nothing is listening on that port (or a firewall rejects it).",
     "Confirm the service and port; if it moved, update the asset."),
    ("no route to host", ["no route to host"],
     "No network path to the host from the scanning machine.",
     "Check reachability/VPN from the scanning machine; confirm the host still exists."),
    ("scanner-side network unreachable", ["network is unreachable"],
     "The scanning machine itself has no route/network for this target.",
     "Fix the scanner's network/VPN first, then re-scan."),
    ("timeout", ["timed out", "connect timeout", "timeout"],
     "The connection was established neither accepted nor rejected in time.",
     "Re-scan; if it persists, check for a stateful firewall dropping probes."),
    ("server rejected the handshake", ["ssl handshake failed", "ssl alert", "handshake_failure", "unrecognized_name", "wrong_version_number"],
     "The port answered but refused our TLS/SSH handshake (wrong port, TLS-only-with-SNI, or a non-TLS service).",
     "Confirm the protocol and SNI; try the hostname as SNI if an IP was scanned."),
    ("not TLS", ["not with tls", "no tls response"],
     "The port answers the connection but speaks no TLS.",
     "Confirm the protocol; this is recorded as 'not TLS', not as a failure."),
]


def classify_failure(reason: str) -> tuple[str, str, str]:
    """(cause, meaning, what_to_do) for one failure reason string. Unknown causes keep their raw text."""
    r = (reason or "").lower()
    for cause, needles, meaning, todo in CAUSE_MAP:
        if any(n in r for n in needles):
            return cause, meaning, todo
    return "other", "The raw error did not match a known cause.", "Inspect the raw reason in the CSV/JSON export."


def _cn_of(dn: str) -> str:
    m = re.search(r"CN\s*=\s*([^,]+)", dn or "")
    return m.group(1).strip() if m else (dn or "")


def _norm_title(title: str) -> str:
    """Strip per-asset suffixes and parenthetical detail so the same fact gets the same title:
    'Certificate signature algorithm (RSA/SHA-256) for CN=host' -> 'Certificate signature algorithm';
    'Cipher suites AES-256-GCM: bulk cipher AES (2 suites...)' -> 'Cipher suites AES-256-GCM: bulk cipher AES';
    'SSH host-key algorithm advertised: rsa-sha2-256' -> 'SSH host-key algorithm advertised'
    (the stripped value is kept in Group.values, never lost)."""
    t = re.sub(r"\s*for\s+CN=.*$", "", title or "")
    t = re.sub(r"\s*\([^)]*\)\s*$", "", t).strip()
    return t


def _title_value(title: str) -> str:
    """The trailing ': value' variant of a title ('advertised: rsa-sha2-256' -> 'rsa-sha2-256'),
    when it is short enough to be a value rather than a sentence. Empty when there is none."""
    t = _norm_title(title)
    m = re.search(r":\s*([^:]{1,60})$", t)
    return m.group(1).strip() if m else ""


def _base_title(title: str) -> str:
    v = _title_value(title)
    t = _norm_title(title)
    return t[: len(t) - len(v) - 1].strip().rstrip(":").strip() if v else t


@dataclass
class Occurrence:
    asset_id: str
    asset_name: str
    location: str
    tier: str
    evidence: str
    methods: list[str] = field(default_factory=list)


@dataclass
class Group:
    key: tuple
    tier: str                      # worst occurrence tier
    title: str                      # plain-language, asset-independent
    track: str
    algorithm: str
    purpose: str
    category: str
    why: list[str]                 # reasons of the worst occurrence
    recommendation: str
    remediation_owner: str
    actionability: str
    needs_context: bool
    evidence_qualities: Counter = field(default_factory=Counter)
    limitations: list[str] = field(default_factory=list)
    occurrences: list[Occurrence] = field(default_factory=list)
    finding_ids: set = field(default_factory=set)   # every finding that rolled into this group - nothing is lost
    values: list[str] = field(default_factory=list)  # stripped ': value' variants (e.g. advertised algorithms), kept visible

    @property
    def affected(self) -> list[str]:
        seen, out = set(), []
        for o in self.occurrences:
            if o.asset_name not in seen:
                seen.add(o.asset_name)
                out.append(o.asset_name)
        return out

    @property
    def display_title(self) -> str:
        """Title with the stripped ': value' variants re-attached ('advertised: a, b') - the old
        merged-value view, now as part of the fact/occurrence model. Values are never dropped."""
        return self.title + (": " + ", ".join(sorted(self.values)) if self.values else "")


@dataclass
class CertRow:
    name: str                      # readable: common name
    role: str                      # root / intermediate / leaf / certificate
    issuer_cn: str
    valid_until: str
    serial: str
    subject: str                   # full DN (details/CSV)
    trust_status: str
    tier: str
    remediation_owner: str
    endpoints: list[str]


def _cert_role(f) -> str:
    tags = set(f.attrs.get("trust_tags") or [])
    return "root" if "root_ca" in tags else "intermediate" if "intermediate_ca" in tags else "leaf"


def _fact_key(f, a) -> tuple:
    """Deterministic identity of the underlying fact. Certificate findings group by what determines
    the ACTION (algorithm, role, trust status, signature hash/key size) - so the same intermediate CA
    presented by 40 endpoints is ONE group, and 210 leaf certificates with the same signature scheme
    are ONE planning row. Per-certificate identity (serial, full DN) lives in the certificate TABLE
    and the exports, never lost. Severity-relevant parameters stay in the key, so a SHA-1-signed
    certificate never hides inside a SHA-256 group."""
    if f.category in ("certificate", "trust_store"):
        param = str(f.params.get("hash") or f.params.get("key_bits") or f.params.get("curve") or "")
        return ("cert", f.algorithm, f.purpose.split("|")[0], _cert_role(f), str(f.attrs.get("trust_status") or "not_checked"), param)
    return ("finding", f.category, f.algorithm, f.purpose.split("|")[0], _base_title(f.title))


def _first_or(lst, default=""):
    return lst[0] if lst else default


def build_groups(run: RunResult) -> list[Group]:
    """Group every finding occurrence by its fact. Two methods seeing the same fact on the same
    asset merge into ONE occurrence with both methods kept (a disagreement would stay visible
    as two evidence entries)."""
    rows = {r["finding_id"]: r for r in core.inventory_rows(run)}
    groups: dict[tuple, Group] = {}
    per_asset: dict[tuple, dict[str, Occurrence]] = {}
    for f in run.findings.values():
        r = rows.get(f.id)
        if r is None:
            continue
        a = run.assets.get(f.asset_id)
        key = _fact_key(f, a)
        g = groups.get(key)
        if g is None:
            recs = f.recommendations or []
            title = _base_title(f.title) or f.title
            if key[0] == "cert":
                title = f"{title} - {key[3]} certificate"
            g = groups[key] = Group(key=key, tier=(f.priority or {}).get("tier", "P4"),
                                    title=title, track=(f.priority or {}).get("track", ""),
                                    algorithm=f.algorithm, purpose=f.purpose, category=f.category,
                                    why=list((f.priority or {}).get("reasons") or []),
                                    recommendation=_first_or([x.get("action") for x in recs]),
                                    remediation_owner=str(f.attrs.get("remediation_owner") or ""),
                                    actionability=(f.priority or {}).get("actionability", "unknown"),
                                    needs_context=bool((f.priority or {}).get("needs_context")))
        else:
            if TIER_ORDER.get((f.priority or {}).get("tier", "P4"), 9) < TIER_ORDER.get(g.tier, 9):
                # a worse occurrence becomes the group's face: tier, reasons and recommendation follow it
                g.tier = (f.priority or {}).get("tier", g.tier)
                g.why = list((f.priority or {}).get("reasons") or g.why)
                g.recommendation = _first_or([x.get("action") for x in (f.recommendations or [])], g.recommendation)
        g.evidence_qualities[f.evidence_quality] += 1
        g.finding_ids.add(f.id)
        v = _title_value(f.title)
        if v and v not in g.values:
            g.values.append(v)
        for lim in sorted({l for e in f.evidence for l in e.limitations}):
            if lim not in g.limitations:
                g.limitations.append(lim)
        occ_key = f.asset_id
        occ = per_asset.setdefault(key, {}).get(occ_key)
        if occ is None:
            # for certificate findings the actionable "affected asset" is the ENDPOINT that presented
            # the certificate (its parent), not the per-endpoint certificate asset itself
            name = r["asset_name"]
            if f.category in ("certificate", "trust_store") and a is not None and a.parent_id:
                par = run.assets.get(a.parent_id)
                if par is not None:
                    name = par.name
            occ = Occurrence(asset_id=f.asset_id, asset_name=name, location=f.first_location,
                             tier=(f.priority or {}).get("tier", "P4"), evidence=f.evidence_quality,
                             methods=sorted(f.methods))
            per_asset[key][occ_key] = occ
            g.occurrences.append(occ)
        else:
            for m in sorted(f.methods):
                if m not in occ.methods:
                    occ.methods.append(m)
    for g in groups.values():
        g.occurrences.sort(key=lambda o: (TIER_ORDER.get(o.tier, 9), o.asset_name))
    return sorted(groups.values(), key=lambda g: (TIER_ORDER.get(g.tier, 9), -len(g.affected), g.title))


def build_cert_table(run: RunResult) -> list[CertRow]:
    """ONE row per distinct certificate (by serial+subject), never one per presenting endpoint."""
    rows = {r["finding_id"]: r for r in core.inventory_rows(run)}
    certs: dict[tuple, CertRow] = {}
    for f in run.findings.values():
        if f.category not in ("certificate", "trust_store"):
            continue
        serial, subject = str(f.attrs.get("serial") or ""), str(f.attrs.get("subject") or "")
        if not serial and not subject:
            continue
        key = (serial, subject)
        a = run.assets.get(f.asset_id)
        endpoint = ""
        if a is not None and a.parent_id:
            par = run.assets.get(a.parent_id)
            endpoint = par.name if par else ""
        c = certs.get(key)
        tier = (f.priority or {}).get("tier", "P4")
        if c is None:
            tags = set(f.attrs.get("trust_tags") or [])
            role = "root" if "root_ca" in tags else "intermediate" if "intermediate_ca" in tags else "leaf"
            c = certs[key] = CertRow(name=_cn_of(subject) or serial[:12], role=role, issuer_cn=_cn_of(str(f.attrs.get("issuer") or "")),
                                     valid_until=str(f.attrs.get("not_after") or "")[:10], serial=serial, subject=subject,
                                     trust_status=str(f.attrs.get("trust_status") or "not_checked"), tier=tier,
                                     remediation_owner=str(f.attrs.get("remediation_owner") or ""), endpoints=[])
        if TIER_ORDER.get(tier, 9) < TIER_ORDER.get(c.tier, 9):
            c.tier = tier
        if endpoint and endpoint not in c.endpoints:
            c.endpoints.append(endpoint)
    for c in certs.values():
        c.endpoints.sort()
    return sorted(certs.values(), key=lambda c: (TIER_ORDER.get(c.tier, 9), c.role, c.name))


def build_coverage_causes(run: RunResult) -> list[dict]:
    """Every not-reached / partial asset appears in EXACTLY ONE cause bucket (or 'other'),
    with the raw reason kept for the CSV/JSON."""
    reasons: dict[str, set[str]] = {}
    meta: dict[str, dict] = {}
    for aid, a in run.assets.items():
        st = run.statuses.get(aid, {}).get("status", "unknown")
        if st in ("assessed",) or a.type in ("certificate", "k8s_resource", "k8s_workload"):
            continue
        det = run.statuses.get(aid, {}).get("detail", {})
        if det.get("inherited_from"):
            continue
        probs = det.get("problems") or []
        raw = "; ".join(p.get("reason", "") for p in probs[:3]) or st
        cause, meaning, todo = classify_failure(raw)
        reasons.setdefault(cause, set()).add(a.name)
        meta[cause] = {"meaning": meaning, "todo": todo}
    out = []
    for cause in sorted(reasons, key=lambda c: -len(reasons[c])):
        out.append({"cause": cause, "count": len(reasons[cause]), "meaning": meta[cause]["meaning"],
                    "what_to_do": meta[cause]["todo"], "assets": sorted(reasons[cause])})
    return out


@dataclass
class ReportModel:
    run: RunResult
    groups: list[Group]
    certs: list[CertRow]
    causes: list[dict]
    counts: dict
    hybrid_endpoints: list[str]

    def groups_by_tier(self, *tiers: str) -> list[Group]:
        return [g for g in self.groups if g.tier in tiers]

    def tier_table(self) -> list[tuple]:
        """(tier, distinct groups, affected endpoints) - occurrences are NEVER presented as risks."""
        out = []
        for t in ("P0", "P1", "P2", "P3", "P4"):
            gs = self.groups_by_tier(t)
            eps = {o.asset_name for g in gs for o in g.occurrences}
            out.append((t, len(gs), len(eps)))
        return out


def build_model(run: RunResult) -> ReportModel:
    groups = build_groups(run)
    certs = build_cert_table(run)
    causes = build_coverage_causes(run)
    by_type: Counter = Counter(a.type for a in run.assets.values())
    cov: Counter = Counter((run.statuses.get(a.id, {}).get("status", "unknown")) for a in run.assets.values()
                          if a.type in ("host", "network_endpoint"))
    hybrid = sorted({o.asset_name for g in groups if g.algorithm in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
                     and g.track == "quantum_migration" and "key_establishment" in g.purpose
                     for o in g.occurrences})
    assessed_eps = cov.get("assessed", 0)
    counts = {"assets_by_type": dict(by_type), "endpoint_coverage": dict(cov), "assessed_endpoints": assessed_eps,
              "findings": len(run.findings), "groups": len(groups),
              "unknown_hndl_kex": sum(1 for g in groups if g.needs_context)}
    return ReportModel(run=run, groups=groups, certs=certs, causes=causes, counts=counts, hybrid_endpoints=hybrid)
