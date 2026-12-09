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


def _org_of(dn: str) -> str:
    m = re.search(r"O\s*=\s*([^,]+)", dn or "")
    return m.group(1).strip() if m else ""


def _norm_title(title: str) -> str:
    """Strip per-asset suffixes and parenthetical detail so the same fact gets the same title.
    The trailing-parenthetical strip handles NESTED parens - real titles contain 'suite(s): ...'
    and a naive [^)]* stops at the ')' inside 'suite(s)' and fails to strip anything."""
    t = re.sub(r"\s*for\s+CN=.*$", "", title or "")
    t = re.sub(r"\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*$", "", t).strip()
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
    detail: str = ""       # extra context (e.g. the certificate name inside an aggregated leaf group)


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
    evidence_endpoints: Counter = field(default_factory=Counter)   # evidence level -> DISTINCT ENDPOINT count (never findings)
    limitations: list[str] = field(default_factory=list)
    occurrences: list[Occurrence] = field(default_factory=list)
    finding_ids: set = field(default_factory=set)   # every finding that rolled into this group - nothing is lost
    values: list[str] = field(default_factory=list)  # stripped ': value' variants (e.g. advertised algorithms), kept visible
    algorithms: list[str] = field(default_factory=list)  # certificate groups: the merged findings' algorithm labels
    hndl: str = "unknown"                          # worst occurrence's HNDL level (roadmap phases)
    readiness: str = ""                            # worst occurrence's migration readiness (roadmap phases)
    unresolved: bool = False                       # unknown algorithm (roadmap phase 5)
    cert_count: int = 0                            # aggregated leaf groups: number of DISTINCT certificates
    cert_names: list[str] = field(default_factory=list)   # aggregated leaf groups: readable certificate names (capped)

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


def _algo_family(f) -> str:
    """Algorithm FAMILY for leaf aggregation: the signature and public-key findings of one
    certificate are aspects of the same family (RSA sig + RSA key = one 'RSA' group)."""
    a = f.algorithm
    return {"EC-KEYTYPE": "EC", "ECDSA": "EC"}.get(a, a)


def _fact_key(f, a) -> tuple:
    """Deterministic identity of the underlying fact. CA certificates (root/intermediate) group
    PER CERTIFICATE (serial + subject): one group = exactly one certificate, merging its signature
    and public-key findings, so titles, reasons (validity) and tiers always match that certificate.
    LEAF certificates - the organisation's own, dozens with the same scheme and the same action -
    aggregate into ONE group per (algorithm family, tier) - signature and public-key findings of
    the same certificates merge - with the certificate count in the title and per-certificate
    detail kept in the certificate table and the CSV. Everything else groups by
    category+algorithm+purpose+normalized title."""
    if f.category in ("certificate", "trust_store") and (f.attrs.get("serial") or f.attrs.get("subject")):
        if _cert_role(f) == "leaf":
            return ("certleaf", _algo_family(f), (f.priority or {}).get("tier", "P4"))
        return ("cert", str(f.attrs.get("serial") or ""), str(f.attrs.get("subject") or ""))
    return ("finding", f.category, f.algorithm, f.purpose.split("|")[0], _base_title(f.title))


def _algo_label(f) -> str:
    """Short per-finding algorithm label for certificate groups: 'signature RSA/SHA-256' or 'public key RSA 2048'."""
    if f.params.get("hash"):
        return f"signature {f.algorithm}/{f.params['hash']}"
    if f.params.get("key_bits") or f.params.get("curve"):
        bits = f" {f.params['key_bits']}" if f.params.get("key_bits") else ""
        curve = f" {f.params['curve']}" if f.params.get("curve") else ""
        return f"public key {f.algorithm}{bits}{curve}"
    return f"{'signature' if 'signature' in f.purpose.split('|') else 'public key'} {f.algorithm}"


def _first_or(lst, default=""):
    return lst[0] if lst else default


def build_groups(run: RunResult) -> list[Group]:
    """Group every finding occurrence by its fact. Two methods seeing the same fact on the same
    asset merge into ONE occurrence with both methods kept (a disagreement would stay visible
    as two evidence entries)."""
    rows = {r["finding_id"]: r for r in core.inventory_rows(run)}
    groups: dict[tuple, Group] = {}
    per_asset: dict[tuple, dict[str, Occurrence]] = {}
    ev_endpoints: dict[tuple, dict[str, set]] = {}      # key -> endpoint name -> evidence levels seen there
    leaf_certs: dict[tuple, set] = {}                   # aggregated leaf key -> distinct (serial, subject)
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
                # one group = exactly ONE certificate: readable name (CN, else organisation), never a raw DN slice
                subject = key[2]
                readable = _cn_of(subject) or _org_of(subject) or key[1][:12]
                title = f"Certificate {readable} - {_cert_role(f)} CA"
            elif key[0] == "certleaf":
                # aggregated: the certificate count is appended after the loop
                title = f"Leaf certificates - {key[1]}"   # key[1] = algorithm family; the count is appended after the loop
            g = groups[key] = Group(key=key, tier=(f.priority or {}).get("tier", "P4"),
                                    title=title, track=(f.priority or {}).get("track", ""),
                                    algorithm=f.algorithm, purpose=f.purpose, category=f.category,
                                    why=list((f.priority or {}).get("reasons") or []),
                                    recommendation=_first_or([x.get("action") for x in recs]),
                                    remediation_owner=str(f.attrs.get("remediation_owner") or ""),
                                    actionability=(f.priority or {}).get("actionability", "unknown"),
                                    needs_context=bool((f.priority or {}).get("needs_context")),
                                    hndl=f.hndl.level, readiness=f.migration_readiness.level,
                                    unresolved=(f.algorithm == "UNKNOWN" or f.status == "unresolved"))
            if key[0] in ("cert", "certleaf"):
                g.algorithms.append(_algo_label(f))
        else:
            if TIER_ORDER.get((f.priority or {}).get("tier", "P4"), 9) < TIER_ORDER.get(g.tier, 9):
                # a worse occurrence becomes the group's face: tier, reasons and recommendation follow it
                g.tier = (f.priority or {}).get("tier", g.tier)
                g.why = list((f.priority or {}).get("reasons") or g.why)
                g.recommendation = _first_or([x.get("action") for x in (f.recommendations or [])], g.recommendation)
                g.hndl, g.readiness = f.hndl.level, f.migration_readiness.level
                g.unresolved = g.unresolved or (f.algorithm == "UNKNOWN" or f.status == "unresolved")
            if key[0] in ("cert", "certleaf"):
                lbl = _algo_label(f)
                if lbl not in g.algorithms:
                    g.algorithms.append(lbl)
        g.evidence_qualities[f.evidence_quality] += 1
        g.finding_ids.add(f.id)
        v = _title_value(f.title)
        if v and v not in g.values:
            g.values.append(v)
        for lim in sorted({l for e in f.evidence for l in e.limitations}):
            if lim not in g.limitations:
                g.limitations.append(lim)
        # evidence counted per DISTINCT ENDPOINT, never per finding (a merged sig+pubkey pair is one endpoint)
        ep_name = r["asset_name"]
        if f.category in ("certificate", "trust_store") and a is not None and a.parent_id:
            par = run.assets.get(a.parent_id)
            if par is not None:
                ep_name = par.name
        ev_endpoints.setdefault(key, {}).setdefault(ep_name, set()).add(f.evidence_quality)
        if key[0] == "certleaf":
            leaf_certs.setdefault(key, set()).add((str(f.attrs.get("serial") or ""), str(f.attrs.get("subject") or "")))
        occ_key = f.asset_id
        occ = per_asset.setdefault(key, {}).get(occ_key)
        if occ is None:
            # for certificate findings the actionable "affected asset" is the ENDPOINT that presented
            # the certificate (its parent), not the per-endpoint certificate asset itself
            name = ep_name
            detail = ""
            if key[0] == "certleaf":
                subject = str(f.attrs.get("subject") or "")
                detail = _cn_of(subject) or _org_of(subject) or str(f.attrs.get("serial") or "")[:12]
            occ = Occurrence(asset_id=f.asset_id, asset_name=name, location=f.first_location,
                             tier=(f.priority or {}).get("tier", "P4"), evidence=f.evidence_quality,
                             methods=sorted(f.methods), detail=detail)
            per_asset[key][occ_key] = occ
            g.occurrences.append(occ)
        else:
            for m in sorted(f.methods):
                if m not in occ.methods:
                    occ.methods.append(m)
    for g in groups.values():
        g.occurrences.sort(key=lambda o: (TIER_ORDER.get(o.tier, 9), o.asset_name))
        # evidence per DISTINCT ENDPOINT (never per finding): each level counts endpoints where it was seen
        for eps in ev_endpoints.get(g.key, {}).values():
            for lvl in eps:
                g.evidence_endpoints[lvl] += 1
        if g.key[0] == "certleaf":
            g.cert_count = len(leaf_certs.get(g.key, set()))
            g.title = f"{g.title} ({g.cert_count} certificate{'s' if g.cert_count != 1 else ''})"
            g.cert_names = sorted({_cn_of(s) or _org_of(s) or (sr or "")[:12] for sr, s in leaf_certs.get(g.key, set())})[:10]
    # actionable groups (yes_*) rank BEFORE not-actionable-by-you items (no_third_party) within a tier,
    # so TLS 1.0/3DES config fixes are never buried under CA-chain items
    act_rank = {"yes_config_change": 0, "yes_replace_or_reissue": 0, "none_yet_no_deployable_standard": 1, "unknown": 1, "no_third_party": 2}
    return sorted(groups.values(), key=lambda g: (TIER_ORDER.get(g.tier, 9), act_rank.get(g.actionability, 1), -len(g.affected), g.title))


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
    """Every not-reached / partial ENDPOINT appears in EXACTLY ONE cause bucket. A host/domain whose
    coverage is a ROLLUP of its probed ports (the hub derives it from the endpoint children, with the
    generic 'probe did not complete') is never listed separately: the probed child carries the
    specific cause, so a host is never counted twice (once as a domain rollup and once as its
    endpoint under the real cause)."""
    def candidate(aid, a) -> bool:
        st = run.statuses.get(aid, {}).get("status", "unknown")
        return st != "assessed" and a.type not in ("certificate", "k8s_resource", "k8s_workload")

    kids_of: dict[str, list] = {}
    for a in run.assets.values():
        if a.parent_id:
            kids_of.setdefault(a.parent_id, []).append(a.id)
    endpoint_names = {a.name for a in run.assets.values() if a.type == "network_endpoint"}
    reasons: dict[str, set[str]] = {}
    meta: dict[str, dict] = {}
    for aid, a in run.assets.items():
        if not candidate(aid, a):
            continue
        det = run.statuses.get(aid, {}).get("detail", {})
        if det.get("inherited_from"):
            continue
        # represented by a probed child? the child's specific cause says it; a rollup adds nothing
        if any(candidate(k, run.assets[k]) for k in kids_of.get(aid, [])):
            continue
        # the hub's HOST/SUBDOMAIN ROLLUP record (problems shaped 'port N' with the generic
        # 'probe did not complete') duplicates the endpoint's specific cause - skip it when the
        # probed endpoint exists in the run; the endpoint row carries the real cause
        probs = det.get("problems") or []
        if any(str(p.get("method", "")).startswith("port ") for p in probs):
            ports = [str(p.get("method", "")).replace("port ", "") for p in probs]
            if any(f"{a.name}:{p}" in endpoint_names for p in ports):
                continue
        raw = "; ".join(p.get("reason", "") for p in probs[:3]) or run.statuses.get(aid, {}).get("status", "unknown")
        cause, meaning, todo = classify_failure(raw)
        reasons.setdefault(cause, set()).add(a.name)
        meta[cause] = {"meaning": meaning, "todo": todo}
    out = []
    for cause in sorted(reasons, key=lambda c: -len(reasons[c])):
        out.append({"cause": cause, "count": len(reasons[cause]), "meaning": meta[cause]["meaning"],
                    "what_to_do": meta[cause]["todo"], "assets": sorted(reasons[cause])})
    return out


def roadmap_phases(m: "ReportModel") -> list[dict]:
    """Roadmap phases computed from the SAME groups as every other section, so the counts can never
    disagree with the findings sections. Each phase lists GROUPS (readable titles, affected-endpoint
    counts), never per-host rows; an empty phase says WHY."""
    g = m.groups
    classical = [x for x in g if x.track == "classical_hygiene" and x.tier in ("P0", "P1", "P2")]
    kex_ranked = [x for x in g if "key_establishment" in x.purpose.split("|") and x.track == "quantum_migration"
                  and x.hndl in ("high", "critical", "medium") and x.tier in ("P1", "P2")]
    kex_unknown = [x for x in g if x.needs_context]
    sigs = [x for x in g if "signature" in x.purpose.split("|") and x.track == "quantum_migration" and x.tier in ("P1", "P2", "P3")]
    blocked = [x for x in g if x.readiness.startswith(("classical_blocked", "classical_requires_stack_upgrade"))]
    unresolved = [x for x in g if x.unresolved]
    return [
        {"phase": 0, "name": "Fix classical weaknesses (independent of quantum migration)", "groups": classical,
         "deps": ["change windows", "client compatibility review"], "verify": ["re-scan and confirm the finding is resolved", "protocol/cipher probe after change"]},
        {"phase": 1, "name": "Close visibility gaps before deciding", "groups": [], "causes": m.causes,
         "empty_why": "every endpoint in scope was reached by the methods that apply to it" if not m.causes else None,
         "deps": ["credentials/authorisation for active probing, node access, cloud exports", "asset owners"],
         "verify": ["coverage report shows status 'assessed' for the asset or a documented reason it cannot be"]},
        {"phase": 2, "name": "Protect long-lived confidentiality first (harvest-now-decrypt-later): hybrid key establishment", "groups": kex_ranked,
         "empty_why": (f"{len(kex_unknown)} key-establishment group(s) have unknown retention/sensitivity, so none were ranked into this phase; "
                       "record the data's retention period and sensitivity to rank them.") if not kex_ranked else None,
         "deps": ["PQC-capable TLS/SSH/VPN stack versions", "client support (negotiation falls back to classical)", "middlebox/handshake-size compatibility"],
         "verify": ["active probe shows a hybrid group negotiated (observed_in_use)", "fallback behaviour tested"]},
        {"phase": 3, "name": "Plan signatures, PKI and code-signing migration (long-lived trust anchors need lead time)", "groups": sigs,
         "deps": ["CA/PKI and HSM support for PQ or composite signatures", "relying-party validators", "trust-store distribution"],
         "verify": ["test PQ/composite certificate validated by every relying party in non-production"]},
        {"phase": 4, "name": "Unblock vendor-, code- and stack-dependent items", "groups": blocked,
         "deps": ["vendor roadmaps/contracts", "code ownership", "platform upgrade plans"],
         "verify": ["vendor written confirmation of PQC support timeline", "code change merged and re-scanned"]},
        {"phase": 5, "name": "Resolve unknown/unidentified cryptography", "groups": unresolved,
         "deps": ["owners of the affected components"], "verify": ["algorithm identified and KB entry added or finding closed with evidence"]},
        {"phase": 6, "name": "Verify, monitor and re-scan", "groups": [],
         "deps": ["scheduled re-scans", "baseline comparison (pqc-atlas diff)"], "verify": ["migration metrics trend in the run history; regressions flagged by diff"]},
    ]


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
