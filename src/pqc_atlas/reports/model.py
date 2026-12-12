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

from .. import kb, risk
from ..run import RunResult
from ..risk import RULE_ORDER, SEVERITY_LABELS

# the tier labels (P0=Critical ... P4=Info) as seen by every renderer - one source
SEVERITY_LABELS_LOCAL = SEVERITY_LABELS

SEP = "\U0001F539"   # the endpoint-list separator (small blue diamond emoji)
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
     "The connection was neither accepted nor rejected within the time limit.",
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
    rule: str = ""                  # the severity-table rule that produced the tier (ordering)
    folded: list = field(default_factory=list)   # notes folded in from merged root-cause groups
    recommendation_target: str = ""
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
    names: list[str] = field(default_factory=list)          # certificate names presented (hostname-mismatch groups)
    deferred: bool = False                                 # not planned until the certificate identity problem is fixed

    @property
    def affected(self) -> list[str]:
        seen, out = set(), []
        for o in self.occurrences:
            if o.asset_name not in seen:
                seen.add(o.asset_name)
                out.append(o.asset_name)
        return out

    @property
    def count_values(self) -> list:
        """Value variants that are COUNTS ('5 suite(s) without forward secrecy'), not names: they
        belong in the evidence/detail, never repeated in the title."""
        import re as _re
        return [v for v in self.values if _re.match(r"^\d+\s+\w+\(s\)", v)]

    @property
    def title_values(self) -> list:
        """Value variants that are NAMES ('advertised: rsa-sha2-512, rsa-sha2-256') - these stay
        in the title; count-like values do not."""
        return [v for v in self.values if v not in self.count_values]

    @property
    def display_title(self) -> str:
        """Title with the stripped NAME-value variants re-attached ('advertised: a, b'); count-like
        values ('5 suite(s) ...') are NOT repeated in the title - they render in the evidence."""
        tv = self.title_values
        return self.title + (": " + ", ".join(sorted(tv)) if tv else "")


@dataclass
class CertRow:
    name: str                      # readable: common name
    role: str                      # root / intermediate / leaf / certificate
    issuer_cn: str
    valid_until: str
    serial: str
    subject: str                   # full DN (details/CSV)
    trust_status: str              # summary of trust_by_endpoint: trust belongs to a PRESENTED CHAIN,
                                   # and the same certificate can validate on one chain and fail on
                                   # another - never a single endpoint's answer for the certificate
    tier: str
    remediation_owner: str
    endpoints: list[str]
    mismatched: bool = False       # C9: does not cover the scanned hostname - NOT "yours"
    fake: bool = False             # C10: self-signed default/placeholder - NOT "yours"
    trust_by_endpoint: dict = field(default_factory=dict)   # endpoint/presentation -> trust status


def _trust_summary(by_endpoint: dict) -> str:
    """Trust status belongs to a PRESENTED CHAIN, not to the certificate identity: the same root CA
    can be 'confirmed_trusted' where its chain validated and 'not_trusted' where it did not. The
    row shows the per-presentation outcomes, never whichever endpoint came first."""
    if not by_endpoint:
        return "not_checked"
    vals = sorted(set(by_endpoint.values()))
    if len(vals) == 1:
        return vals[0]
    counts = Counter(by_endpoint.values())
    return ", ".join(f"{v} ({n} presentation{'s' if n != 1 else ''})" for v, n in sorted(counts.items()))


def _merge_counts(values) -> list:
    """'5 suite(s) without forward secrecy' and '6 suite(s) ...' (different endpoints) read as ONE line:
    '5-6 suite(s) ... (per endpoint)'. Values of another shape stay as they are."""
    import re as _re
    groups: dict = {}
    order: list = []
    for v in sorted(values):
        m = _re.match(r"^(\d+)\s+(.*)$", v)
        key = m.group(2) if m else v
        if key not in groups:
            groups[key] = []
            order.append(key)
        if m:
            groups[key].append(int(m.group(1)))
    out = []
    for key in order:
        nums = groups[key]
        if not nums:
            out.append(key)
        elif min(nums) == max(nums):
            out.append(f"{nums[0]} {key}")
        else:
            out.append(f"{min(nums)}-{max(nums)} {key} (varies per endpoint)")
    return out


def _cert_role(f) -> str:
    tags = set(f.attrs.get("trust_tags") or [])
    return "root" if "root_ca" in tags else "intermediate" if "intermediate_ca" in tags else "leaf"


def _algo_family(f) -> str:
    """Algorithm FAMILY for leaf aggregation: the signature and public-key findings of one
    certificate are aspects of the same family (RSA sig + RSA key = one 'RSA' group)."""
    a = f.algorithm
    return {"EC-KEYTYPE": "EC", "ECDSA": "EC"}.get(a, a)


def _is_fake_leaf(f) -> bool:
    """A self-signed NON-CA certificate is a default/placeholder certificate. Derived from stored
    attrs when possible (older scans lack the explicit flag) so existing data benefits too."""
    return bool(f.attrs.get("self_signed_leaf") or (f.attrs.get("self_signed") and not f.attrs.get("is_ca")))


def _fact_signature(f) -> tuple:
    """The fact-distinguishing parameters of a finding (same fields the pipeline fingerprints on).
    Two findings with a different signature are DIFFERENT facts and must never share a group -
    otherwise one endpoint's RSA-1024 would be shown as another endpoint's RSA-2048."""
    keep = ("key_bits", "curve", "mode", "hash", "parameter_set", "padding", "group", "version")
    return tuple((k, str(f.params[k])) for k in sorted(f.params) if k in keep and f.params[k] is not None)


def _leaf_problem_title(g: "Group", certs: set, findings: dict) -> str:
    """A leaf-certificate group title that states the ACTUAL problem and names the certificate -
    never a family label like 'Leaf certificates - RSA' (two different problems must never share
    a title). Derived from the group's own findings: nothing invented."""
    count = f" ({len(certs)} certificate{'s' if len(certs) != 1 else ''})" if len(certs) > 1 else ""
    weak_bits = weak_hash = None
    algos = []
    for fid in g.finding_ids:
        f = findings.get(fid)
        if f is None:
            continue
        if f.algorithm not in algos:
            algos.append(f.algorithm)
        weak, _why = risk.weak_classical_key(f)
        if weak and weak_bits is None:
            weak_bits = (f.algorithm, f.params.get("key_bits"))
        if f.params.get("hash") in ("SHA-1", "MD5", "MD2", "MD4") and weak_hash is None:
            weak_hash = f.params["hash"]
    # titles never list certificate names (the names are evidence); they state the actual problem
    if weak_bits:
        return f"{weak_bits[0]} {weak_bits[1]}-bit key{count}"
    if weak_hash:
        return f"{weak_hash} signed certificate{count}"
    algo = algos[0] if algos else "Certificate"
    algo = _ALGO_LABEL.get(algo, algo)
    return f"{algo} certificate (quantum-vulnerable){count}"


def _fact_key(f, a) -> tuple:
    """Deterministic identity of the underlying fact. CA certificates (root/intermediate) group
    PER CERTIFICATE (serial + subject): one group = exactly one certificate, merging its signature
    and public-key findings, so titles, reasons (validity) and tiers always match that certificate.
    LEAF certificates - the organisation's own, dozens with the same scheme and the same action -
    aggregate into ONE group per (algorithm family, tier, weak-key class, identity status) -
    signature, public-key and handshake-signature findings of the same certificates merge - with
    the certificate count in the title and per-certificate detail kept in the certificate table
    and the CSV. A HANDSHAKE signature (CertificateVerify / ServerKeyExchange) is the certificate
    key in use: it routes into the certificate's own group, never a separate finding. Everything
    else groups by category+algorithm+purpose+normalized title+severity+fact signature: occurrences
    with a DIFFERENT severity or a DIFFERENT fact (e.g. RSA-1024 vs RSA-2048) never share a group,
    so a group's tier, why and recommendation always hold for every endpoint it lists."""
    tier = (f.priority or {}).get("tier", "P4")
    if f.attrs.get("handshake_signature") and (f.attrs.get("serial") or f.attrs.get("subject")):
        # the handshake signature IS the certificate key in use: it belongs to the certificate's
        # own signature planning item (or the weak-key finding), never a separate finding
        weak, _why = risk.weak_classical_key(f)
        return ("certleaf", tier, _algo_family(f), "weak" if weak else "ok", str(f.attrs.get("cert_identity") or ""))
    if f.category in ("certificate", "trust_store") and (f.attrs.get("serial") or f.attrs.get("subject")):
        if _is_fake_leaf(f):
            # C10: default/placeholder certificates group by issuer+subject (their own groups,
            # never merged into the organisation's "Leaf certificates")
            return ("certfake", tier, str(f.attrs.get("issuer") or ""), str(f.attrs.get("subject") or ""))
        if f.attrs.get("covers_hostname") is False:
            # C9: a certificate that does not cover the scanned hostname is not the organisation's
            # properly-operated certificate either - its own group, never called "yours"
            return ("certmismatch", tier, str(f.attrs.get("serial") or ""), str(f.attrs.get("subject") or ""))
        if _cert_role(f) == "leaf":
            # weak keys must never merge with acceptable keys even at equal severity: the weak-key
            # class is part of the key; neither may a broken-identity certificate's planning items
            # merge with healthy certificates' (they fold into the identity finding instead)
            weak, _why = risk.weak_classical_key(f)
            return ("certleaf", tier, _algo_family(f), "weak" if weak else "ok", str(f.attrs.get("cert_identity") or ""))
        return ("cert", tier, str(f.attrs.get("serial") or ""), str(f.attrs.get("subject") or ""))
    return ("finding", tier, f.category, f.algorithm, f.purpose.split("|")[0], _base_title(f.title), _fact_signature(f))


def _algo_label(f) -> str:
    """Short per-finding algorithm label for certificate groups: 'signature RSA/SHA-256',
    'public key RSA 2048' or 'handshake signature RSA'."""
    if f.attrs.get("handshake_signature"):
        return f"handshake signature {f.algorithm}"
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
            _val = _title_value(f.title)
            _labelled = bool((kb.get(f.algorithm) or {}).get("label")) if f.algorithm else False
            if f.algorithm and not _labelled and f.algorithm.lower() not in title.lower() and f.algorithm.lower() not in _val.lower():
                # distinguishable (two 'CertificateVerify signature' groups show RSA vs ECDSA); case-insensitive
                # ('x25519' vs 'X25519'); never duplicate when the stripped ': value' already IS the algorithm.
                # The key size is part of the suffix: RSA-1024 and RSA-2048 are different facts and
                # must never share a display title.
                extra = f.algorithm
                bits = f.params.get("key_bits")
                if isinstance(bits, int):
                    extra += f" {bits}-bit"
                title = f"{title} ({extra})"
            if key[0] == "cert":
                # one group = exactly ONE certificate: readable name (CN, else organisation), never a raw DN slice
                subject = key[3]
                readable = _cn_of(subject) or _org_of(subject) or key[2][:12]
                title = f"Certificate {readable} - {_cert_role(f)} CA"
            elif key[0] == "certleaf":
                # placeholder: the problem-specific title (weak key / weak signature hash /
                # quantum-vulnerable, naming the certificate) is built after the loop
                title = "Leaf certificates"
            elif key[0] == "certfake":
                # no certificate names in titles (they are evidence, in g.names)
                title = "Default or self-signed certificate"
            elif key[0] == "certmismatch":
                title = "Certificate does not cover the scanned hostname"
            g = groups[key] = Group(key=key, tier=(f.priority or {}).get("tier", "P4"),
                                    title=title, track=(f.priority or {}).get("track", ""),
                                    algorithm=f.algorithm, purpose=f.purpose, category=f.category,
                                    why=list((f.priority or {}).get("reasons") or []),
                                    recommendation=_first_or([x.get("action") for x in recs]),
                                    recommendation_target=_first_or([x.get("target") for x in recs if x.get("target") not in (None, "n/a (positive observation)")]),
                                    remediation_owner=str(f.attrs.get("remediation_owner") or ""),
                                    actionability=(f.priority or {}).get("actionability", "unknown"),
                                    needs_context=bool((f.priority or {}).get("needs_context")),
                                    rule=(f.priority or {}).get("rule", ""),
                                    hndl=f.hndl.level, readiness=f.migration_readiness.level,
                                    unresolved=(f.algorithm == "UNKNOWN" or f.status == "unresolved"),
                                    deferred=key[0] in ("certfake", "certmismatch"))
            if key[0] in ("cert", "certleaf", "certfake", "certmismatch"):
                g.algorithms.append(_algo_label(f))
        else:
            if TIER_ORDER.get((f.priority or {}).get("tier", "P4"), 9) < TIER_ORDER.get(g.tier, 9):
                # a worse occurrence becomes the group's face: tier, reasons and recommendation follow it
                g.tier = (f.priority or {}).get("tier", g.tier)
                g.track = (f.priority or {}).get("track", g.track)
                g.rule = (f.priority or {}).get("rule", g.rule)
                g.actionability = (f.priority or {}).get("actionability", g.actionability)
                g.remediation_owner = str(f.attrs.get("remediation_owner") or g.remediation_owner)
                g.why = list((f.priority or {}).get("reasons") or g.why)
                g.recommendation = _first_or([x.get("action") for x in (f.recommendations or [])], g.recommendation)
                g.recommendation_target = _first_or([x.get("target") for x in (f.recommendations or []) if x.get("target") not in (None, "n/a (positive observation)")], g.recommendation_target)
                g.hndl, g.readiness = f.hndl.level, f.migration_readiness.level
                g.unresolved = g.unresolved or (f.algorithm == "UNKNOWN" or f.status == "unresolved")
            if key[0] in ("cert", "certleaf", "certfake", "certmismatch"):
                lbl = _algo_label(f)
                if lbl not in g.algorithms:
                    g.algorithms.append(lbl)
        g.evidence_qualities[f.evidence_quality] += 1
        g.finding_ids.add(f.id)
        if key[0] == "finding":
            # ': value' variants re-attach in the display title - for certificate groups only
            # (their titles are built from the facts, and a routed handshake scheme is not a title value)
            v = _title_value(f.title)
            if v and v not in g.values:
                g.values.append(v)
        for nm in (f.attrs.get("cert_names") or [])[:6]:
            if nm and nm not in g.names:
                g.names.append(nm)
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
            g.title = _leaf_problem_title(g, leaf_certs.get(g.key, set()), run.findings)
            g.cert_names = sorted({_cn_of(s) or _org_of(s) or (sr or "")[:12] for sr, s in leaf_certs.get(g.key, set())})[:10]
    # ordering: severity first, then the severity TABLE's rule order (expired and NULL first),
    # then the affected-endpoint count, then the title. Rule order comes from risk.SEVERITY_RULES,
    # the same table the engine and the documentation use.
    return sorted(groups.values(),
                  key=lambda g: (TIER_ORDER.get(g.tier, 9), RULE_ORDER.get(g.rule, 999), -len(g.affected), g.title))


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
                                     trust_status="", tier=tier,
                                     remediation_owner=str(f.attrs.get("remediation_owner") or ""), endpoints=[])
        # trust status per PRESENTATION (endpoint chain, or the file/host context for material on
        # disk): one certificate can appear in several chains with different trust outcomes
        presentation = endpoint or str(f.first_location or "").split("#")[0]
        ts = str(f.attrs.get("trust_status") or "not_checked")
        c.trust_by_endpoint.setdefault(presentation, ts)
        if TIER_ORDER.get(tier, 9) < TIER_ORDER.get(c.tier, 9):
            c.tier = tier
        if f.attrs.get("covers_hostname") is False:
            c.mismatched = True
        if _is_fake_leaf(f):
            c.fake = True
        if endpoint and endpoint not in c.endpoints:
            c.endpoints.append(endpoint)
    for c in certs.values():
        c.endpoints.sort()
        c.trust_status = _trust_summary(c.trust_by_endpoint)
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
    sigs = [x for x in g if "signature" in x.purpose.split("|") and x.track == "quantum_migration" and x.tier in ("P1", "P2", "P3") and not x.deferred]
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

    @property
    def mismatched_endpoints(self) -> set:
        """Endpoints that presented a certificate not covering their hostname: findings on these
        endpoints may belong to a server the organisation does not operate."""
        return {o.asset_name for g in self.groups if g.algorithm in ("CERT-HOSTNAME-MISMATCH", "CERT-DEFAULT-FAKE")
                for o in g.occurrences}

    def groups_by_tier(self, *tiers: str) -> list[Group]:
        return [g for g in self.groups if g.tier in tiers]

    def tier_table(self) -> list[tuple]:
        """(tier, label, distinct groups, affected endpoints) - occurrences are NEVER presented as risks.
        A tier that mixes actionable and third-party-tracked groups is SPLIT, so the headline is
        not dominated by CA items you cannot act on yourself. The label carries NO tier prefix:
        the renderers add the tier themselves (a label must never yield 'P3 - P3 - ...')."""
        out = []
        for t in ("P0", "P1", "P2", "P3", "P4"):
            gs = self.groups_by_tier(t)
            act = [g for g in gs if g.actionability.startswith("yes_")]
            trk = [g for g in gs if not g.actionability.startswith("yes_")]
            if act and trk:
                out.append((t, "actionable by you", len(act), len({o.asset_name for g in act for o in g.occurrences})))
                out.append((t, "tracked (third party)", len(trk), len({o.asset_name for g in trk for o in g.occurrences})))
            else:
                out.append((t, "", len(gs), len({o.asset_name for g in gs for o in g.occurrences})))
        return out


# ---------------------------------------------------------------- finding cards (one per group; MD/HTML/PDF parity)

# References per severity rule - only where they apply, never a generic dump.
RULE_REFERENCES = {
    "tls10-tls11": ["RFC 8996 (TLS 1.0 and 1.1 deprecated)", "NIST SP 800-52r2"],
    "sslv2-sslv3": ["NIST SP 800-52r2"],
    "rc4-3des": ["RFC 7465 (RC4 prohibited)", "NIST SP 800-52r2"],
    "hmac-md5": ["NIST SP 800-52r2"],
    "hmac-sha1": ["NIST SP 800-52r2"],
    "cbc-suites": ["NIST SP 800-52r2"],
    "static-rsa-key-transport": ["NIST SP 800-52r2"],
    "null-anon-export-cipher": ["NIST SP 800-52r2"],
    "hndl-high-key-establishment": ["NIST IR 8547", "FIPS 203 (ML-KEM)"],
    "hndl-medium-key-establishment": ["NIST IR 8547", "FIPS 203 (ML-KEM)"],
    "hndl-low-key-establishment": ["NIST IR 8547", "FIPS 203 (ML-KEM)"],
    "hndl-unknown-key-establishment": ["NIST IR 8547", "FIPS 203 (ML-KEM)"],
    "no-hybrid-external": ["NIST IR 8547", "FIPS 203 (ML-KEM)"],
    "long-lived-quantum-signature": ["NIST IR 8547", "FIPS 204 (ML-DSA)", "FIPS 205 (SLH-DSA)"],
    "quantum-signature-no-urgent-driver": ["NIST IR 8547", "FIPS 204 (ML-DSA)", "FIPS 205 (SLH-DSA)"],
    "pqc-non-nist-standard": ["FIPS 203 (ML-KEM)", "FIPS 204 (ML-DSA)"],
    "positive-observation": ["FIPS 203 (ML-KEM)"],
    "weak-classical-key": ["NIST SP 800-52r2"],
    "sha1-md5-certificate-signature": ["NIST SP 800-52r2"],
}

EFFORT_BY_ACTIONABILITY = {
    "yes_config_change": "Configuration change",
    "yes_replace_or_reissue": "Certificate / key reissue",
    "no_third_party": "Third-party dependency",
    "none_yet_no_deployable_standard": "Research required",
}

# One short imperative sentence per rule, used for the Top-actions list (never truncated with
# an ellipsis). Every sentence states the same action as the card's full remediation steps.
SHORT_ACTIONS = {
    "expired-certificate": "Renew the certificate now",
    "not-yet-valid-certificate": "Reissue the certificate with correct validity dates",
    "null-anon-export-cipher": "Disable NULL, anonymous and EXPORT cipher suites",
    "sslv2-sslv3": "Disable SSLv2 and SSLv3",
    "hostname-mismatch": "Serve a certificate that covers the scanned hostname",
    "self-signed-placeholder": "Serve a proper certificate for this hostname",
    "untrusted-chain": "Serve the complete chain from a CA your clients trust",
    "expires-14-days": "Renew the certificate before it expires",
    "expires-30-days": "Renew the certificate before it expires",
    "weak-classical-key": "Reissue with RSA >= 2048 or ECDSA P-256",
    "sha1-md5-certificate-signature": "Reissue the certificate signed with SHA-256 or stronger",
    "rc4-3des": "Disable RC4 and 3DES cipher suites",
    "hmac-md5": "Replace HMAC-MD5 with HMAC-SHA-256 or stronger",
    "tls10-tls11": "Disable TLS 1.0 and 1.1 in the server or CDN settings",
    "static-rsa-key-transport": "Disable static RSA key transport suites",
    "no-hybrid-external": "Enable a hybrid key exchange such as X25519MLKEM768",
    "hndl-high-key-establishment": "Move this data's key establishment to a hybrid group",
    "hndl-medium-key-establishment": "Plan hybrid key establishment for this data",
    "hndl-low-key-establishment": "Plan hybrid key establishment for this data",
    "long-lived-quantum-signature": "Plan the PKI or signing migration to ML-DSA",
    "quantum-signature-no-urgent-driver": "Plan the PKI or signing migration with the roadmap",
    "cbc-suites": "Disable CBC suites in favour of AEAD",
    "hmac-sha1": "Replace HMAC-SHA-1 with HMAC-SHA-256 or stronger",
    "unresolved-algorithm": "Identify the unresolved algorithm manually",
    "component-without-pqc-offering": "Upgrade the component to a PQC-capable release",
    "pqc-non-nist-standard": "Replace the pre-standard algorithm with the NIST-standardised one",
}


# Where the engine's generic recommendation is poor for a CERTIFICATE finding, the card uses this.
RULE_IMPACT = {
    "tls10-tls11": ["TLS 1.0 and TLS 1.1 are deprecated (RFC 8996): they use legacy constructions and no modern client needs them."],
}
RULE_REMEDIATION = {
    "tls10-tls11": ["Set the minimum supported TLS version to 1.2 (this disables TLS 1.0 and 1.1) in the server or CDN TLS settings"],
    "sha1-md5-certificate-signature": ["Reissue the certificate (and any intermediate CA you operate) so it is signed with SHA-256 or stronger, then deploy the new chain"],
}


def _short_action(c: "FindingCard") -> str:
    """One imperative sentence, never truncated. Falls back to the FIRST sentence of the card's
    own remediation text (no ellipsis, no invented summary)."""
    if c.rule in SHORT_ACTIONS:
        return SHORT_ACTIONS[c.rule]
    for step in c.remediation:
        first = re.split(r"(?<=[.!?])\s+", step.strip())[0]
        if first:
            return first
    return f"Review {c.title}"


def _effort_of(g: Group) -> str:
    if g.track == "quantum_migration" and g.tier in ("P0", "P1", "P2", "P3"):
        return "Migration project"
    return EFFORT_BY_ACTIONABILITY.get(g.actionability, "Assessment")


def _observed_values(m: "ReportModel", g: Group) -> list[str]:
    """The ACTUAL observed values behind one group - expiry dates, protocol versions, key sizes,
    suite names, certificate names, verify errors. Structured attrs and evidence detail only;
    never prose, never invented. Identical observations are listed ONCE with the number of
    endpoints they were seen on ('TLS 1.0 accepted by 47 endpoints'), never repeated per endpoint."""
    run = m.run
    seen: dict[str, set] = {}
    order: list[str] = []
    suites: dict[str, set] = {}
    for fid in sorted(g.finding_ids):
        f = run.findings.get(fid)
        if f is None:
            continue
        a, p = f.attrs, f.params
        asset = run.assets.get(f.asset_id)
        par = run.assets.get(asset.parent_id) if asset is not None and asset.parent_id else None
        ep = (par.name if par is not None else asset.name) if asset is not None else f.asset_id

        def add(txt):
            if txt:
                if txt not in seen:
                    seen[txt] = set()
                    order.append(txt)
                seen[txt].add(ep)
        if a.get("handshake_scheme"):
            add(a["handshake_scheme"])
        if f.algorithm == "CERT-EXPIRED":
            add(f"certificate expired on {a.get('expired_on', '?')} ({a.get('days_overdue', '?')} days overdue)")
        if f.algorithm == "CERT-NOT-YET-VALID":
            add(f"certificate valid from {a.get('valid_from', '?')} ({a.get('days_until_valid', '?')} days from the scan)")
        if f.algorithm == "CERT-EXPIRING-SOON":
            add(f"certificate expires {a.get('expires_on', '?')} ({a.get('days_remaining', '?')} days remaining)")
        if a.get("verify_error") and f.algorithm in ("CERT-UNTRUSTED-CHAIN", "CERT-EXPIRED",
                                                     "CERT-DEFAULT-FAKE", "CERT-NOT-YET-VALID", "CERT-EXPIRING-SOON"):
            err = str(a["verify_error"])
            err = err if len(err) <= 110 else err[:110].rsplit(" ", 1)[0] + "... (full text in run.json)"
            add(f"chain verification failed: {err}")
        if a.get("protocol_version"):
            add(f"protocol {_TLS_VERSION_LABEL.get(str(a['protocol_version']), a['protocol_version'])} accepted")
        if a.get("scanned_hostname") and f.algorithm == "CERT-HOSTNAME-MISMATCH":
            add("scanned hostname is not covered by the presented certificate")
        if isinstance(p.get("key_bits"), int):
            add(f"{_algo_family(f)} key, {p['key_bits']} bits")
        if p.get("curve"):
            add(f"curve {p['curve']}")
        if p.get("hash") and "signature" in f.purpose.split("|"):
            add(f"signature hash {p['hash']}")
        if p.get("mode") == "CBC":
            add("CBC-mode suites offered")
        if a.get("weak_suite_class"):
            add(f"{a['weak_suite_class'].upper()} suite class accepted")
        if a.get("static_rsa_key_transport"):
            add("static RSA key transport (no forward secrecy) offered")
        if a.get("subject"):
            add(f"certificate {a['subject']}")
        for e in f.evidence:
            for sname in (e.detail or {}).get("suites", []):
                suites.setdefault(sname, set()).add(ep)
            for sname in (e.detail or {}).get("names", []):
                add(f"certificate name {sname}")
    if suites:
        names = sorted(suites)
        eps = set().union(*suites.values())
        txt = "suites: " + ", ".join(names[:6]) + (f" and {len(names) - 6} more (full list in run.json)" if len(names) > 6 else "")
        order.append(txt)
        seen[txt] = eps
    out = []
    for t in order:
        n = len(seen[t])
        if n > 1:
            t = f"{t} ({n} endpoints)"
        out.append(t)
    return out[:12]


@dataclass
class FindingCard:
    """One report finding: the single structure the HTML template, the Markdown export and the
    PDF all render. Nothing here is invented - every field traces to the group, its findings,
    the severity table or the recommendations."""
    id: str                     # stable: PQA-001... in report order
    tier: str                   # P0..P4
    tier_label: str             # Critical/High/Medium/Low/Info (always shown WITH the tier)
    title: str
    rule: str
    rule_label: str
    track: str                  # classical_hygiene | quantum_migration | informational
    description: str            # what the rule is (from the severity table)
    impact: list[str]           # why it matters (the group's reasons)
    evidence: list[str]         # actual observed values
    affected: list[str]
    remediation: list[str]      # steps
    verify: list[str]           # how to verify the fix
    references: list[str]
    owner: str
    effort: str
    short_action: str = ""          # one imperative sentence for the Top-actions list
    where_to_fix: list = field(default_factory=list)   # CDN-edge vs origin: where the change is made
    before_change: str = ""         # precondition (e.g. verify DNS/authorisation) shown before the remediation
    needs_context: bool = False
    limitations: list = field(default_factory=list)


IDENTITY_RULES = {"expired-certificate": "expired", "not-yet-valid-certificate": "not_yet_valid",
                  "self-signed-placeholder": "placeholder", "hostname-mismatch": "mismatch"}


def build_cards(m: "ReportModel") -> list[FindingCard]:
    """One card per P0-P3 group, in report order (severity, rule order, affected count), with
    stable PQA-NNN ids assigned in that order - the same order for HTML, Markdown and PDF.
    P4 observations are NOT findings: they render in the compact 'What was verified' section.
    The quantum-signature PLANNING item of a certificate whose identity is already broken
    (expired / not yet valid / mismatched / placeholder) is not a separate card: it is mentioned
    inside the identity finding."""
    pairs = []   # (card, group)
    for g in m.groups:
        if g.tier not in ("P0", "P1", "P2", "P3"):
            continue
        run = m.run
        rule = risk.SEVERITY_RULES_BY_ID.get(g.rule, {})
        recs = []
        for fid in sorted(g.finding_ids):
            f = run.findings.get(fid)
            if f is None:
                continue
            for r in f.recommendations or []:
                step = r.get("action", "")
                if step and step not in recs:
                    recs.append(step)
        verify: list[str] = []
        for fid in sorted(g.finding_ids):
            f = run.findings.get(fid)
            if f is None:
                continue
            for r in f.recommendations or []:
                for v in r.get("verification", []):
                    if v not in verify:
                        verify.append(v)
        refs = list(RULE_REFERENCES.get(g.rule, []))
        if g.rule in RULE_REMEDIATION:
            recs = list(RULE_REMEDIATION[g.rule])
        impact = [humanize_ids(x) for x in (RULE_IMPACT.get(g.rule) or g.why)]
        pairs.append((FindingCard(
            id="", tier=g.tier, tier_label=risk.SEVERITY_LABELS.get(g.tier, g.tier),
            title=g.display_title, rule=g.rule, rule_label=rule.get("label", g.rule), track=g.track,
            description=rule.get("condition", ""), impact=impact,
            evidence=_observed_values(m, g) + _merge_counts(g.count_values), affected=g.affected,
            remediation=recs[:3], verify=verify[:2], references=refs,
            owner=owner_label(g), effort=_effort_of(g), needs_context=g.needs_context,
            limitations=list(g.limitations)[:4],
            where_to_fix=where_to_fix_lines(m.run, g), before_change=_mismatch_hint_text(m, g)), g))
    cards = [c for c, _g in pairs]
    for c, g in pairs:
        for note in g.folded:
            step = f"When fixing this, also plan the signature/key migration: {note} (PQC roadmap item)"
            if step not in c.remediation:
                c.remediation.append(step)
    for i, c in enumerate(cards, 1):
        c.id = f"PQA-{i:03d}"
    for c in cards:
        c.short_action = _short_action(c)
    return cards


def verified_observations(m: "ReportModel") -> list[tuple]:
    """(title, endpoints, caveats) for the P4 groups: the compact 'What was verified' section -
    proof of what was checked, never mixed into the findings."""
    out = []
    for g in m.groups:
        if g.tier == "P4":
            out.append((g.display_title, len(g.affected), "; ".join(g.limitations[:4])))
    return out


REMEDIATION_WINDOWS = [
    ("now", "Now"),
    ("30-days", "Within 30 days"),
    ("90-days", "Within 90 days"),
    ("roadmap", "PQC roadmap"),
]


def remediation_plan(cards: list[FindingCard]) -> list[dict]:
    """now / 30 days / 90 days / PQC roadmap - DISJOINT windows (every P0-P3 card lands in
    exactly one: urgent tiers by severity, the quantum-track items in the roadmap), and empty
    phases are omitted entirely, never rendered as filler."""
    now = [c for c in cards if c.tier in ("P0", "P1")]
    d30 = [c for c in cards if c.tier == "P2" and c.track != "quantum_migration"]
    d90 = [c for c in cards if c.tier == "P3" and c.track != "quantum_migration"]
    roadmap = [c for c in cards if c.tier in ("P2", "P3") and c.track == "quantum_migration"]
    out = []
    for key, label in REMEDIATION_WINDOWS:
        items = {"now": now, "30-days": d30, "90-days": d90, "roadmap": roadmap}[key]
        if items:
            out.append({"window": key, "label": label, "cards": items})
    return out


_ID_TEXT = (("remediation owner: issuing_ca", "remediation owner: the issuing CA (third party)"),
            ("remediation owner: organisation", "remediation owner: your organisation"),
            ("remediation owner: third_party", "remediation owner: a third party"),
            ("intermediate_ca", "intermediate CA"), ("root_ca", "root CA"), ("issuing_ca", "issuing CA"),
            ("confirmed_trusted", "trusted (chain verified)"), ("presented_unverified", "presented, not verified"),
            ("not_trusted", "not trusted"), ("not_checked", "not checked"))


def humanize_ids(text) -> str:
    """Internal ids (issuing_ca, root_ca, confirmed_trusted ...) never print in a report: this is the ONE presentation
    mapping. The machine-readable values stay in run.json and the CSV/SARIF exports."""
    t = str(text or "")
    for a, b in _ID_TEXT:
        t = t.replace(a, b)
    return t


# internal algorithm ids that must never print as they are
_ALGO_LABEL = {"EC-KEYTYPE": "EC"}
_FOLD_ALGOS = {"RSA", "ECDSA", "EC", "DSA", "Ed25519", "Ed448"}


def _fold_identity_planning(groups: list) -> list:
    """One root cause = one finding EVERYWHERE (tiles, tables, cards, per-asset index): the
    quantum-signature PLANNING group of a certificate whose identity is already broken (expired /
    not yet valid / mismatched / placeholder) is not a separate finding - it folds into the
    identity finding as a note. Urgent classical findings (weak keys) are never folded."""
    ident = [g for g in groups if g.rule in IDENTITY_RULES]
    out = []
    for g in groups:
        if g.rule == "quantum-signature-no-urgent-driver" and g.key[0] in ("certleaf", "certfake", "certmismatch"):
            if g.key[0] == "certleaf":
                marker = g.key[4] if len(g.key) > 4 else ""
            else:
                marker = "placeholder" if g.key[0] == "certfake" else "mismatch"
            if marker:
                rule = next(r for r, mk in IDENTITY_RULES.items() if mk == marker)
                hosts = [h for h in ident if h.rule == rule and set(h.affected) & set(g.affected)]
                if hosts:
                    first = g.title.split()[0] if g.title else ""
                    if first == "Certificate" and g.remediation_owner == "issuing_ca":   # a third-party CA's own finding, not this certificate's key
                        out.append(g)
                        continue
                    algo = first if first in _FOLD_ALGOS else _ALGO_LABEL.get(str(g.algorithm), str(g.algorithm)) if str(g.algorithm) in _FOLD_ALGOS | set(_ALGO_LABEL) else "classical"
                    note = f"the certificate's {algo} key and signature are quantum-vulnerable"
                    if note not in hosts[0].folded:
                        hosts[0].folded.append(note)
                    continue
        out.append(g)
    return out



# ---------------------------------------------------------------- root-cause consolidation (one cause = one finding)

# Plain-language titles per severity rule. The raw engine title ("Cipher suites 3DES: bulk cipher 3DES",
# "Server accepts TLSv1.0") never reaches the reader for these rules; the concrete values (suites,
# versions) are evidence, not title.
RULE_TITLES = {
    "tls10-tls11": "Deprecated TLS versions accepted",
    "sslv2-sslv3": "Obsolete SSL versions accepted",
    "null-anon-export-cipher": "NULL, anonymous or EXPORT cipher suites accepted",
    "rc4-3des": "RC4 or 3DES cipher suites accepted",
    "hmac-md5": "MD5-based record authentication (HMAC-MD5) in use",
    "hmac-sha1": "SHA-1-based record authentication (HMAC-SHA-1) in use",
    "cbc-suites": "CBC-mode cipher suites accepted",
    "static-rsa-key-transport": "Static RSA key transport accepted (no forward secrecy)",
    "no-hybrid-external": "No hybrid post-quantum key exchange offered",
}
_TLS_VERSION_LABEL = {"SSLv2": "SSL 2.0", "SSLv3": "SSL 3.0", "TLSv1.0": "TLS 1.0", "TLSv1.1": "TLS 1.1"}
FINAL_HYBRID_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
DRAFT_HYBRID_GROUPS = {"X25519Kyber768Draft00", "SecP256r1Kyber768Draft00"}


def _merge_group(dst: Group, src: Group) -> None:
    """Fold src into dst: occurrences are united per endpoint asset (methods kept), nothing is lost."""
    by_asset = {o.asset_id: o for o in dst.occurrences}
    for o in src.occurrences:
        have = by_asset.get(o.asset_id)
        if have is None:
            dst.occurrences.append(o)
            by_asset[o.asset_id] = o
        else:
            for mth in o.methods:
                if mth not in have.methods:
                    have.methods.append(mth)
    dst.finding_ids |= src.finding_ids
    dst.evidence_qualities += src.evidence_qualities
    for attr in ("limitations", "names", "algorithms", "values", "folded"):
        mine = getattr(dst, attr)
        for x in getattr(src, attr):
            if x not in mine:
                mine.append(x)
    if src.unresolved:
        dst.unresolved = True
    dst.occurrences.sort(key=lambda o: (TIER_ORDER.get(o.tier, 9), o.asset_name))
    dst.evidence_endpoints = Counter(o.evidence for o in dst.occurrences)


def _retitle_and_merge(run: RunResult, groups: list) -> list:
    """Plain titles for the rule-based findings, then ONE group per (tier, rule, title): TLS 1.0 and
    TLS 1.1 are one root cause (one 'minimum version' setting), two CBC cards are one card."""
    for g in groups:
        if g.key[0] != "finding" or g.rule not in RULE_TITLES:
            continue
        g.title = RULE_TITLES[g.rule]
        g.values = list(g.count_values)      # counts stay (evidence); name-values are evidence, never title
    merged: dict[tuple, Group] = {}
    out = []
    for g in groups:
        if g.key[0] == "finding" and g.rule in RULE_TITLES:
            k = (g.tier, g.rule)
            if k in merged:
                _merge_group(merged[k], g)
                continue
            merged[k] = g
        out.append(g)
    for g in merged.values():
        if g.rule in ("tls10-tls11", "sslv2-sslv3"):
            vers = sorted({_TLS_VERSION_LABEL.get(run.findings[f].algorithm, run.findings[f].algorithm)
                           for f in g.finding_ids if f in run.findings and run.findings[f].algorithm in _TLS_VERSION_LABEL})
            if vers:
                g.title = f"{RULE_TITLES[g.rule]} ({', '.join(vers)})"
    return out


def _drop_superseded_draft_kex(groups: list) -> list:
    """A server that already negotiates the FINAL hybrid group (X25519MLKEM768 ...) and merely still
    ALSO offers the pre-standard draft group is not a P3 finding: the draft group is noted on the
    positive observation. Where the endpoint has NO final hybrid group the finding stays."""
    final_eps = {o.asset_name for g in groups if g.algorithm in FINAL_HYBRID_GROUPS for o in g.occurrences}
    out = []
    for g in groups:
        if g.algorithm in DRAFT_HYBRID_GROUPS and g.tier in ("P2", "P3") and final_eps:
            keep = [o for o in g.occurrences if o.asset_name not in final_eps]
            dropped = len(g.occurrences) - len(keep)
            if dropped:
                for fg in groups:
                    if fg.algorithm in FINAL_HYBRID_GROUPS:
                        note = (f"{dropped} endpoint(s) also offer the pre-standard {g.algorithm} group next to the final "
                                "hybrid group; it can be removed when clients no longer need it")
                        if note not in fg.limitations:
                            fg.limitations.append(note)
                        break
                g.occurrences = keep
                g.evidence_endpoints = Counter(o.evidence for o in keep)
            if not g.occurrences:
                continue
        out.append(g)
    return out


def _absorb_mismatch_into_placeholder(groups: list) -> list:
    """An endpoint that serves a default/placeholder certificate is explained by THAT finding; its
    'does not cover the hostname' observation is the same cause and must not be a second card."""
    fake = [g for g in groups if g.key[0] == "certfake"]
    if not fake:
        return groups
    fake_eps = {o.asset_name for g in fake for o in g.occurrences}
    out = []
    for g in groups:
        if g.key[0] == "certmismatch":
            both = [o for o in g.occurrences if o.asset_name in fake_eps]
            if both:
                g.occurrences = [o for o in g.occurrences if o.asset_name not in fake_eps]
                host = fake[0]
                host.finding_ids |= {f for f in g.finding_ids}
                note = (f"{len(both)} endpoint(s) also fail hostname matching - the same cause: the placeholder certificate is "
                        "not issued for the scanned name")
                if note not in host.limitations:
                    host.limitations.append(note)
                g.evidence_endpoints = Counter(o.evidence for o in g.occurrences)
                if not g.occurrences:
                    continue
        out.append(g)
    return out


def coverage_counts(run: RunResult) -> dict:
    """ONE definition of the endpoint counts used by every section: an ENDPOINT is a probed
    network endpoint (or a host without endpoint children); a host that merely parents endpoints
    is not counted again."""
    parents = {a.parent_id for a in run.assets.values() if a.parent_id and a.type == "network_endpoint"}
    cov: Counter = Counter()
    for aid, a in run.assets.items():
        if a.type == "network_endpoint" or (a.type == "host" and aid not in parents):
            cov[run.statuses.get(aid, {}).get("status", "unknown")] += 1
    not_reached = sum(v for k, v in cov.items() if k in ("inaccessible", "assessment_failed", "not_assessed", "unknown"))
    return {"by_status": dict(cov), "probed": sum(cov.values()), "assessed": cov.get("assessed", 0),
            "partial": cov.get("partially_assessed", 0), "not_reached": not_reached}


def build_model(run: RunResult) -> ReportModel:
    groups = _retitle_and_merge(run, build_groups(run))
    groups = _drop_superseded_draft_kex(groups)
    groups = _absorb_mismatch_into_placeholder(groups)
    groups = _fold_identity_planning(groups)
    groups.sort(key=lambda g: (TIER_ORDER.get(g.tier, 9), RULE_ORDER.get(g.rule, 999), -len(g.affected), g.title))
    certs = build_cert_table(run)
    causes = build_coverage_causes(run)
    by_type: Counter = Counter(a.type for a in run.assets.values())
    cc = coverage_counts(run)
    cov = Counter(cc["by_status"])
    hybrid = sorted({o.asset_name for g in groups if g.algorithm in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
                     and g.track == "quantum_migration" and "key_establishment" in g.purpose
                     for o in g.occurrences})
    assessed_eps = cov.get("assessed", 0)
    counts = {"assets_by_type": dict(by_type), "endpoint_coverage": dict(cov), "assessed_endpoints": assessed_eps, "coverage": cc,
              "findings": len(run.findings), "groups": len(groups),
              "unknown_hndl_kex": sum(1 for g in groups if g.needs_context)}
    return ReportModel(run=run, groups=groups, certs=certs, causes=causes, counts=counts, hybrid_endpoints=hybrid)


# ---------------------------------------------------------------- shared block model (MD/HTML parity)

@dataclass
class BlockField:
    """One labelled field of a group block. BOTH renderers (Markdown and HTML) read these - the
    same fields with the same text - so the two formats can never drift apart."""
    label: str
    text: str = ""
    items: list = field(default_factory=list)   # list-valued fields (e.g. numbered caveats)


def group_block_fields(run, m: "ReportModel", g: Group) -> list[BlockField]:
    """The ordered labelled fields of one group block: the single source for both renderers."""
    from . import core
    fields: list[BlockField] = []
    if g.algorithms:
        fields.append(BlockField("Algorithms", ", ".join(g.algorithms)))
    if g.cert_names:
        fields.append(BlockField("Certificates", f" 🔹 ".join(g.cert_names)))
    if g.names:
        fields.append(BlockField("Certificate names presented", f" 🔹 ".join(g.names)))
    fields.append(BlockField("Why", humanize_ids(" ".join(g.why[:2])) if g.why else "see finding detail"))
    ev = ", ".join(f"{k} on {n} endpoint(s)" for k, n in g.evidence_endpoints.most_common())
    if g.count_values:
        ev += "; " + ", ".join(_merge_counts(g.count_values))
    fields.append(BlockField("Evidence", ev))
    if g.recommendation:
        fields.append(BlockField("Recommended", g.recommendation + (f" → {g.recommendation_target}" if g.recommendation_target else "")))
    fields.append(BlockField("Remediation owner", f"{owner_label(g)} · actionability: {g.actionability}"))
    if g.track == "classical_hygiene":
        note = _cdn_note_text(run, g)
        if note:
            fields.append(BlockField("Where to change it", note))
    hint = _mismatch_hint_text(m, g)
    if hint:
        fields.append(BlockField("Before you change it", hint))
    if g.algorithm in ("CERT-DEFAULT-FAKE", "CERT-HOSTNAME-MISMATCH"):
        deferred_siblings = [x for x in m.groups if x.deferred and set(x.affected) & set(g.affected)]
        if deferred_siblings:
            fields.append(BlockField("Not planned yet", "the certificate's signature/public-key migration is not planned until the identity "
                                                         "problem above is fixed; the findings stay recorded in inventory.csv and run.json"))
    if g.limitations:
        fields.append(BlockField("Caveats", items=list(g.limitations)))
    return fields


def cert_owner_text(m: "ReportModel", c) -> str:
    """Owner shown for a certificate row. A certificate presented under a name it does not cover (a default or another
    operator's server) is not the reader's to fix: say so instead of 'you'."""
    wrong_name = {o.asset_name for g in m.groups if g.algorithm == "CERT-HOSTNAME-MISMATCH" for o in g.occurrences}
    if c.role == "leaf" and (c.mismatched or set(c.endpoints) & wrong_name):
        return "unknown: verify DNS first"
    return owner_text(c.remediation_owner)


def trust_text(value: str) -> str:
    return humanize_ids(value)


def owner_text(value: str) -> str:
    """ONE display mapping for owner values, used by every renderer and table: raw ids never print.
    The machine-readable value stays in run.json and inventory.csv (exports read attrs, not this)."""
    v = str(value or "")
    if v == "issuing_ca":
        return "issuing CA (third party)"
    if v == "third_party":
        return "third party"
    return "you (organisation)"


def owner_label(g: Group) -> str:
    """ONE label function for every renderer: organisation-owned is always 'you (organisation)'
    (they are yours to fix, whatever the tier); third-party owners get their display text."""
    text = owner_text(g.remediation_owner)
    if g.rule in ("hostname-mismatch", "self-signed-placeholder") and text == "you (organisation)":
        return text + " - after verifying DNS"     # the server answering may not be the reader's
    return text


def cdn_frontage(run, g: Group) -> tuple:
    """(state, n_cdn, n_total) per the row's ACTUAL endpoint set: 'all', 'some' or 'none' behind a
    CDN - computed per group, never assumed from another row's counts."""
    from . import core
    aff = list(g.affected)
    if not aff:
        return "none", 0, 0
    cdn_eps = {ep for row in core.cdn_fronted(run) for ep in row["endpoints"]}
    n = sum(1 for ep in aff if ep in cdn_eps)
    return ("all" if n == len(aff) else "some" if n else "none"), n, len(aff)


def cdn_owner_suffix(run, g: Group) -> str:
    """The section-3 owner-cell CDN marker, from the frontage AND what the remediation changes:
    edge settings (protocol/cipher/signature of the edge) get 'CDN-edge setting'; a CA migration
    gets the neutral 'served via CDN edge'; a PARTLY fronted set says so explicitly."""
    state, n, total = cdn_frontage(run, g)
    if state == "none":
        return ""
    if state == "some":
        return f" - partly via CDN edge ({n} of {total})"
    edge_change = (g.actionability.startswith("yes_") or g.track == "classical_hygiene"
                   or "key_establishment" in g.purpose.split("|") or g.category in ("symmetric", "hash", "protocol"))
    return " - CDN-edge setting" if edge_change else " - served via CDN edge"


CDN_DISPLAY = {"cloudflare": "Cloudflare", "arvancloud": "ArvanCloud", "akamai": "Akamai", "fastly": "Fastly",
               "cloudfront": "Amazon CloudFront"}
# Only settings that are documented by the provider are named; everything else stays generic.
CDN_TLS_MIN_SETTING = {"cloudflare": "SSL/TLS > Edge Certificates > Minimum TLS Version"}


def where_to_fix_lines(run, g: Group) -> list[str]:
    """For a setting-type finding: WHERE the change is made. Endpoints attributed to a CDN edge (by
    the provider's published IP ranges - an attribution, not proof of proxying) are fixed in the CDN's
    TLS settings, the others on the server itself. Empty when no endpoint is CDN-attributed or the
    fix is not an edge setting."""
    from . import core
    if not (g.track == "classical_hygiene" or "key_establishment" in g.purpose.split("|")):
        return []
    aff = set(g.affected)
    hits = {}
    for row in core.cdn_fronted(run):
        shared = set(row["endpoints"]) & aff
        if shared:
            hits[row["provider"]] = len(shared)
    if not hits:
        return []
    out = []
    for prov, n in sorted(hits.items(), key=lambda x: -x[1]):
        name = CDN_DISPLAY.get(prov, prov)
        where = ""
        if g.rule == "tls10-tls11":
            st = CDN_TLS_MIN_SETTING.get(prov)
            where = f" ({st}; raise it to TLS 1.2)" if st else " (look for the minimum TLS version setting; raise it to TLS 1.2)"
        out.append(f"{n} endpoint(s) are attributed to {name}: change this in the {name} TLS settings{where}. "
                   f"It is a provider-side setting (applied per domain or zone where the provider scopes it), not {n} separate server changes.")
    own = len(aff) - sum(hits.values())
    if own > 0:
        out.append(f"{own} endpoint(s) are not attributed to a CDN: change the server configuration itself.")
    return out


def _cdn_note_text(run, g: Group) -> str:
    return " ".join(where_to_fix_lines(run, g))


def _mismatch_hint_text(m: "ReportModel", g: Group) -> str:
    shared = m.mismatched_endpoints & set(g.affected)
    if not shared:
        return ""
    n, tot = len(shared), len(g.affected)
    who = "This endpoint presents" if tot == 1 else (f"All {tot} endpoints present" if n == tot else f"{n} of these {tot} endpoints present")
    return (f"{who} a default or wrong-name certificate, so the server answering may not be one you operate. "
            "Verify the DNS record, find out who operates the server, and confirm you are authorised to scan it")


def occurrence_table_data(g: Group, limit: int) -> tuple[list, list, int]:
    """(header, rows, total): the adaptive occurrence table shared by both renderers. Uniform
    columns are dropped; rows are the most severe/distinct occurrences; total is the number of
    DISTINCT endpoints (never findings)."""
    occs = _example_occurrences(g, limit)
    uniform_tier = all(o.tier == g.tier for o in g.occurrences)
    uniform_ev = len({o.evidence for o in g.occurrences}) <= 1
    head = ["Certificate · endpoint"] if g.cert_names else ["Endpoint"]
    if not uniform_tier:
        head.append("Tier")
    if not uniform_ev:
        head.append("Evidence")
    rows = []
    for o in occs:
        cell = f"{o.detail} · {o.asset_name}" if o.detail else o.asset_name
        row = [cell]
        if not uniform_tier:
            row.append(o.tier)
        if not uniform_ev:
            row.append(o.evidence)
        rows.append(row)
    return head, rows, len(g.occurrences)


def _example_occurrences(g, n: int = 5) -> list:
    """The most distinct/severe occurrences: worst tier first, then one per DISTINCT endpoint
    (and distinct certificate in aggregated groups) - never just the alphabetical first N."""
    picked: list = []
    seen: set = set()
    for o in sorted(g.occurrences, key=lambda o: (TIER_ORDER.get(o.tier, 9), o.asset_name)):
        k = (o.asset_name, o.detail) if o.detail else o.asset_name
        if k in seen:
            continue
        seen.add(k)
        picked.append(o)
        if len(picked) >= n:
            return picked
    for o in g.occurrences:
        if len(picked) >= n:
            break
        if o not in picked:
            picked.append(o)
    return picked


def report_notes(run, m: "ReportModel") -> dict:
    """Notes shared by both renderers: the re-assessment header line, the hybrid-vs-readiness
    explanation with REAL per-reason counts, and the 'cannot tell you' bullets."""
    from . import core
    notes: dict = {}
    if run.scope.get("group"):
        g = run.scope["group"]
        cc = coverage_counts(run)
        notes["group"] = (f"Group: {g.get('name')} - this report covers ONLY this group: {cc['probed']} endpoint(s) probed, "
                          f"{cc['assessed']} fully assessed, {cc['not_reached']} not reached; time window {run.started} to {run.finished}.")
    if run.scope.get("membership_changed"):
        notes["membership_changed"] = run.scope["membership_changed"]
    if run.scope.get("reassessed_with_current_rules"):
        notes["reassessment"] = (f"Priorities were recomputed with the rules in force at generation time ({run.scope.get('generated_at', '')[:10]}); "
                                 "the hub Findings page shows the values as assessed at scan time.")
    rd = core.readiness_by_asset(run)
    hybrid_cls = {r["asset_name"] for r in rd if r["readiness_class"] == "hybrid"}
    not_hybrid = [r for r in rd if r["asset_name"] in m.hybrid_endpoints and r["asset_name"] not in hybrid_cls]
    if m.hybrid_endpoints and not_hybrid:
        # structured fields only: which blockers exist on those endpoints is read from the FINDINGS'
        # algorithms, never by matching words in free-text reasons
        root_algos: dict[str, set] = {}
        for f in run.findings.values():
            root = run.assets.get(core.root_of(run, f.asset_id))
            if root is not None:
                root_algos.setdefault(root.name, set()).add(f.algorithm)
        proto = sum(1 for r in not_hybrid if root_algos.get(r["asset_name"], set()) & {"TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3", "SSHv1"})
        ident = sum(1 for r in not_hybrid if root_algos.get(r["asset_name"], set()) & {"CERT-DEFAULT-FAKE", "CERT-HOSTNAME-MISMATCH"})
        detail = []
        if proto:
            detail.append(f"{proto} also accept a classically-weak protocol such as TLS 1.0/1.1")
        if ident:
            detail.append(f"{ident} present a default or wrong-name certificate - the observation may describe a default vhost or another operator's server")
        detail_txt = "; ".join(detail) if len(detail) > 1 else (detail[0] if detail else "for other blockers")
        notes["hybrid"] = (f"Note: {len(m.hybrid_endpoints)} endpoint(s) were observed negotiating a hybrid key exchange, but only "
                           f"{len(hybrid_cls)} carry readiness class 'hybrid' - the other {len(not_hybrid)} are 'not_ready' or "
                           f"'incomplete_evidence': {detail_txt} (reasons may overlap). The hybrid key exchange alone does not make an endpoint ready.")
    bullets = []
    ec = m.counts["endpoint_coverage"]
    not_reached = sum(v for k, v in ec.items() if k in ("inaccessible", "assessment_failed", "not_assessed", "unknown"))
    if not_reached:
        bullets.append(f"{not_reached} endpoint(s) were not reached, so nothing can be said about their cryptography - see the Coverage section.")
    if m.counts["unknown_hndl_kex"]:
        bullets.append(f"{m.counts['unknown_hndl_kex']} key-establishment finding group(s) have unknown data retention/sensitivity, so their "
                       "harvest-now-decrypt-later priority is deliberately not ranked; provide context to rank them.")
    cdn = core.cdn_fronted(run)
    if cdn:
        n = sum(len(r["endpoints"]) for r in cdn)
        bullets.append(f"results for {n} endpoint(s) describe the CDN edge, not the origin server behind it.")
    if m.mismatched_endpoints:
        bullets.append(f"{len(m.mismatched_endpoints)} endpoint(s) present a certificate for another name: verify the DNS record and who "
                        "operates those servers before changing their configuration, and confirm you are authorised to scan them.")
    if run.blind_spots:
        bullets.append(f"{len(run.blind_spots)} permanent blind spots apply to every scan - see Appendix A; they are not caused by this run.")
    notes["cannot_tell"] = bullets
    return notes


def by_asset_view(m: "ReportModel") -> list[dict]:
    """Appendix B, shared by both renderers: assets that share EXACTLY the same set of P0-P2
    groups are collapsed into one line ('N assets share: <groups>'); per asset/line only P0-P2
    groups are listed and P3 groups are a COUNT; P4 observations are never listed (they are in
    section 4); no ellipsis clipping - caps use 'showing k of N' markers."""
    by_asset: dict[str, list] = {}
    for g in m.groups:
        if g.tier == "P4":
            continue
        for o in g.occurrences:
            by_asset.setdefault(o.asset_name, []).append(g)
    grouped: dict[tuple, list[str]] = {}
    for name, gs in by_asset.items():
        p12 = sorted(g.display_title for g in gs if g.tier in ("P0", "P1", "P2"))
        p3 = sum(1 for g in gs if g.tier == "P3")
        key = (tuple(p12), p3)
        grouped.setdefault(key, []).append(name)
    out = []
    for (p12, p3), names in sorted(grouped.items(), key=lambda kv: (-len(kv[0][0]), sorted(kv[1])[:1])):
        out.append({"names": sorted(names), "p0_p2": list(p12), "p3_count": p3})
    return out


# ---------------------------------------------------------------- shared definition blocks (round 7)
# Reusable block types so no renderer hand-builds run-on legend text: a DEFINITIONS TABLE
# (key | meaning) and a HEADING + SEPARATE SENTENCES block. Both renderers read these.

def tier_definition_rows() -> list[tuple]:
    """(tier, meaning) - the LABEL only. Conditions are never repeated here: each condition
    appears exactly once, with its external and internal tier, in the Severity rules table
    (generated from the same risk.SEVERITY_RULES table the engine uses)."""
    return [(t, f"{SEVERITY_LABELS[t]} - conditions and their external/internal tiers are in the "
             "Severity rules table below") for t in ("P0", "P1", "P2", "P3", "P4")]


def severity_rule_rows() -> list[tuple]:
    """(rule, condition, external, internal) straight from risk.SEVERITY_RULES."""
    from ..risk import SEVERITY_RULES
    return [(r["label"], r["condition"], r["tiers"][0],
             "—" if r.get("external_only") else r["tiers"][1]) for r in SEVERITY_RULES]


TIER_DEFINITIONS = tier_definition_rows()

OUTPUT_FILES = [
    ("summary.md", "One-page summary"),
    ("report.html", "Searchable HTML version of this report"),
    ("inventory.csv", "One row per finding occurrence; Appendix B's full per-asset detail"),
    ("coverage.csv", "Coverage records and causes"),
    ("findings.sarif", "SARIF 2.1.0 results"),
    ("cbom.cdx.json", "CycloneDX 1.6 CBOM"),
    ("findings.siem.jsonl", "SIEM events"),
    ("cmdb.csv", "CMDB import"),
    ("run.json", "Full machine-readable result"),
]

MISREADINGS_HEADING = "Two common misreadings"
MISREADINGS_SENTENCES = [
    "Replacing all classical cryptography with PQC is not needed: symmetric and hash primitives with adequate margins need no PQC replacement.",
    "TLS 1.3, AES-256 or a PQC-capable library is not evidence of PQ security.",
]


def definition_tables() -> list[dict]:
    """The Appendix A definition tables as titled blocks - ONE source for both renderers:
    each carries a title, headers and rows, so no table ever appears without a heading. The
    severity rules are generated from the SAME table the risk engine uses (risk.SEVERITY_RULES)."""
    return [
        {"title": "Tiers", "headers": ["Tier", "Meaning"], "rows": tier_definition_rows()},
        {"title": "Severity rules", "headers": ["Rule", "Condition", "External", "Internal"], "rows": severity_rule_rows()},
        {"title": "Readiness classes", "headers": ["Class", "Meaning", "Counts as PQ-ready?"],
         "rows": readiness_class_rows()},
        {"title": "Other output files", "headers": ["File", "Contents"], "rows": [(f, c) for f, c in OUTPUT_FILES]},
    ]


def blind_spot_blocks(run) -> list[dict]:
    """Blind spots as structured blocks: the description and the impact are SEPARATE fields,
    never joined into one run-on line. Both renderers read the same structure."""
    return [{"id": b["id"], "description": b["description"], "impact": b["impact"]} for b in (run.blind_spots or [])]


def readiness_class_rows() -> list[tuple]:
    """(class, meaning, counts_as_pq_ready) - the third column is derived from the class semantics:
    only 'uses_pqc' (post-quantum algorithms observed in actual use) counts as PQ-ready."""
    out = []
    for k, v in core.READINESS_CLASSES.items():
        out.append((k, v, "yes" if k == "uses_pqc" else "no"))
    return out


def occurrence_inline(g: Group) -> list[str]:
    """ALL affected endpoints as inline labels (nothing hidden behind a CSV pointer, nothing
    capped): 'endpoint', or 'cert · endpoint' for aggregated certificate groups, with the tier
    appended in parentheses when an occurrence deviates from the group's tier. Renderers join
    these beside each other with a small separator so the list flows in wrapped lines instead
    of one-endpoint-per-table-row."""
    labels = []
    for o in sorted(g.occurrences, key=lambda x: (TIER_ORDER.get(x.tier, 9), x.asset_name)):
        cell = f"{o.detail} · {o.asset_name}" if o.detail else o.asset_name
        if o.tier != g.tier:
            cell = f"{cell} ({o.tier})"
        labels.append(cell)
    return labels
