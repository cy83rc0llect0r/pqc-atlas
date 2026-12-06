"""Common data model shared by every collector, analyzer and report.

Design rules
------------
* Collectors emit ``Observation`` objects (raw facts + evidence). They never
  decide risk.
* The pipeline normalises observations through the knowledge base and merges
  them into ``Finding`` objects with a stable fingerprint, so the same fact
  found by several methods is correlated instead of duplicated.
* Every assessment dimension is a separate field (see ``Finding``).
* Evidence kind is explicit so that heuristics are never confused with
  confirmed observations.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import TOOL_NAME, __version__

# --- controlled vocabularies -------------------------------------------------

EVIDENCE_KINDS = (
    "confirmed_observed",    # seen on the wire / loaded in a process / parsed from the artifact itself
    "confirmed_configured",  # explicit configuration or manifest we parsed (not proof of runtime use)
    "inferred",              # derived from other confirmed facts (e.g. cert key type -> handshake signature)
    "heuristic",             # pattern/constant/symbol match; may be a false positive
    "declared",              # import / dependency / package presence only
)
EVIDENCE_RANK = {k: i for i, k in enumerate(EVIDENCE_KINDS)}

USAGE_STATES = (
    "observed_in_use",       # confirmed in an actual operation/connection
    "configured",            # configured/advertised but runtime use not confirmed
    "supported_not_enabled", # implementation supports it; no evidence it is enabled
    "declared_only",         # imported/declared/installed only
    "test_or_dev",           # found only in test/example/dev paths
    "used_in_code",          # API call present in non-test code; reachability not proven
    "unknown",
)

ASSET_TYPES = (
    "host", "network_endpoint", "container_image", "repository", "binary", "library",
    "certificate", "ssh_key", "kms_key", "cloud_resource", "k8s_cluster", "k8s_node",
    "k8s_workload", "k8s_resource", "storage", "volume", "sbom", "pipeline", "config_file",
    "key_material", "saas_dependency", "other",
)

ASSESSMENT_STATUSES = (
    "assessed", "partially_assessed", "not_assessed", "inaccessible",
    "excluded", "assessment_failed", "unknown",
)

COVERAGE_RESULTS = (
    "success", "partial", "failed", "timeout", "inaccessible", "excluded",
    "unsupported", "not_attempted",
)

LEVELS = ("none", "low", "medium", "high", "critical", "unknown")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stable_id(*parts: Any, prefix: str = "", length: int = 16) -> str:
    h = hashlib.sha256("\x1f".join(str(p) for p in parts).encode("utf-8", "replace")).hexdigest()
    return f"{prefix}{h[:length]}"


# --- assets ------------------------------------------------------------------

@dataclass
class Asset:
    id: str
    type: str
    name: str
    identifiers: dict = field(default_factory=dict)
    parent_id: str | None = None
    tags: list = field(default_factory=list)
    exposure: str = "unknown"          # external | internal | unknown
    exposure_basis: str = ""
    context: dict = field(default_factory=dict)  # criticality, sensitivity, retention_years, owner, vendor_managed...
    discovered_by: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def make_asset(type_: str, name: str, parent_id: str | None = None, **identifiers: Any) -> Asset:
    aid = stable_id(type_, parent_id or "", name, prefix=f"{type_[:4]}-")
    return Asset(id=aid, type=type_, name=name, identifiers=identifiers, parent_id=parent_id)


# --- evidence / observations --------------------------------------------------

@dataclass
class Evidence:
    method: str
    kind: str
    location: str
    detail: dict = field(default_factory=dict)
    snippet: str | None = None
    limitations: list = field(default_factory=list)
    timestamp: str = field(default_factory=now_iso)
    tool_version: str = f"{TOOL_NAME}/{__version__}"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Observation:
    """Raw fact emitted by a collector."""
    asset_id: str
    category: str           # key_establishment | signature | certificate | symmetric | hash | kdf | mac |
                            # password_hash | protocol | library | key_material | data_at_rest | dependency |
                            # custom_crypto | trust_store | config | rng
    algorithm: str          # raw name as observed; normalised by the KB
    method: str
    evidence_kind: str
    location: str
    usage_state: str = "unknown"
    role: str = ""          # optional override of purpose (key_establishment/signature/...)
    params: dict = field(default_factory=dict)
    detail: dict = field(default_factory=dict)
    limitations: list = field(default_factory=list)
    snippet: str | None = None
    title: str = ""
    api: str = ""           # API / symbol / directive that produced it (part of fingerprint)
    attrs: dict = field(default_factory=dict)   # retention_years, key_management, vendor, wrap_alg ...

    def __post_init__(self):
        if self.evidence_kind not in EVIDENCE_KINDS:
            raise ValueError(f"bad evidence kind {self.evidence_kind}")
        if self.usage_state not in USAGE_STATES:
            raise ValueError(f"bad usage state {self.usage_state}")


# --- findings ------------------------------------------------------------------

@dataclass
class Rating:
    level: str = "unknown"
    reasons: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"level": self.level, "reasons": list(self.reasons)}


@dataclass
class Finding:
    id: str
    asset_id: str
    category: str
    algorithm: str                      # canonical KB id, or UNKNOWN
    raw_algorithm: str
    title: str
    purpose: str                        # key_establishment | signature | encryption | hash | ...
    pqc_state: str                      # classical_public_key | hybrid | pqc | symmetric_primitive |
                                        # hash_primitive | kdf_or_mac | legacy_broken | unknown | not_crypto_primitive
    usage_state: str
    params: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)       # list[Evidence]
    # separate assessment dimensions -------------------------------------------
    classical_risk: Rating = field(default_factory=Rating)
    quantum_risk: Rating = field(default_factory=Rating)
    quantum_class: str = "unknown"      # shor_vulnerable | grover_reduced_margin | no_known_quantum_attack |
                                        # hybrid_mitigates_key_establishment | post_quantum | unknown
    hndl: Rating = field(default_factory=Rating)       # harvest-now-decrypt-later exposure
    exposure: Rating = field(default_factory=Rating)   # level: external|internal|unknown (reasons give basis)
    migration_readiness: Rating = field(default_factory=Rating)  # level holds readiness class
    evidence_quality: str = "declared"
    confidence: str = "low"
    business_criticality: str = "unknown"
    priority: dict = field(default_factory=dict)
    recommendations: list = field(default_factory=list)
    attrs: dict = field(default_factory=dict)
    first_location: str = ""
    methods: list = field(default_factory=list)
    status: str = "open"               # open | unresolved (ambiguous/unknown algorithm)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


def best_evidence_kind(evs: list) -> str:
    return min((e.kind for e in evs), key=lambda k: EVIDENCE_RANK[k], default="declared")


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, default=str)
