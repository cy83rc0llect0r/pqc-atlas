"""Observation -> Finding pipeline: normalisation, correlation, dedup, assessment."""
from __future__ import annotations

import fnmatch
import re
from collections import defaultdict

from . import kb, risk
from .model import Asset, Evidence, Finding, Observation, stable_id
from .redact import redact_obj, redact_text

COMPONENT_CATEGORIES = ("library", "dependency")
_LINE_SUFFIX = re.compile(r":\d+(?::\d+)?$")


def location_key(loc: str) -> str:
    return _LINE_SUFFIX.sub("", loc or "")


def apply_context(assets: dict[str, Asset], rules: list[dict]) -> None:
    """Attach business context from user rules. First matching rule wins per attribute family; later rules fill gaps."""
    for a in assets.values():
        for rule in rules:
            pat = rule.get("match", "*")
            typ = rule.get("type")
            if typ and typ != a.type:
                continue
            if not (fnmatch.fnmatch(a.name, pat) or fnmatch.fnmatch(a.identifiers.get("path", ""), pat)):
                continue
            for k in ("criticality", "sensitivity", "retention_years", "owner", "vendor_managed", "vendor",
                      "third_party_controlled", "key_exportable", "data_class", "passive_collection_possible"):
                if k in rule and k not in a.context:
                    a.context[k] = rule[k]
            if "exposure" in rule and a.exposure_basis != "context rule":
                a.exposure, a.exposure_basis = rule["exposure"], "context rule"


def _params_key(params: dict) -> str:
    keep = {k: v for k, v in params.items() if k in ("key_bits", "curve", "mode", "hash", "parameter_set", "padding", "group", "version")}
    return ",".join(f"{k}={keep[k]}" for k in sorted(keep))


def build_findings(observations: list[Observation], assets: dict[str, Asset], settings: risk.Settings | None = None) -> dict[str, Finding]:
    settings = settings or risk.Settings()
    groups: dict[str, list[tuple[Observation, str, dict, str]]] = defaultdict(list)
    for o in observations:
        if o.category in COMPONENT_CATEGORIES:
            algo, params = o.algorithm.lower(), {}
            params = {**params, **{k: v for k, v in o.params.items() if v is not None}}
            purpose = "component"
        else:
            algo, params = kb.normalize(o.algorithm, o.role or ("key_establishment" if o.category == "key_establishment" else "signature" if o.category in ("signature", "certificate", "trust_store") else ""))
            params = {**params, **{k: v for k, v in o.params.items() if v is not None}}
            purpose = kb.purpose_of(algo, o.category, o.role) if algo != kb.UNKNOWN else (o.role or o.category)
        key = stable_id(o.asset_id, o.category, algo if algo != kb.UNKNOWN else "U:" + o.algorithm.lower(), purpose, o.api,
                        location_key(o.location), _params_key(params), prefix="f-", length=20)
        groups[key].append((o, algo, params, purpose))

    findings: dict[str, Finding] = {}
    for fid, items in groups.items():
        o0, algo, params, purpose = items[0]
        evs = [Evidence(method=o.method, kind=o.evidence_kind, location=o.location,
                        detail=redact_obj(o.detail), snippet=redact_text(o.snippet) if o.snippet else None,
                        limitations=list(o.limitations)) for o, *_ in items]
        # usage: best non-test state; if all are test/dev -> test_or_dev
        states = [o.usage_state for o, *_ in items]
        non_test = [s for s in states if s != "test_or_dev"]
        usage = min(non_test or ["test_or_dev"], key=lambda s: risk.USAGE_RANK[s])
        attrs: dict = {}
        for o, *_ in items:
            for k, v in o.attrs.items():
                if k == "classical_flags":
                    attrs.setdefault(k, [])
                    for fl in v:
                        if fl not in attrs[k]:
                            attrs[k].append(fl)
                elif isinstance(v, list) and isinstance(attrs.get(k), list):
                    attrs[k] = sorted(set(attrs[k]) | set(v))
                else:
                    attrs.setdefault(k, v)
        if algo == kb.UNKNOWN and o0.category not in COMPONENT_CATEGORIES:
            attrs["ambiguous"] = True
        f = Finding(id=fid, asset_id=o0.asset_id, category=o0.category, algorithm=algo, raw_algorithm=o0.algorithm,
                    title=o0.title or f"{algo} ({o0.category})", purpose=purpose, pqc_state="unknown", usage_state=usage,
                    params=params, evidence=evs, attrs=attrs, first_location=o0.location)
        a = assets.get(o0.asset_id)
        ctx = dict(a.context) if a else {}
        for k in ("vendor_managed", "third_party_controlled", "vendor"):
            if k in ctx:
                f.attrs.setdefault(k, ctx[k])
        risk.assess(f, ctx, a.exposure if a else "unknown", a.exposure_basis if a else "", settings)
        f.recommendations = risk.recommend(f)
        findings[fid] = f
    return findings


def finalize_findings(findings: dict[str, Finding], assets: dict[str, Asset], settings: risk.Settings | None = None) -> None:
    """Re-run assessment (used after merges or KB updates)."""
    for f in findings.values():
        a = assets.get(f.asset_id)
        risk.assess(f, dict(a.context) if a else {}, a.exposure if a else "unknown", a.exposure_basis if a else "", settings)
        f.recommendations = risk.recommend(f)
