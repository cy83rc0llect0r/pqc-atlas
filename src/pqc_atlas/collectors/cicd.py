"""Repository + CI/CD discovery: source/deps/config scans of a checkout plus pipeline signing/verification detection.

Detects code/artifact signing and verification steps (cosign, gpg, minisign, jarsigner, signtool, notation, sigstore, ssh-keygen -Y,
git commit signing) and weak hash usage in pipeline scripts. The algorithm of a signature is only stated when the pipeline pins it;
keyless/default behaviour is recorded as 'inferred' from tool documentation.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .. import kb
from ..model import Observation, make_asset
from ..redact import redact_text
from .base import Ctx, WalkStats, read_text_safe, walk_files
from . import host as H

PIPE_FILES = [(re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$"), "github-actions"), (re.compile(r"(^|/)\.gitlab-ci\.ya?ml$"), "gitlab-ci"), (re.compile(r"(^|/)Jenkinsfile[^/]*$"), "jenkins"),
              (re.compile(r"(^|/)azure-pipelines\.ya?ml$"), "azure-pipelines"), (re.compile(r"(^|/)\.circleci/config\.ya?ml$"), "circleci"), (re.compile(r"(^|/)cloudbuild\.ya?ml$"), "cloud-build"),
              (re.compile(r"(^|/)\.drone\.ya?ml$"), "drone"), (re.compile(r"(^|/)(?:Makefile|[\w.-]+\.sh)$"), "script")]

# (regex, tool, algorithm, params, kind, note)
SIGN_RULES = [
    (re.compile(r"\bcosign\s+(?:sign|sign-blob|attest)\b"), "cosign", "ECDSA", {"curve": "P-256", "key_bits": 256}, "inferred", "cosign signs with ECDSA P-256 by default (keyless Fulcio and generated keys); verified from tool documentation, not from the artefact"),
    (re.compile(r"\bsigstore/cosign-installer\b|\bsigstore/gh-action-sigstore-python\b"), "sigstore", "ECDSA", {"curve": "P-256", "key_bits": 256}, "inferred", "Sigstore keyless uses ECDSA P-256 certificates by default"),
    (re.compile(r"\bcosign\s+verify(?:-blob|-attestation)?\b"), "cosign-verify", "ECDSA", {"curve": "P-256", "key_bits": 256}, "inferred", "verification step; algorithm inferred from cosign defaults"),
    (re.compile(r"\bminisign\s+-S\b|\bminisign\b.*-s\b"), "minisign", "Ed25519", {}, "confirmed_configured", "minisign uses Ed25519"),
    (re.compile(r"\bjarsigner\b[^\n]*?-sigalg\s+(\S+)"), "jarsigner", None, {}, "confirmed_configured", "algorithm pinned by -sigalg"),
    (re.compile(r"\bjarsigner\b(?![^\n]*-sigalg)"), "jarsigner", "RSA", {}, "inferred", "jarsigner key/alg depends on the keystore key; unspecified here"),
    (re.compile(r"\bsigntool(?:\.exe)?\s+sign\b[^\n]*?/fd\s+(\S+)", re.I), "signtool", None, {}, "confirmed_configured", "file digest pinned by /fd; the certificate key algorithm is in the PFX/HSM and not stated"),
    (re.compile(r"\bnotation\s+sign\b"), "notation", kb.UNKNOWN, {}, "inferred", "Notary v2: algorithm determined by the signing key (not stated)"),
    (re.compile(r"\bgpg2?\b[^\n]*?--(?:detach-)?sign\b|\bgpg2?\b[^\n]*?-(?:ab|b|s)\b[^\n]*?--local-user|\bgpg2?\b[^\n]*--armor[^\n]*--sign"), "gpg", kb.UNKNOWN, {}, "inferred", "OpenPGP key type (RSA/ECC) is determined by the key and not stated in the pipeline"),
    (re.compile(r"\bssh-keygen\s+-Y\s+sign\b"), "ssh-keygen", kb.UNKNOWN, {}, "inferred", "SSH signature algorithm determined by the key type"),
    (re.compile(r"\bopenssl\s+(?:dgst|sha1|md5)\b[^\n]*?-(sha1|md5)\b|\bopenssl\s+(sha1|md5)\b"), "openssl-dgst", None, {}, "confirmed_configured", "weak digest used in a pipeline step"),
    (re.compile(r"\bsha1sum\b|\bmd5sum\b"), "checksum", None, {}, "confirmed_configured", "legacy checksum used (integrity only if the checksum is itself authenticated)"),
    (re.compile(r"\bcommit\.gpgsign\s*(?:=|\s)\s*true|git\s+config[^\n]*gpg\.format\s+ssh"), "git-signing", kb.UNKNOWN, {}, "inferred", "git commit signing enabled; key type not stated"),
]


def scan_pipeline(ctx: Ctx, repo, path: Path, rel: str, kind: str):
    text = read_text_safe(path, 1_000_000)
    if text is None:
        return 0
    n = 0
    for i, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith("#"):
            continue
        for rx, tool, algo, params, ek, note in SIGN_RULES:
            m = rx.search(line)
            if not m:
                continue
            a, p, cat, role = algo, dict(params), "signature", "signature"
            if tool in ("jarsigner",) and m.groups():
                s = m.group(1)
                a, p = kb.normalize(s, "signature")
                if a == kb.UNKNOWN:
                    a = s
            elif tool == "signtool" and m.groups():
                a, p, cat, role = kb.normalize(m.group(1), "hash")[0], {}, "hash", ""
                a = a if a != kb.UNKNOWN else m.group(1)
            elif tool == "openssl-dgst":
                a, cat, role = kb.normalize((m.group(1) or m.group(2) or "sha1"), "hash")[0], "hash", ""
            elif tool == "checksum":
                a = "SHA-1" if "sha1sum" in line else "MD5"
                cat, role = "hash", ""
            if a == kb.UNKNOWN or a is None:
                a = f"unspecified-signature-algorithm:{tool}"
            ctx.emit(Observation(asset_id=repo.id, category=cat, algorithm=a, method="cicd.pipelines", evidence_kind=ek, location=f"{rel}:{i}", usage_state="configured", role=role, params=p,
                                 api=f"pipeline.{tool}", title=f"{kind}: {tool} step ({note})", snippet=redact_text(line.strip()[:200]),
                                 attrs={"pipeline": kind, "supply_chain": True, "tool": tool, "security_context": "supply_chain" if cat == "signature" else ("" if tool != "openssl-dgst" else "")},
                                 limitations=["pipeline text shows intent: whether the step runs and what key it uses is not observed", note]))
            n += 1
    return n


def scan_repo(ctx: Ctx, name: str, root: Path, exposure: str | None = None):
    repo = ctx.add_asset(make_asset("repository", name, None, path=str(root)), "repo.scan")
    if not root.exists():
        for m in ("src.analysis", "deps.manifests", "cicd.pipelines", "host.config"):
            ctx.cov.record(repo.id, m, "inaccessible", f"{root} not readable", plane="source")
        return repo
    ctx.audit.log("repo_scan_start", repo=name)
    H.SRC.scan_tree(ctx, repo, root, "src.analysis")
    H.DEPS.scan_deps(ctx, repo, root, "deps.manifests")
    H.scan_files(ctx, repo, root)       # configs/certs/keys/binaries committed to the repo
    st = WalkStats()
    pipes = 0
    sig = 0
    rel_root = root
    for p in walk_files(root, ctx.scope, st):
        rel = os.path.relpath(p, rel_root).replace(os.sep, "/")
        for rx, kind in PIPE_FILES:
            if rx.search(rel):
                pipes += kind != "script"
                sig += scan_pipeline(ctx, repo, p, rel, kind)
                break
    ctx.cov.record(repo.id, "cicd.pipelines", "success",
                   f"{pipes} CI/CD pipeline definition(s) and shell scripts scanned; {sig} signing/hash steps found. Pipelines of other systems (e.g. hosted UI-configured builds, GitHub org-level rulesets, artefact registries) are not visible"
                   + ("; NO pipeline definition found in this checkout" if not pipes else ""), plane="supply_chain", pipelines=pipes, steps=sig)
    if pipes and not sig:
        ctx.note(f"{name}: pipeline(s) present with no signing/verification step detected - artefacts may be unsigned (not asserted)")
    ctx.audit.log("repo_scan_done", repo=name)
    return repo


def collect(ctx: Ctx):
    for t in ctx.scope.targets.get("repositories", []):
        name = t.get("name") or t["path"]
        if not ctx.scope.in_shard(f"repo:{name}"):
            continue
        repo = scan_repo(ctx, name, Path(t["path"]))
        for k in ("criticality", "retention_years", "sensitivity"):
            if k in t:
                repo.context[k] = t[k]
