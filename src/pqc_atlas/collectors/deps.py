"""Dependency manifests, lockfiles and SBOMs (CycloneDX / SPDX) -> component observations.

Capability (a PQC offering exists in this version) is recorded separately from usage (never inferred here).
Crypto-looking packages that are not in the knowledge base are still emitted, with capability 'unknown',
so that nothing crypto-relevant disappears silently.
"""
from __future__ import annotations

import json
import os
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

from .. import kb
from ..model import Asset, Observation
from .base import Ctx, WalkStats, is_test_path, read_text_safe, walk_files

CRYPTO_NAME_RE = re.compile(r"(crypto|ssl|tls|jwt|jose|jws|bcrypt|argon|scrypt|sodium|nacl|pgp|gpg|x509|pki|oqs|kyber|dilithium|pqc|sphincs|mlkem|ml-kem|ml-dsa|slh-dsa|"
                            r"bouncy|botan|wolfssl|mbedtls|gnutls|libgcrypt|openssh|paramiko|cryptography|pycrypto|forge|noble|hmac|sha3|blake|keccak|webauthn|saml|xmlsec)", re.I)
NOISE_RE = re.compile(r"^(@types/|types-)|(-types|-stubs)$|^(eslint|babel|webpack|jest|mocha|prettier)")


def _emit(ctx: Ctx, asset: Asset, name: str, version: str | None, source: str, eco: str, method: str, direct: bool | None = None, test_scope: bool = False,
          extra: dict | None = None):
    hit = kb.library_lookup(name)
    if hit:
        key = hit[0]
        cap, note = kb.library_pqc_capability(name, version)
    elif CRYPTO_NAME_RE.search(name) and not NOISE_RE.search(name):
        key, cap, note = name.lower(), "unknown", "crypto-relevant package not in the knowledge base: capability unknown"
    else:
        return False
    lim = ["declared dependency: presence does not prove the library is loaded or which algorithms are used"]
    if not version:
        lim.append("exact version not pinned in this manifest")
    ctx.emit(Observation(asset_id=asset.id, category="dependency", algorithm=key, method=method, evidence_kind="declared", location=source,
                         usage_state="test_or_dev" if test_scope else "declared_only", api=f"dep:{eco}:{name}",
                         title=f"Cryptographic dependency {name}{'@' + version if version else ''} ({eco})",
                         attrs={"pqc_capability": cap, "pqc_note": note, "version": version, "package": name, "ecosystem": eco,
                                "direct": direct, "vendor": (extra or {}).get("vendor", name), "third_party_controlled": True, "in_kb": bool(hit)},
                         limitations=lim, detail={"package": name, "version": version, "ecosystem": eco}))
    return True


def parse_requirements(text: str):
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(==|===|>=|~=|<=|>|<|!=)?\s*([\w.\-*+]+)?", line)
        if m:
            yield m.group(1).lower(), (m.group(3) if m.group(2) in ("==", "===") else None)


def parse_package_lock(d: dict):
    pk = d.get("packages")
    if pk:
        for path, info in pk.items():
            if path:
                yield path.split("node_modules/")[-1], info.get("version"), "node_modules/" not in path.rsplit("node_modules/", 1)[0] if False else None
    else:
        def walk(deps):
            for n, i in (deps or {}).items():
                yield n, i.get("version"), None
                yield from walk(i.get("dependencies"))
        yield from walk(d.get("dependencies"))


def parse_go_mod(text: str):
    for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", text, re.M):
        yield m.group(1), m.group(2).lstrip("v")


def parse_cargo_lock(text: str):
    try:
        d = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return
    for p in d.get("package", []):
        yield p.get("name", ""), p.get("version")


def parse_pom(text: str):
    try:
        root = ET.fromstring(re.sub(r'xmlns="[^"]+"', "", text, count=1))
    except ET.ParseError:
        return
    for dep in root.iter("dependency"):
        a = dep.findtext("artifactId") or ""
        g = dep.findtext("groupId") or ""
        v = dep.findtext("version")
        if v and v.startswith("${"):
            v = None
        yield (f"{g}:{a}" if "bouncycastle" in g else a), v


def parse_gradle(text: str):
    for m in re.finditer(r"""['"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['"]""", text):
        yield (f"{m.group(1)}:{m.group(2)}" if "bouncycastle" in m.group(1) else m.group(2)), m.group(3)


def parse_gemlock(text: str):
    for m in re.finditer(r"^\s{4}([\w\-]+) \(([\d.]+)\)", text, re.M):
        yield m.group(1), m.group(2)


def parse_csproj(text: str):
    for m in re.finditer(r'<PackageReference\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?', text):
        yield m.group(1), m.group(2)


def parse_composer(d: dict):
    for sect in ("require", "require-dev"):
        for n, v in (d.get(sect) or {}).items():
            yield n, None, sect == "require-dev"


def parse_cyclonedx(d: dict):
    comps = d.get("components", []) or []
    for c in comps:
        yield c


def ingest_cbom_component(ctx: Ctx, asset: Asset, c: dict, source: str, method: str):
    cp = c.get("cryptoProperties") or {}
    at = cp.get("assetType")
    if at == "algorithm":
        ap = cp.get("algorithmProperties", {})
        name = c.get("name", "")
        params = {}
        if ap.get("parameterSetIdentifier"):
            params["parameter_set"] = ap["parameterSetIdentifier"]
            try:
                params["key_bits"] = int(ap["parameterSetIdentifier"])
            except ValueError:
                pass
        ctx.emit(Observation(asset_id=asset.id, category={"key-agree": "key_establishment", "signature": "signature", "kem": "key_establishment"}.get(ap.get("primitive"), "symmetric"),
                             algorithm=name, method=method, evidence_kind="declared", location=source, usage_state="declared_only", params=params,
                             api=f"cbom:{name}", title=f"CBOM-declared algorithm {name}",
                             limitations=["declared in a CycloneDX CBOM supplied to the scanner (self-reported by the producer)"]))


def scan_sbom(ctx: Ctx, asset: Asset, path: Path, rel: str, method: str = "deps.sbom") -> tuple[int, int]:
    text = read_text_safe(path, 50_000_000)
    if not text:
        return 0, 0
    try:
        d = json.loads(text)
    except json.JSONDecodeError:
        return 0, 0
    total = crypto = 0
    if d.get("bomFormat") == "CycloneDX":
        for c in d.get("components", []) or []:
            total += 1
            if c.get("type") == "cryptographic-asset":
                ingest_cbom_component(ctx, asset, c, rel, method)
                crypto += 1
                continue
            if _emit(ctx, asset, c.get("name", ""), c.get("version"), rel, "sbom", method, extra={"vendor": (c.get("supplier") or {}).get("name") or c.get("group") or c.get("name")}):
                crypto += 1
    elif d.get("spdxVersion"):
        for p in d.get("packages", []) or []:
            total += 1
            if _emit(ctx, asset, p.get("name", ""), p.get("versionInfo"), rel, "sbom", method, extra={"vendor": p.get("supplier")}):
                crypto += 1
    return total, crypto


def parse_poetry_lock(text: str):
    d = tomllib.loads(text)
    return [(x["name"], x.get("version")) for x in d.get("package", []) if x.get("name")]


def parse_pipfile_lock(d: dict):
    out = []
    for sect, tst in (("default", False), ("develop", True)):
        for name, v in (d.get(sect) or {}).items():
            ver = (v.get("version") or "").lstrip("=") or None if isinstance(v, dict) else None
            out.append((name, ver, tst))
    return out


def parse_cargo_toml(text: str):
    d = tomllib.loads(text)
    out = []
    for sect in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, v in (d.get(sect) or {}).items():
            ver = v if isinstance(v, str) else (v.get("version") if isinstance(v, dict) else None)
            out.append((name, ver.lstrip("^~=") if isinstance(ver, str) and ver[:1] in "^~=0123456789" and not any(c in ver for c in "<>*, ") else None))
    return out


def parse_nuget_lock(d: dict):
    out = []
    for deps in (d.get("dependencies") or {}).values():
        for name, v in deps.items():
            out.append((name, (v or {}).get("resolved")))
    return out


# Dependency manifests we recognise but cannot parse: reported as a coverage gap, never silently skipped.
UNSUPPORTED_MANIFESTS = ("yarn.lock", "pnpm-lock.yaml", "Pipfile", "setup.py", "setup.cfg", "conanfile.txt", "conanfile.py", "vcpkg.json", "mix.lock", "pubspec.lock",
                         "Package.resolved", "Podfile.lock", "gradle.lockfile", "build.sbt", "project.clj", "stack.yaml", "cabal.project")


MANIFESTS = ("requirements.txt", "requirements-dev.txt", "package.json", "package-lock.json", "go.mod", "Cargo.lock", "Cargo.toml", "pom.xml",
             "build.gradle", "build.gradle.kts", "Gemfile.lock", "composer.json", "packages.lock.json", "Pipfile.lock", "poetry.lock", "pyproject.toml")


def scan_deps(ctx: Ctx, asset: Asset, root: Path, method: str = "deps.manifests") -> dict:
    stats = WalkStats()
    files = total = crypto = sboms = 0
    problems = []
    for p in walk_files(root, ctx.scope, stats):
        n = p.name
        rel = os.path.relpath(p, root) if root.is_dir() else p.name
        low = n.lower()
        is_test = is_test_path(rel)
        try:
            if low.startswith("requirements") and low.endswith(".txt"):
                text = read_text_safe(p)
                for name, ver in parse_requirements(text or ""):
                    total += 1
                    crypto += _emit(ctx, asset, name, ver, rel, "pypi", method, test_scope=is_test)
                files += 1
            elif n == "package.json":
                d = json.loads(read_text_safe(p) or "{}")
                for sect, tst in (("dependencies", False), ("devDependencies", True), ("optionalDependencies", False)):
                    for name, ver in (d.get(sect) or {}).items():
                        total += 1
                        v = ver.lstrip("^~=v") if re.match(r"^[\^~=v]?\d", ver) and not any(c in ver for c in "<> |*x") else None
                        crypto += _emit(ctx, asset, name, v, rel, "npm", method, direct=True, test_scope=tst or is_test)
                files += 1
            elif n == "package-lock.json":
                d = json.loads(read_text_safe(p, 50_000_000) or "{}")
                for name, ver, _ in parse_package_lock(d):
                    total += 1
                    crypto += _emit(ctx, asset, name, ver, rel, "npm", method, direct=None, test_scope=is_test)
                files += 1
            elif n == "go.mod":
                for name, ver in parse_go_mod(read_text_safe(p) or ""):
                    total += 1
                    short = name.split("/")[-1] if "golang.org/x/crypto" not in name else "golang-x-crypto"
                    crypto += _emit(ctx, asset, short if short != "golang-x-crypto" else "crypto", ver, rel, "go", method, test_scope=is_test)
                files += 1
            elif n == "Cargo.lock":
                for name, ver in parse_cargo_lock(read_text_safe(p, 20_000_000) or ""):
                    total += 1
                    crypto += _emit(ctx, asset, name, ver, rel, "cargo", method, test_scope=is_test)
                files += 1
            elif n == "pom.xml":
                for name, ver in parse_pom(read_text_safe(p) or ""):
                    total += 1
                    crypto += _emit(ctx, asset, name.split(":")[-1], ver, rel, "maven", method, test_scope=is_test)
                files += 1
            elif n.startswith("build.gradle"):
                for name, ver in parse_gradle(read_text_safe(p) or ""):
                    total += 1
                    crypto += _emit(ctx, asset, name.split(":")[-1], ver, rel, "gradle", method, test_scope=is_test)
                files += 1
            elif n == "Gemfile.lock":
                for name, ver in parse_gemlock(read_text_safe(p) or ""):
                    total += 1
                    crypto += _emit(ctx, asset, name, ver, rel, "rubygems", method, test_scope=is_test)
                files += 1
            elif n.endswith(".csproj"):
                for name, ver in parse_csproj(read_text_safe(p) or ""):
                    total += 1
                    crypto += _emit(ctx, asset, name, ver, rel, "nuget", method, test_scope=is_test)
                files += 1
            elif n == "composer.json":
                d = json.loads(read_text_safe(p) or "{}")
                for name, ver, tst in parse_composer(d):
                    total += 1
                    crypto += _emit(ctx, asset, name.split("/")[-1], None, rel, "composer", method, test_scope=tst or is_test)
                files += 1
            elif n == "poetry.lock":
                for name, ver in parse_poetry_lock(read_text_safe(p, 30_000_000) or ""):
                    total += 1
                    crypto += _emit(ctx, asset, name, ver, rel, "pypi", method, test_scope=is_test)
                files += 1
            elif n == "Pipfile.lock":
                for name, ver, tst in parse_pipfile_lock(json.loads(read_text_safe(p, 30_000_000) or "{}")):
                    total += 1
                    crypto += _emit(ctx, asset, name, ver, rel, "pypi", method, test_scope=tst or is_test)
                files += 1
            elif n == "Cargo.toml":
                for name, ver in parse_cargo_toml(read_text_safe(p) or ""):
                    total += 1
                    crypto += _emit(ctx, asset, name, ver, rel, "cargo", method, test_scope=is_test)
                files += 1
            elif n == "packages.lock.json":
                for name, ver in parse_nuget_lock(json.loads(read_text_safe(p, 30_000_000) or "{}")):
                    total += 1
                    crypto += _emit(ctx, asset, name, ver, rel, "nuget", method, test_scope=is_test)
                files += 1
            elif n in UNSUPPORTED_MANIFESTS:
                problems.append(f"{rel}: dependency manifest type '{n}' is recognised but not parsed; its dependencies are unknown")
            elif n == "pyproject.toml":
                d = tomllib.loads(read_text_safe(p) or "")
                deps = (d.get("project") or {}).get("dependencies") or []
                for dep in deps:
                    for name, ver in parse_requirements(dep):
                        total += 1
                        crypto += _emit(ctx, asset, name, ver, rel, "pypi", method, test_scope=is_test)
                files += 1
            elif low.endswith((".cdx.json", ".bom.json", ".spdx.json")) or low in ("bom.json", "sbom.json", "cyclonedx.json", "sbom.cdx.json"):
                t, c = scan_sbom(ctx, asset, p, rel, "deps.sbom")
                total += t
                crypto += c
                sboms += 1
                files += 1
        except (json.JSONDecodeError, tomllib.TOMLDecodeError, ValueError, OSError) as e:
            problems.append(f"{rel}: {e}")
    ctx.cov.record(asset.id, method, "partial" if problems else "success",
                   f"{files} manifests/lockfiles ({sboms} SBOMs), {total} dependencies parsed, {crypto} crypto-relevant" + (f"; {len(problems)} unparseable" if problems else "")
                   + ("; no manifest found: dependencies of this asset are unknown" if files == 0 else ""),
                   plane="supply_chain", manifests=files, dependencies=total, crypto_dependencies=crypto, problems=problems[:30], walk=stats.as_dict())
    if sboms:
        ctx.cov.record(asset.id, "deps.sbom", "success", f"{sboms} SBOM files ingested", plane="supply_chain")
    return {"manifests": files, "deps": total, "crypto": crypto}
