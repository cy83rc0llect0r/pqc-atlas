"""Source tree collector: language dispatch, test/prod classification, coverage accounting."""
from __future__ import annotations

import os
import re
from pathlib import Path

from .. import kb
from ..model import Asset, Observation
from ..redact import redact_text
from . import source_lex as LX
from . import source_py as PY
from .base import Ctx, WalkStats, is_test_path, read_text_safe, walk_files

LIB_IMPORT_RE = re.compile(r"^\s*(?:import|from|using|use|require|#\s*include|extern crate|@import|\w+\s*=\s*require|const\s+\w+\s*=\s*require|import\s+.*\s+from)\b.*$", re.M)
PY_LIB_MAP = {"cryptography": "cryptography", "Crypto": "pycryptodome", "Cryptodome": "pycryptodome", "OpenSSL": "pyopenssl",
              "oqs": "liboqs-python", "pqcrypto": "pqcrypto", "kyber_py": "pqcrypto", "dilithium_py": "pqcrypto", "paramiko": "cryptography",
              "jwt": "pyjwt", "bcrypt": "bcrypt", "nacl": "libsodium"}
GENERIC_LIB_TOKENS = [("bouncycastle", r"org\.bouncycastle"), ("liboqs", r"oqs/oqs\.h|liboqs"), ("openssl", r"openssl/"), ("wolfssl", r"wolfssl/"),
                      ("mbedtls", r"mbedtls/"), ("gnutls", r"gnutls/"), ("libgcrypt", r"gcrypt\.h"), ("libsodium", r"sodium\.h|libsodium"),
                      ("crypto-js", r"crypto-js"), ("node-forge", r"node-forge"), ("jsonwebtoken", r"jsonwebtoken"), ("@noble/post-quantum", r"@noble/post-quantum"),
                      ("botan", r"botan/"), ("rustls", r"\brustls\b"), ("ring", r"\buse\s+ring\b"), ("ml-kem", r"\bml_kem\b"), ("aws-lc-rs", r"aws_lc_rs")]


def file_lang(p: Path) -> str | None:
    n = p.name.lower()
    if n.endswith(".py"):
        return "python"
    if n.startswith(("dockerfile", "containerfile")) or n in ("makefile",):
        return "shell"
    return LX.LANG_BY_EXT.get(p.suffix.lower())


def lib_obs(ctx: Ctx, asset: Asset, key: str, rel: str, line: int, method: str):
    cap, note = kb.library_pqc_capability(key, None)
    ctx.emit(Observation(asset_id=asset.id, category="library", algorithm=key, method=method, evidence_kind="declared", location=f"{rel}:{line}",
                         usage_state="declared_only", api=f"import:{key}", title=f"Cryptographic library imported: {key}",
                         attrs={"pqc_capability": cap if cap != "not_capable" else "unknown", "pqc_note": note, "version": None},
                         limitations=["import only: capability/usage unknown; version not known from source"]))


def scan_tree(ctx: Ctx, asset: Asset, root: Path, method: str = "src.analysis") -> dict:
    stats = WalkStats()
    langs: dict[str, int] = {}
    parse_fail: list[str] = []
    analyzed = 0
    for p in walk_files(root, ctx.scope, stats):
        lang = file_lang(p)
        if not lang:
            continue
        rel = os.path.relpath(p, root) if root.is_dir() else p.name
        raw = read_text_safe(p, ctx.scope.max_file_bytes)
        if raw is None:
            stats.skipped_unreadable += 1
            continue
        # minified / generated bundles: not analysable lexically with useful line info
        if raw.count("\n") < 3 and len(raw) > 50_000:
            ctx.note(f"skipped minified file {rel}")
            stats.skipped_special += 1
            continue
        langs[lang] = langs.get(lang, 0) + 1
        analyzed += 1
        test = is_test_path(rel)
        hits: list[PY.Hit] = []
        if lang == "python":
            try:
                hits, meta = PY.analyze(raw, rel)
                for mod, ln in meta["imports"]:
                    top = mod.lstrip(".").split(".")[0]
                    if top in PY_LIB_MAP and PY_LIB_MAP[top] in kb.D.LIBRARIES:
                        lib_obs(ctx, asset, PY_LIB_MAP[top], rel, ln, method)
                hits += LX.constant_hits(raw) + LX.generic_hits(raw, "python")
            except SyntaxError as e:
                parse_fail.append(f"{rel}: {e.msg} (line {e.lineno})")
                hits = LX.generic_hits(raw, "python") + LX.constant_hits(raw)
        else:
            hits = LX.analyze(raw, rel, lang)
            stripped = LX.strip_comments(raw, lang)
            for key, rx in GENERIC_LIB_TOKENS:
                m = re.search(rx, stripped)
                if m and key in kb.D.LIBRARIES:
                    lib_obs(ctx, asset, key, rel, stripped.count("\n", 0, m.start()) + 1, method)
        for h in hits:
            usage = "test_or_dev" if test else h.usage_hint
            lim = list(h.limitations)
            if test:
                lim.append("file is in a test/example/documentation path")
            ctx.emit(Observation(asset_id=asset.id, category=h.category, algorithm=h.algorithm, method=method, evidence_kind=h.evidence_kind,
                                 location=f"{rel}:{h.line}", usage_state=usage, role=h.role, params=h.params, limitations=lim,
                                 snippet=redact_text(h.snippet), title=h.title or h.api, api=h.api,
                                 attrs={**h.attrs, "language": lang, "reachability": "unknown"}))
    result = "success"
    reason = f"{analyzed} source files analysed ({', '.join(f'{k}:{v}' for k, v in sorted(langs.items())) or 'none'})"
    if parse_fail or stats.skipped_large or stats.skipped_unreadable:
        result = "partial"
        reason += f"; {len(parse_fail)} unparseable, {stats.skipped_large} over size limit, {stats.skipped_unreadable} unreadable"
    ctx.cov.record(asset.id, method, result, reason, plane="source", walk=stats.as_dict(), parse_failures=parse_fail[:50], languages=langs)
    return {"files": analyzed, "languages": langs}
