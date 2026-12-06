"""Redaction and secret-safe handling. Evidence must never contain key material."""
from __future__ import annotations

import re

PEM_PRIVATE_RE = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----.*?(?:-----END \1PRIVATE KEY-----|\Z)", re.S)
PEM_HEADER_RE = re.compile(r"-----BEGIN ((?:[A-Z0-9 ]+ )?PRIVATE KEY)-----")
SECRET_NAME_RE = re.compile(r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth|bearer|signing[_-]?key|seed|aes[_-]?key|enc(ryption)?[_-]?key|hmac[_-]?key)", re.I)
ASSIGN_RE = re.compile(r"""(?P<name>[A-Za-z0-9_.\-]*?(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|bearer|signing[_-]?key|seed|key)[A-Za-z0-9_.\-]*)\s*(?P<op>[:=]|=>)\s*(?P<q>["']?)(?P<val>[^\s"',;]{6,})(?P=q)""", re.I)
TOKEN_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]{16,}=*"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
]
PLACEHOLDER = "[REDACTED]"


def redact_text(s: str, max_len: int = 240) -> str:
    if not s:
        return s
    s = PEM_PRIVATE_RE.sub("[REDACTED PRIVATE KEY BLOCK]", s)
    for p in TOKEN_PATTERNS:
        s = p.sub(PLACEHOLDER, s)

    def _sub(m: re.Match) -> str:
        return f"{m.group('name')}{m.group('op')}{m.group('q')}{PLACEHOLDER}{m.group('q')}"
    s = ASSIGN_RE.sub(_sub, s)
    s = s.strip()
    return s if len(s) <= max_len else s[:max_len] + "...[truncated]"


def redact_obj(o):
    """Recursively redact strings and secret-named keys in nested structures."""
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if isinstance(k, str) and SECRET_NAME_RE.search(k) and isinstance(v, (str, bytes)) and k not in ("key_management", "key_type", "key_bits", "key_algorithm"):
                out[k] = PLACEHOLDER
            else:
                out[k] = redact_obj(v)
        return out
    if isinstance(o, list):
        return [redact_obj(x) for x in o]
    if isinstance(o, str):
        return redact_text(o, max_len=2000)
    return o


def contains_private_key(text: str) -> str | None:
    """Return the PEM label if text contains a private-key header; never returns key bytes."""
    m = PEM_HEADER_RE.search(text)
    return m.group(1) if m else None
