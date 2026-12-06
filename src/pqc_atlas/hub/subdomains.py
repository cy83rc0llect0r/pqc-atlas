"""Passive subdomain discovery from public certificate-transparency logs (via crt.sh).

Read-only: one HTTPS GET to a public index, nothing is sent to the target. It only finds names that have had a
publicly-logged certificate, so the list is never complete, and the caller must say so.
"""
from __future__ import annotations

import re

from .connectors.base import Http, ConnectorError

_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def clean_domain(d: str) -> str:
    d = (d or "").strip().lower().split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lstrip("*.").rstrip(".")
    return d if _NAME.match(d) else ""


def find(domain: str, http=None, limit: int = 500) -> list[str]:
    dom = clean_domain(domain)
    if not dom:
        raise ConnectorError("not a valid domain name")
    h = http or Http("https://crt.sh", {}, timeout=30)
    rows = h.get("/", {"q": "%." + dom, "output": "json"}) or []
    out = set()
    for r in rows if isinstance(rows, list) else []:
        for n in str(r.get("name_value", "")).splitlines():
            n = n.strip().lower().rstrip(".")
            if n.startswith("*."):
                continue
            if (n == dom or n.endswith("." + dom)) and _NAME.match(n):
                out.add(n)
    out.discard(dom)
    return sorted(out)[:limit]
