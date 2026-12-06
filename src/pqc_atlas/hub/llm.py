"""Optional plain-language report writer. OFF by default; the discovery, risk and coverage logic never depends on it.

What is sent (and only this): counts, asset names and types, finding titles, priorities, evidence quality, coverage status and visibility gaps. Never
keys, tokens, certificates' private material, configuration file contents or raw evidence. The user picks provider, model and whether it runs after
every assessment; the API key is stored encrypted in the same vault and can be replaced or deleted. The model is told to describe, not to judge:
it may not call anything safe or ready, and must state what was not assessed."""
from __future__ import annotations

import json

from ..model import now_iso
from . import service as S
from .connectors.base import ConnectorError, Http

PROVIDERS = {
    "openai": {"label": "OpenAI", "base_url": "https://api.openai.com/v1", "model": "gpt-4o"},
    "anthropic": {"label": "Anthropic", "base_url": "https://api.anthropic.com/v1", "model": "claude-sonnet-5-5"},
}
DEFAULT = {"enabled": False, "provider": "anthropic", "model": "", "base_url": "", "auto": False, "max_tokens": 8000}
SYSTEM = ("You write a short post-quantum cryptography readiness briefing for a security team from the structured data you are given. "
          "Rules: use only the supplied data; do not invent assets, versions or findings. Never call any asset safe, secure, compliant or quantum-ready: "
          "readiness cannot be proven from this data. Always say clearly what was NOT assessed (coverage gaps) and why it matters. "
          "Order by priority (P0 is most urgent). Plain language, no hype, short sections: overall picture, what to fix first, what could not be seen, next steps.")


def config(ws) -> dict:
    c = {**DEFAULT, **(ws.get_setting("llm", {}) or {})}
    c["has_key"] = bool(ws.one("SELECT 1 FROM credentials WHERE kind='llm'"))
    return c


def payload(ws, limit: int = 30, asset_ids: list | None = None) -> dict:
    d = S.dashboard(ws)
    f = S.list_findings(ws, asset_id=",".join(asset_ids or []), limit=limit)["items"]
    return {"assets": {"top_level": d["assets_top_level"], "coverage": d["coverage"]},
            "open_findings_by_priority": d["open_by_priority"], "open_findings_by_track": d["open_by_track"],
            "findings": [{"priority": x.get("priority"), "title": x.get("title"), "asset": x.get("asset_name"), "asset_type": x.get("asset_type"), "track": x.get("track"),
                          "confidence": x.get("confidence"), "evidence": x.get("evidence_quality"), "status": x.get("status")} for x in f],
            "least_covered_assets": [{"name": g["name"], "type": g["type"], "coverage": g["cov_status"]} for g in d["least_covered"]]}


def extract_text(r) -> str:
    """Pull the answer out of whichever reply shape the endpoint uses (Anthropic blocks, OpenAI choices, plain strings). Gateways mix these."""
    if not isinstance(r, dict):
        return ""
    c = r.get("content")
    if isinstance(c, str) and c.strip():
        return c
    if isinstance(c, list):
        t = "".join((b.get("text") or "") if isinstance(b, dict) else str(b) for b in c if not isinstance(b, dict) or b.get("type", "text") == "text")
        if t.strip():
            return t
    for ch in r.get("choices") or []:
        m = (ch.get("message") or {}) if isinstance(ch, dict) else {}
        mc = m.get("content")
        if isinstance(mc, str) and mc.strip():
            return mc
        if isinstance(mc, list):
            t = "".join(b.get("text", "") for b in mc if isinstance(b, dict))
            if t.strip():
                return t
        if isinstance(ch, dict) and isinstance(ch.get("text"), str) and ch["text"].strip():
            return ch["text"]
    for k in ("output_text", "completion", "text", "response"):
        if isinstance(r.get(k), str) and r[k].strip():
            return r[k]
    return ""


def _call(ws, vault, prompt: str, max_tokens: int | None = None) -> tuple[str, str]:
    """One request, one 'user' message (instructions and data together: nothing else is sent, and never an assistant turn). -> (text, model)"""
    c = config(ws)
    if not c["enabled"]:
        raise ConnectorError("the report writer is turned off")
    row = ws.one("SELECT id FROM credentials WHERE kind='llm' ORDER BY updated DESC LIMIT 1")
    if not row:
        raise ConnectorError("no API key stored for the report writer")
    key = vault.get_secret(row["id"]).get("api_key", "")
    prov = PROVIDERS.get(c["provider"])
    if not prov:
        raise ConnectorError("unknown provider")
    if c["base_url"] and not c["model"]:               # a gateway has its own model names; our defaults are for the providers' own endpoints
        raise ConnectorError("enter the model name in Settings: this endpoint uses its own model names")
    model, base = c["model"] or prov["model"], (c["base_url"] or prov["base_url"]).rstrip("/")   # the model string is sent exactly as typed, e.g. vendor/name-1.2
    h = Http(base, {}, key, timeout=120)
    anth = c["provider"] == "anthropic"
    tail = "/messages" if anth else "/chat/completions"
    # gateways often publish the address without /v1: try the address as given, then with /v1
    paths = [tail] + ([] if base.endswith("/v1") else ["/v1" + tail])
    msgs = [{"role": "user", "content": prompt}]
    budget = int(max_tokens or c.get("max_tokens") or 8000)
    hdr = {"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"} if anth else {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    r, last, text = None, None, ""
    try:
        for attempt in range(2):
            body = json.dumps({"model": model, "max_tokens": budget, "messages": msgs}).encode()
            r, last = None, None
            for pth in paths:
                try:
                    r = h.post_readonly(pth, body, hdr, {"llm.chat"}, "llm.chat")
                    break
                except ConnectorError as e:
                    last = ConnectorError(f"{e} at {base}{pth} (model {model})", auth=e.auth)
                    if "HTTP 404" not in str(e):
                        raise last from None
            if r is None:
                raise last
            text = extract_text(r)
            # reasoning models can spend the whole output budget thinking and return no answer text: retry once with a much larger budget
            if text.strip() or not (isinstance(r, dict) and r.get("stop_reason") in ("max_tokens", "length")) and not _cut_short(r) or attempt:
                break
            budget = min(budget * 4, 64000)
    finally:
        key = ""
    err = r.get("error") if isinstance(r, dict) else None
    if err and not text.strip():
        msg = err.get("message") if isinstance(err, dict) else str(err)
        raise ConnectorError(f"the endpoint answered with an error: {str(msg)[:300]} (model {model})")
    if not text.strip():
        if _cut_short(r) or (isinstance(r, dict) and r.get("stop_reason") in ("max_tokens", "length")):
            raise ConnectorError(f"{model} used its whole output limit ({budget} tokens) thinking and wrote no answer. Raise \"Max output tokens\" in Settings or pick a model that does not reason at length")
        raise ConnectorError(f"{model} answered with no text. Check the model name, and that this endpoint speaks the {c['provider']} message format")
    return text.strip(), model


def _cut_short(r) -> bool:
    return isinstance(r, dict) and any(isinstance(ch, dict) and ch.get("finish_reason") == "length" for ch in (r.get("choices") or []))


def test(ws, vault) -> dict:
    text, model = _call(ws, vault, "Reply with the single word: ok", 2000)
    return {"ok": True, "model": model, "reply": text[:80]}


def generate(ws, vault, asset_ids: list | None = None, scope: str = "all assets") -> dict:
    c = config(ws)
    text, model = _call(ws, vault, SYSTEM + "\n\nDATA (JSON):\n" + json.dumps(payload(ws, asset_ids=asset_ids), ensure_ascii=False))
    out = {"scope": scope, "id": "rep-" + now_iso().replace(":", "").replace("-", ""), "text": text, "provider": c["provider"], "model": model, "generated": now_iso(),
           "sent": "counts, asset names and types, finding titles and priorities, coverage"}
    ws.set_setting("llm_reports", ([out] + list(ws.get_setting("llm_reports", [])))[:30])
    return out


def reports(ws) -> list:
    return list(ws.get_setting("llm_reports", []))
