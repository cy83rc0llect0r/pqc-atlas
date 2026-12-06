"""Connector framework. A connector turns a provider into the SAME normalised export the importers use ('pqc-atlas-cdn/1' etc.), so live and
offline discovery share one analysis path. Rules: GET only; token held in memory for one call and never stored, logged or put in errors;
timeouts, request spacing, same-host redirects only; every API failure becomes an explicit 'unavailable' entry (a visibility gap), never a silent skip."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

REGISTRY: dict[str, "Connector"] = {}
TIMEOUT = 20
MIN_INTERVAL = 0.15


class ConnectorError(Exception):
    auth = False          # True when the provider rejected the credential (401/403): the job asks the user for a new one

    def __init__(self, msg="", auth: bool = False):
        super().__init__(msg)
        self.auth = auth


@dataclass
class Field:
    name: str
    label: str
    secret: bool = False
    required: bool = True
    help: str = ""
    default: str = ""          # a real, known value pre-filled in the form (the user can edit it)
    multiline: bool = False    # a text box instead of a single line (pasted keys and certificates)
    options: list = field(default_factory=list)   # non-empty -> a choice list


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Http:
    """GET-only JSON client. base_url fixes the host; `secret` is scrubbed from any error text."""
    TRIES, BACKOFF, MAX_WAIT = 4, 1.0, 30.0
    def __init__(self, base_url: str, headers: dict, secret: str = "", timeout: float = TIMEOUT, interval: float = MIN_INTERVAL, ssl_context=None):
        if not base_url.startswith("https://") and not base_url.startswith("http://127.0.0.1") and not base_url.startswith("http://localhost"):
            raise ConnectorError("connectors only talk HTTPS (plain HTTP is allowed to localhost for testing)")
        self.base, self.headers, self.secret, self.timeout, self.interval = base_url.rstrip("/"), headers, secret, timeout, interval
        self._last = 0.0
        handlers = [_NoRedirect()] + ([urllib.request.HTTPSHandler(context=ssl_context)] if ssl_context is not None else [])
        self.opener = urllib.request.build_opener(*handlers)
        self.requests = 0

    def get(self, path: str, params: dict | None = None):
        wait = self.interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        url = self.base + path + (("?" + urllib.parse.urlencode(params)) if params else "")
        req = urllib.request.Request(url, headers={**self.headers, "Accept": "application/json", "User-Agent": "Mozilla/5.0 (compatible; pqc-atlas-readonly)"}, method="GET")
        for attempt in range(1, self.TRIES + 1):
            self._last = time.monotonic()
            self.requests += 1
            try:
                with self.opener.open(req, timeout=self.timeout) as r:
                    return json.loads(r.read(50_000_000).decode("utf-8", "replace") or "null")
            except urllib.error.HTTPError as e:
                if e.code in (429, 502, 503, 504) and attempt < self.TRIES:      # rate limit or a hiccup: a GET is safe to repeat
                    try:
                        ra = float(e.headers.get("Retry-After") or 0)
                    except (TypeError, ValueError):
                        ra = 0.0
                    time.sleep(min(self.MAX_WAIT, max(ra, self.BACKOFF * 2 ** (attempt - 1))))
                    continue
                try:
                    raw = e.read(2000).decode("utf-8", "replace")
                    try:                                                     # {"errors":[{"message":...}]} (Cloudflare) or {"message": ...} (Arvan) -> just the messages
                        j = json.loads(raw)
                        errs = j.get("errors") if isinstance(j, dict) else None
                        msgs = [str(x.get("message")) for x in (errs if isinstance(errs, list) else []) if isinstance(x, dict) and x.get("message")]
                        if not msgs and isinstance(j, dict) and j.get("message"):
                            msgs = [str(j["message"])]
                    except (ValueError, TypeError, AttributeError):
                        msgs = []
                    body = self._scrub(("; ".join(msgs) if msgs else raw[:300]).replace("\n", " ").strip())
                except Exception:
                    body = ""
                raise ConnectorError(f"HTTP {e.code} for GET {path}" + (f": {body}" if body else ""), auth=e.code in (401, 403)) from None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                if attempt < self.TRIES:
                    time.sleep(min(self.MAX_WAIT, self.BACKOFF * 2 ** (attempt - 1)))
                    continue
                raise ConnectorError(self._scrub(f"network error for GET {path}: {getattr(e, 'reason', e)}")) from None
            except json.JSONDecodeError:
                raise ConnectorError(f"non-JSON response for GET {path}") from None

    def post_readonly(self, url_or_path: str, body: bytes, headers: dict, allow: set, label: str):
        """POST used ONLY for read-only provider RPCs (AWS List*/Describe* JSON actions, OAuth token requests). `label` must be in `allow`."""
        if label not in allow:
            raise ConnectorError(f"refusing non-allow-listed POST '{label}'")
        wait = self.interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        url = url_or_path if url_or_path.startswith("http") else self.base + url_or_path
        if not (url.startswith("https://") or url.startswith("http://127.0.0.1") or url.startswith("http://localhost")):
            raise ConnectorError("connectors only talk HTTPS")
        req = urllib.request.Request(url, data=body, headers={**self.headers, **headers, "Accept": "application/json", "User-Agent": "Mozilla/5.0 (compatible; pqc-atlas-readonly)"}, method="POST")
        self._last = time.monotonic()
        self.requests += 1
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return json.loads(r.read(50_000_000).decode("utf-8", "replace") or "null")
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = self._scrub(e.read(300).decode("utf-8", "replace")).strip().replace("\n", " ")
            except Exception:  # noqa: BLE001
                pass
            raise ConnectorError(f"HTTP {e.code} for {label}" + (f": {detail}" if detail else ""), auth=e.code in (401, 403)) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ConnectorError(self._scrub(f"network error for {label}: {getattr(e, 'reason', e)}")) from None
        except json.JSONDecodeError:
            raise ConnectorError(f"non-JSON response for {label}") from None

    def _scrub(self, s: str) -> str:
        return s.replace(self.secret, "***") if self.secret else s


@dataclass
class Connector:
    kind: str
    label: str
    category: str
    description: str
    fields: list[Field] = field(default_factory=list)
    live: bool = True
    import_hint: str = ""
    special: str = ""

    def fetch(self, cfg: dict) -> dict:  # -> normalised export (secret-free)
        raise ConnectorError(f"{self.label} has no live connector in this version: export the data and import it instead. {self.import_hint}")

    def describe(self) -> dict:
        return {"kind": self.kind, "label": self.label, "category": self.category, "description": self.description, "live": self.live, "import_hint": self.import_hint, "special": self.special,
                "fields": [f.__dict__ for f in self.fields]}


def register(c: Connector):
    REGISTRY[c.kind] = c
    return c
