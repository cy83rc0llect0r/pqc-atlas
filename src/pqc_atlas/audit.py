"""Append-only, hash-chained audit log (tamper-evident, not tamper-proof)."""
from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path

from .model import now_iso


class AuditLog:
    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._prev = "0" * 64
        self.events: list[dict] = []
        if self.path and self.path.exists():
            for line in self.path.read_text().splitlines():
                try:
                    self._prev = json.loads(line)["hash"]
                except Exception:  # noqa: BLE001
                    pass

    def log(self, action: str, **fields):
        with self._lock:
            rec = {"ts": now_iso(), "action": action, **fields, "prev": self._prev}
            h = hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()
            rec["hash"] = h
            self._prev = h
            self.events.append(rec)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a") as fh:
                    fh.write(json.dumps(rec, sort_keys=True, default=str) + "\n")

    @staticmethod
    def verify(path: str | Path) -> tuple[bool, str]:
        prev = "0" * 64
        for i, line in enumerate(Path(path).read_text().splitlines(), 1):
            rec = json.loads(line)
            h = rec.pop("hash")
            if rec["prev"] != prev:
                return False, f"chain broken at line {i}"
            if hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest() != h:
                return False, f"record altered at line {i}"
            prev = h
        return True, "ok"
