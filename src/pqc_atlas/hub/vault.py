"""Encrypted credential store (API keys/tokens for connectors), stdlib only.

Construction (authenticated encryption, encrypt-then-MAC, built only from standard primitives because the stdlib has no AES):
  master key  : 32 random bytes in <data>/vault.key (mode 0600), OR derived with scrypt from a passphrase (PQC_ATLAS_PASSPHRASE / --passphrase-env)
                so the key never touches disk. A salt file is stored beside the data.
  per record  : random 16-byte nonce; subkeys enc/mac = HMAC-SHA256(master, "enc"/"mac");
                keystream block i = HMAC-SHA256(enc_key, nonce || i)  (HMAC-SHA256 as PRF in counter mode);
                tag = HMAC-SHA256(mac_key, version || nonce || ciphertext || record_id), compared in constant time before any decryption.
Honest limits: this is a purpose-built construction from vetted primitives, not AES-GCM; with the default key file, someone who can read the whole data
directory can decrypt - use a passphrase on shared machines. Secret values are never returned by the API, logged, exported or put in error text:
callers can only list metadata, replace, delete, or hand a decrypted value to a connector in memory."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
from pathlib import Path

from ..model import now_iso
from .db import Workspace

VERSION = b"\x01"


class VaultError(Exception):
    pass


def _prf(key: bytes, nonce: bytes, n: int) -> bytes:
    out, i = bytearray(), 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


class Vault:
    def __init__(self, ws: Workspace, passphrase: str | None = None):
        self.ws = ws
        self.mode = "passphrase" if passphrase else "keyfile"
        d = Path(ws.dir)
        if passphrase:
            salt_p = d / "vault.salt"
            if not salt_p.exists():
                self._write_private(salt_p, secrets.token_bytes(16))
            self.master = hashlib.scrypt(passphrase.encode(), salt=salt_p.read_bytes(), n=2 ** 15, r=8, p=1, maxmem=128 * 1024 * 1024, dklen=32)
        else:
            kp = d / "vault.key"
            if not kp.exists():
                self._write_private(kp, secrets.token_bytes(32))
            if os.name == "posix" and stat.S_IMODE(kp.stat().st_mode) & 0o077:
                os.chmod(kp, 0o600)
            self.master = kp.read_bytes()
        self.k_enc = hmac.new(self.master, b"enc", hashlib.sha256).digest()
        self.k_mac = hmac.new(self.master, b"mac", hashlib.sha256).digest()

    @staticmethod
    def _write_private(p: Path, data: bytes):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)

    def _seal(self, rid: str, plain: bytes) -> bytes:
        nonce = secrets.token_bytes(16)
        ct = bytes(a ^ b for a, b in zip(plain, _prf(self.k_enc, nonce, len(plain))))
        tag = hmac.new(self.k_mac, VERSION + nonce + ct + rid.encode(), hashlib.sha256).digest()
        return VERSION + nonce + ct + tag

    def _open(self, rid: str, blob: bytes) -> bytes:
        if len(blob) < 1 + 16 + 32 or blob[:1] != VERSION:
            raise VaultError("stored credential is corrupt")
        nonce, ct, tag = blob[1:17], blob[17:-32], blob[-32:]
        want = hmac.new(self.k_mac, VERSION + nonce + ct + rid.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(tag, want):
            raise VaultError("cannot decrypt credential: wrong passphrase/key file, or the record was tampered with")
        return bytes(a ^ b for a, b in zip(ct, _prf(self.k_enc, nonce, len(ct))))

    # ---- API: no method returns a secret value except get_secret (used in-process by connectors) --------------------------------------
    def put(self, kind: str, label: str, fields: dict, cred_id: str | None = None) -> str:
        fields = {k: str(v) for k, v in fields.items() if v not in (None, "")}
        if not fields:
            raise VaultError("nothing to store")
        now = now_iso()
        if cred_id:
            if not self.ws.one("SELECT 1 FROM credentials WHERE id=?", (cred_id,)):
                raise VaultError("unknown credential")
            self.ws.x("UPDATE credentials SET blob=?, label=COALESCE(NULLIF(?,''),label), updated=? WHERE id=?", (self._seal(cred_id, json.dumps(fields).encode()), label, now, cred_id))
            self.ws.event("credential", cred_id, "replaced", note="secret value replaced (value not logged)")
            return cred_id
        cid = "cred-" + secrets.token_hex(6)
        self.ws.x("INSERT INTO credentials(id,kind,label,blob,created,updated) VALUES(?,?,?,?,?,?)", (cid, kind, label or kind, self._seal(cid, json.dumps(fields).encode()), now, now))
        self.ws.event("credential", cid, "created", note=f"{kind}; fields: {', '.join(sorted(fields))} (values not logged)")
        return cid

    def get_secret(self, cred_id: str) -> dict:
        r = self.ws.one("SELECT blob FROM credentials WHERE id=?", (cred_id,))
        if not r:
            raise VaultError("unknown credential")
        out = json.loads(self._open(cred_id, bytes(r["blob"])))
        self.ws.x("UPDATE credentials SET last_used=? WHERE id=?", (now_iso(), cred_id))
        return out

    def delete(self, cred_id: str) -> bool:
        r = self.ws.one("SELECT 1 FROM credentials WHERE id=?", (cred_id,))
        if r:
            self.ws.x("DELETE FROM credentials WHERE id=?", (cred_id,))
            self.ws.event("credential", cred_id, "deleted")
        return bool(r)

    def list(self) -> list[dict]:
        return [{"id": r["id"], "kind": r["kind"], "label": r["label"], "created": r["created"], "updated": r["updated"], "last_used": r["last_used"], "has_secret": True}
                for r in self.ws.q("SELECT id,kind,label,created,updated,last_used FROM credentials ORDER BY created")]
