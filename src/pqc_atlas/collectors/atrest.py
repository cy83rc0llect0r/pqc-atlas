"""Data-at-rest discovery: encrypted-container headers (LUKS1/2, age, OpenPGP, OpenSSL 'enc').

Only headers / recipient stanzas are read. Ciphertext is never decrypted and no key is requested.
The model separates DATA encryption (symmetric) from KEY WRAPPING (possibly public-key):
a public-key recipient on an encrypted archive is a Shor-vulnerable *key-wrapping* finding even
though the bulk cipher is symmetric - exactly the long-lived-data exposure HNDL cares about.
"""
from __future__ import annotations

import base64
import json
import os
import re
import struct
from pathlib import Path

from .. import kb
from ..model import Asset, Observation, make_asset
from .base import Ctx, WalkStats, read_head, walk_files

PGP_PK_ALGOS = {1: "RSA", 2: "RSA", 3: "RSA", 16: "ElGamal", 18: "ECDH", 25: "X25519", 17: "DSA", 19: "ECDSA", 22: "Ed25519", 27: "Ed25519"}


def parse_luks(head: bytes) -> dict | None:
    if head[:6] != b"LUKS\xba\xbe":
        return None
    ver = struct.unpack(">H", head[6:8])[0]
    if ver == 1 and len(head) >= 592:
        return {"version": 1, "cipher": head[8:40].split(b"\0")[0].decode(), "mode": head[40:72].split(b"\0")[0].decode(),
                "hash": head[72:104].split(b"\0")[0].decode(), "key_bytes": struct.unpack(">I", head[108:112])[0]}
    if ver == 2:
        hdr_size = struct.unpack(">Q", head[8:16])[0]
        return {"version": 2, "hdr_size": hdr_size}
    return {"version": ver}


def luks2_json(path: Path, hdr_size: int) -> dict | None:
    try:
        with open(path, "rb") as fh:
            fh.seek(4096)
            raw = fh.read(max(0, min(hdr_size, 4 * 1024 * 1024) - 4096))
        return json.loads(raw.split(b"\0")[0])
    except (OSError, ValueError):
        return None


def parse_age(head: bytes) -> list[str] | None:
    if not head.startswith(b"age-encryption.org/v1\n"):
        return None
    stanzas = []
    for line in head.split(b"\n")[1:40]:
        if line.startswith(b"-> "):
            stanzas.append(line[3:].split(b" ")[0].decode("ascii", "replace"))
        elif line.startswith(b"---"):
            break
    return stanzas


def parse_pgp_packets(data: bytes) -> list[tuple[int, int | None]]:
    out, i = [], 0
    while i < len(data) and len(out) < 20:
        b = data[i]
        if not b & 0x80:
            break
        if b & 0x40:    # new format
            tag = b & 0x3F
            l = data[i + 1]
            i += 2
            if l >= 224 and l < 255:
                l = ((l - 192) << 8) + data[i] + 192
                i += 1
            elif l == 255:
                l = struct.unpack(">I", data[i:i + 4])[0]
                i += 4
            elif l >= 192:
                l = ((l - 192) << 8) + data[i] + 192
                i += 1
        else:
            tag = (b >> 2) & 0x0F
            lt = b & 3
            if lt == 0:
                l, i = data[i + 1], i + 2
            elif lt == 1:
                l, i = struct.unpack(">H", data[i + 1:i + 3])[0], i + 3
            elif lt == 2:
                l, i = struct.unpack(">I", data[i + 1:i + 5])[0], i + 5
            else:
                break
        body = data[i:i + l]
        algo = None
        if tag == 1 and len(body) > 10:       # PKESK: ver(1) keyid(8) algo(1)
            algo = body[9] if body[0] == 3 else None
        out.append((tag, algo))
        i += l
    return out


def scan_file(ctx: Ctx, asset: Asset, path: Path, rel: str, method: str = "atrest.inspect") -> bool:
    head = read_head(path, 8192)
    if not head:
        return False
    loc = rel
    attrs0 = {"data_class": "encrypted_container"}
    luks = parse_luks(head)
    if luks:
        if luks["version"] == 1:
            algo, p = kb.normalize(luks["cipher"])
            bits = luks["key_bytes"] * 8
            if "xts" in luks["mode"]:
                bits //= 2
            ctx.emit(Observation(asset_id=asset.id, category="data_at_rest", algorithm=algo if algo != kb.UNKNOWN else luks["cipher"], method=method,
                                 evidence_kind="confirmed_observed", location=loc, usage_state="configured", role="encryption",
                                 params={"key_bits": bits, "mode": luks["mode"].split("-")[0].upper()}, api="luks1.header", title=f"LUKS1 volume {luks['cipher']}-{luks['mode']} (hash {luks['hash']})",
                                 attrs={**attrs0, "key_management": "passphrase keyslots (PBKDF2)", "key_wrapping": False, "luks_hash": luks["hash"]},
                                 limitations=["LUKS1 uses PBKDF2 keyslots; LUKS1 is legacy - plan migration to LUKS2"]))
        elif luks["version"] == 2:
            js = luks2_json(path, luks.get("hdr_size", 0)) or {}
            segs = js.get("segments", {})
            for sid, seg in segs.items():
                enc = seg.get("encryption", "")
                algo, p = kb.normalize(enc.split("-")[0])
                ks = seg.get("sector_size")
                keybits = None
                for kslot in (js.get("keyslots", {}) or {}).values():
                    keybits = kslot.get("key_size", 0) * 8 or keybits
                params = {"mode": "XTS" if "xts" in enc else enc.split("-")[1].upper() if "-" in enc else None}
                if keybits:
                    params["key_bits"] = keybits // 2 if "xts" in enc else keybits
                kdfs = sorted({(k.get("kdf") or {}).get("type", "?") for k in (js.get("keyslots", {}) or {}).values()})
                ctx.emit(Observation(asset_id=asset.id, category="data_at_rest", algorithm=algo if algo != kb.UNKNOWN else enc, method=method, evidence_kind="confirmed_observed",
                                     location=loc, usage_state="configured", role="encryption", params={k: v for k, v in params.items() if v}, api=f"luks2.segment.{sid}",
                                     title=f"LUKS2 volume {enc} (keyslot KDF: {', '.join(kdfs)})",
                                     attrs={**attrs0, "key_management": "passphrase/keyfile/token keyslots", "key_wrapping": False, "kdf": kdfs},
                                     limitations=["LUKS2 keyslots are symmetric/KDF-based unless a Clevis/Tang or TPM2 token is bound; tokens are listed under the 'tokens' JSON area"] +
                                                 (["header JSON could not be parsed: cipher unknown"] if not js else [])))
            for tok in (js.get("tokens", {}) or {}).values():
                t = tok.get("type", "")
                if t.startswith("clevis"):
                    ctx.emit(Observation(asset_id=asset.id, category="data_at_rest", algorithm="ECDH", method=method, evidence_kind="inferred", location=loc, usage_state="configured",
                                         role="key_establishment", params={"curve": "P-256"}, api="luks2.token.clevis", title="LUKS2 clevis token (tang/TPM2 binding)",
                                         attrs={**attrs0, "key_wrapping": True, "key_management": "clevis (tang uses ECMR over an EC curve; tpm2 uses TPM key hierarchy)"},
                                         limitations=["clevis pin type/curve not decoded from the token payload; algorithm is an assumption for tang (McCallum-Relyea, EC-based)"]))
        return True
    stanzas = parse_age(head)
    if stanzas is not None:
        ctx.emit(Observation(asset_id=asset.id, category="data_at_rest", algorithm="ChaCha20-Poly1305", method=method, evidence_kind="confirmed_observed", location=loc,
                             usage_state="configured", role="encryption", api="age.payload", title="age-encrypted file: payload ChaCha20-Poly1305",
                             attrs={**attrs0, "key_wrapping": False}))
        for s in stanzas:
            mp = {"X25519": ("X25519", "age recipient X25519 (public-key key wrapping)"), "ssh-rsa": ("RSA", "age recipient ssh-rsa (public-key key wrapping)"),
                  "ssh-ed25519": ("X25519", "age recipient ssh-ed25519 (converted to X25519 for key wrapping)"), "scrypt": ("scrypt", "age passphrase recipient (scrypt)")}
            if s in mp:
                algo, title = mp[s]
                cat = "kdf" if algo == "scrypt" else "data_at_rest"
                ctx.emit(Observation(asset_id=asset.id, category=cat if algo != "scrypt" else "kdf", algorithm=algo, method=method, evidence_kind="confirmed_observed", location=loc,
                                     usage_state="configured", role="key_establishment" if algo != "scrypt" else "password_hash", api=f"age.stanza.{s}", title=title,
                                     attrs={**attrs0, "key_wrapping": algo != "scrypt", "key_management": "recipient private key held by recipient (not visible to scanner)"},
                                     limitations=["whether the organisation still holds the recipient private key (needed to re-encrypt) is unknown"]))
            else:
                ctx.emit(Observation(asset_id=asset.id, category="data_at_rest", algorithm=f"age-stanza:{s}", method=method, evidence_kind="confirmed_observed", location=loc,
                                     usage_state="configured", api=f"age.stanza.{s}", title=f"age recipient stanza of unrecognised type '{s}'", attrs={**attrs0, "ambiguous": True}))
        return True
    if head.startswith(b"Salted__"):
        ctx.emit(Observation(asset_id=asset.id, category="data_at_rest", algorithm="openssl-enc:unknown-cipher", method=method, evidence_kind="confirmed_observed", location=loc,
                             usage_state="configured", api="openssl.enc.salted", title="File produced by 'openssl enc' (Salted__ header); cipher not recorded in file",
                             attrs={**attrs0, "ambiguous": True, "key_management": "passphrase", "classical_flags": [("medium", "openssl enc defaults to MD5-based EVP_BytesToKey unless -pbkdf2 was used (not recorded in file)")]},
                             limitations=["cipher and KDF are not stored in the file: cannot be determined without the original command"]))
        return True
    txt = head.decode("latin-1", "ignore")
    if "-----BEGIN PGP MESSAGE-----" in txt or (head[:1] and head[0] & 0x80 and path.suffix.lower() in (".gpg", ".pgp")):
        try:
            if "BEGIN PGP MESSAGE" in txt:
                body = "".join(l for l in txt.split("\n\n", 1)[-1].splitlines() if l and not l.startswith(("=", "-----")))
                data = base64.b64decode(body[: (len(body) // 4) * 4])
            else:
                data = head
            pkts = parse_pgp_packets(data)
        except Exception:  # noqa: BLE001
            pkts = []
        found = False
        for tag, algo in pkts:
            if tag == 1 and algo is not None:
                a = PGP_PK_ALGOS.get(algo)
                ctx.emit(Observation(asset_id=asset.id, category="data_at_rest", algorithm=a or f"openpgp-pk-algo-{algo}", method=method, evidence_kind="confirmed_observed", location=loc,
                                     usage_state="configured", role="key_establishment", api=f"openpgp.pkesk.{algo}", title=f"OpenPGP message with public-key recipient (algorithm id {algo})",
                                     attrs={**attrs0, "key_wrapping": True, "ambiguous": a is None, "key_management": "recipient OpenPGP key"},
                                     limitations=["session key wrapped for a public-key recipient; bulk cipher is declared in the encrypted data packet and not decoded here"]))
                found = True
            elif tag == 3:
                ctx.emit(Observation(asset_id=asset.id, category="kdf", algorithm="CRYPT-LEGACY" if False else "HKDF", method=method, evidence_kind="confirmed_observed", location=loc, usage_state="configured",
                                     role="password_hash", api="openpgp.skesk", title="OpenPGP message with passphrase (S2K) recipient", attrs={**attrs0}))
                found = True
        if not found:
            ctx.emit(Observation(asset_id=asset.id, category="data_at_rest", algorithm="openpgp:unparsed", method=method, evidence_kind="heuristic", location=loc, usage_state="configured",
                                 api="openpgp.unparsed", title="OpenPGP data detected but recipient packets could not be parsed", attrs={**attrs0, "ambiguous": True}))
        return True
    return False


def collect(ctx: Ctx):
    for t in ctx.scope.targets.get("storage", []):
        name = t.get("name") or t["path"]
        if not ctx.scope.in_shard(f"storage:{name}"):
            continue
        asset = ctx.add_asset(make_asset("storage", name, None, path=t["path"]), "atrest.inspect")
        for k in ("retention_years", "sensitivity", "criticality", "key_exportable", "data_class"):
            if k in t:
                asset.context[k] = t[k]
        root = Path(t["path"])
        if not root.exists():
            ctx.cov.record(asset.id, "atrest.inspect", "inaccessible", f"{root} does not exist or is not readable", plane="storage")
            continue
        stats = WalkStats()
        n = 0
        hit = 0
        for p in walk_files(root, ctx.scope, stats):
            n += 1
            try:
                if scan_file(ctx, asset, p, os.path.relpath(p, root) if root.is_dir() else p.name):
                    hit += 1
            except Exception as e:  # noqa: BLE001
                ctx.note(f"atrest scan failed on {p}: {e}")
        ctx.cov.record(asset.id, "atrest.inspect", "partial" if stats.skipped_large or stats.skipped_unreadable else "success",
                       f"{n} files examined, {hit} recognised as encrypted containers (LUKS/age/OpenPGP/openssl-enc). Unrecognised formats (proprietary backup/DB encryption) are NOT identified",
                       plane="storage", walk=stats.as_dict())
