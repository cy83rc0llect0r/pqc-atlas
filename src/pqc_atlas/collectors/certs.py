"""Certificate, trust-store and SSH key material discovery (metadata only).

Private keys are NEVER decoded. For PEM private keys only the header label is
read (type is known from the label); for OpenSSH-format private keys only the
unencrypted public-key section is parsed. File mode is recorded.
"""
from __future__ import annotations

import base64
import os
import re
import struct
from datetime import datetime, timezone
from pathlib import Path

from ..model import Asset, Observation, make_asset
from ..redact import PEM_HEADER_RE
from . import x509
from .base import Ctx, is_test_path, read_head, read_text_safe

CERT_EXT = {".pem", ".crt", ".cer", ".der", ".cert", ".ca-bundle"}
TRUST_STORE_HINTS = ("ca-certificates", "ca-bundle", "/etc/pki/", "/etc/ssl/certs", "trust/anchors", "java/security/cacerts")


def cert_covers(c, host: str) -> bool:
    """Wildcard-aware name match: any SAN or the CN covers the hostname."""
    return names_cover(c.subject, c.san_dns, host)


def names_cover(subject: str, san: list, host: str) -> bool:
    """Wildcard-aware name match from a subject DN and a SAN list.
    '*.example.test' matches 'a.example.test' (one label) but not 'a.b.example.test'."""
    host = (host or "").lower().strip(".")
    if not host:
        return True
    names = [n.lower().strip() for n in (san or [])]
    m = re.search(r"CN\s*=\s*([^,]+)", subject or "")
    if m:
        names.append(m.group(1).strip().lower())
    for n in names:
        if n.startswith("*."):
            base = n[2:]
            if host.endswith("." + base):
                prefix = host[: len(host) - len(base) - 1]
                if prefix and "." not in prefix:
                    return True
        elif host == n:
            return True
    return False


def _readable_cert_name(subject: str, serial: str) -> str:
    m = re.search(r"CN\s*=\s*([^,]+)", subject or "")
    return (m.group(1).strip() if m else (subject or serial[:12]))


def cert_observations(ctx: Ctx, parent: Asset, der: bytes, location: str, method: str, kind: str = "confirmed_observed",
                      usage: str = "configured", extra_attrs: dict | None = None, trust_store: bool = False, limitations=None) -> None:
    try:
        c = x509.parse_certificate(der)
    except x509.DERError as e:
        ctx.note(f"unparseable certificate at {location}: {e}")
        ctx.cov.record(parent.id, method, "partial", f"certificate at {location} could not be parsed: {e}")
        return
    if trust_store:
        # trust-store bundles hold hundreds of roots: aggregate under the parent asset instead of one asset per root
        cert_asset = parent
        location = location.split("#")[0]
    else:
        cert_asset = ctx.add_asset(make_asset("certificate", c.serial[:24] + "|" + c.subject[:60], parent.id,
                                              subject=c.subject, issuer=c.issuer, not_after=c.not_after, location=location), method)
    attrs = dict(subject=c.subject, issuer=c.issuer, not_before=c.not_before, not_after=c.not_after, validity_years=c.validity_years,
                 is_ca=c.is_ca, self_signed=c.self_signed, san=c.san_dns[:10], serial=c.serial[:16])
    tags = []
    if c.is_ca and c.self_signed:
        tags.append("root_ca")
    elif c.is_ca:
        tags.append("intermediate_ca")
    if extra_attrs:
        attrs.update(extra_attrs)
    # trust status: presence in a platform trust store IS active trust (that is what a trust store means);
    # anything else defaults to not_checked unless the caller (e.g. the TLS chain probe) says otherwise
    attrs.setdefault("trust_status", "confirmed_trusted" if trust_store else "not_checked")
    if trust_store and attrs["trust_status"] == "confirmed_trusted":
        attrs.setdefault("trust_basis", "certificate located in a platform trust store")
    attrs["trust_tags"] = tags + list(attrs.get("trust_tags", []))
    # C10: a SELF-SIGNED NON-CA certificate is a default/placeholder certificate (e.g. an ingress
    # controller's fake certificate), not one of the organisation's leaf certificates: it gets its own
    # classical finding and is routed away from the "Leaf certificates" group by the report model.
    if not c.is_ca and c.self_signed:
        attrs["self_signed_leaf"] = True
        fake_attrs = {"subject": c.subject, "issuer": c.issuer, "serial": c.serial[:16], "san": c.san_dns[:10],
                      "self_signed_leaf": True, "cert_names": [_readable_cert_name(c.subject, c.serial)] + list(c.san_dns[:5]),
                      "verify_error": attrs.get("verify_error", "")}
        if attrs.get("covers_hostname") is False:
            # a placeholder ABSORBS its hostname mismatch: the scanned hostname is recorded here as
            # evidence instead of a second, separate hostname-mismatch finding
            fake_attrs["covers_hostname"] = False
            fake_attrs["scanned_hostname"] = attrs.get("scanned_hostname", "")
        ctx.emit(Observation(asset_id=parent.id, category="config", algorithm="CERT-DEFAULT-FAKE", method=method, evidence_kind=kind,
                             location=location, usage_state=usage, api="x509.default_fake",
                             title="Default or self-signed certificate served",
                             detail={"subject": c.subject, "issuer": c.issuer, "names": list(c.san_dns[:5]),
                                     "verify_error": attrs.get("verify_error", ""), **{k: v for k, v in fake_attrs.items() if k in ("covers_hostname", "scanned_hostname")}},
                             attrs=fake_attrs, limitations=limitations or []))
    # certificate validity window: expired / not yet valid / expiring soon are their own findings
    # (a certificate that cannot be used is urgent regardless of its algorithms). Emitted as CONFIG
    # findings on the presenting endpoint (never as certificate-family findings, so no report title
    # can show a rule id as an algorithm), with the real trust-path result and - when verification
    # failed - the verify_error listed as evidence here instead of a separate untrusted-chain finding.
    nb, na = x509.validity_window(c)
    now = datetime.now(timezone.utc)
    vattrs = dict(subject=c.subject, issuer=c.issuer, serial=c.serial[:16], not_before=c.not_before,
                  not_after=c.not_after, is_ca=c.is_ca, self_signed=c.self_signed,
                  trust_status=attrs.get("trust_status", "not_checked"), chain_source=attrs.get("chain_source", ""))
    if attrs.get("verify_error"):
        vattrs["verify_error"] = attrs["verify_error"]
    if attrs.get("trust_basis"):
        vattrs["trust_basis"] = attrs["trust_basis"]
    if nb and na:
        if na < now:
            days_overdue = max(0, (now - na).days)
            ctx.emit(Observation(asset_id=parent.id, category="config", algorithm="CERT-EXPIRED", method=method,
                                 evidence_kind=kind, location=location, usage_state=usage, api="x509.validity",
                                 title=f"Certificate expired on {na.date().isoformat()} ({days_overdue} days overdue)",
                                 detail={**vattrs, "expired_on": na.date().isoformat(), "days_overdue": days_overdue},
                                 attrs={**vattrs, "protocol": "tls", "expired_on": na.date().isoformat(),
                                        "days_overdue": days_overdue}, limitations=limitations or []))
        elif nb > now:
            days_ahead = (nb - now).days
            ctx.emit(Observation(asset_id=parent.id, category="config", algorithm="CERT-NOT-YET-VALID", method=method,
                                 evidence_kind=kind, location=location, usage_state=usage, api="x509.validity",
                                 title=f"Certificate not valid until {nb.date().isoformat()} ({days_ahead} days from the scan)",
                                 detail={**vattrs, "valid_from": nb.date().isoformat(), "days_until_valid": days_ahead},
                                 attrs={**vattrs, "protocol": "tls", "valid_from": nb.date().isoformat(),
                                        "days_until_valid": days_ahead}, limitations=limitations or []))
        else:
            days = (na - now).days
            if days <= 30:
                ctx.emit(Observation(asset_id=parent.id, category="config", algorithm="CERT-EXPIRING-SOON", method=method,
                                     evidence_kind=kind, location=location, usage_state=usage, api="x509.validity",
                                     title=f"Certificate expires {na.date().isoformat()} (in {days} days)",
                                     detail={**vattrs, "expires_on": na.date().isoformat(), "days_remaining": days},
                                     attrs={**vattrs, "protocol": "tls", "expires_on": na.date().isoformat(),
                                            "days_remaining": days}, limitations=limitations or []))
    # certificate signature (issuer's key signed this cert)
    cat = "trust_store" if trust_store else "certificate"
    sp = dict(c.sig_params)
    ctx.emit(Observation(asset_id=cert_asset.id, category=cat, algorithm=c.sig_algorithm, method=method, evidence_kind=kind, location=location,
                         usage_state=usage, role="signature", params=sp, api="x509.signature",
                         title=f"Certificate signature algorithm ({c.sig_algorithm}{'/' + sp['hash'] if sp.get('hash') else ''}) for {c.subject or c.serial[:12]}",
                         detail={"sig_oid": c.sig_oid, **{k: v for k, v in attrs.items() if k in ('subject', 'issuer', 'not_after')}},
                         attrs=attrs, limitations=limitations or []))
    # subject public key
    kp = dict(c.key_params)
    ctx.emit(Observation(asset_id=cert_asset.id, category=cat, algorithm=c.key_algorithm, method=method, evidence_kind=kind, location=location,
                         usage_state=usage, role="signature", params=kp, api="x509.subject_public_key",
                         title=f"Certificate public key ({c.key_algorithm}{' ' + str(kp.get('key_bits')) if kp.get('key_bits') else ''}) for {c.subject or c.serial[:12]}",
                         detail={"key_oid": c.key_oid, "subject": c.subject}, attrs=attrs, limitations=limitations or []))
    if c.unknown_oids:
        ctx.emit(Observation(asset_id=cert_asset.id, category=cat, algorithm="unknown-oid:" + ",".join(c.unknown_oids), method=method,
                             evidence_kind=kind, location=location, usage_state=usage, api="x509.unknown_oid",
                             title="Certificate uses an OID not in the knowledge base", detail={"oids": c.unknown_oids}, attrs={"ambiguous": True}))


def ssh_blob_type(blob: bytes) -> tuple[str, dict]:
    try:
        n = struct.unpack(">I", blob[:4])[0]
        t = blob[4:4 + n].decode()
        rest = blob[4 + n:]
        params = {}
        if t == "ssh-rsa":
            el = struct.unpack(">I", rest[:4])[0]
            rest2 = rest[4 + el:]
            nl = struct.unpack(">I", rest2[:4])[0]
            modulus = rest2[4:4 + nl].lstrip(b"\x00")
            params["key_bits"] = len(modulus) * 8 - (8 - modulus[0].bit_length()) if modulus else 0
        elif t.startswith(("ecdsa-sha2-", "sk-ecdsa")):
            params["curve"] = {"nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521"}.get(t.split("-")[-1].split("@")[0], "")
        return t, params
    except Exception:  # noqa: BLE001
        return "", {}


SSH_TYPE_MAP = {"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "Ed25519", "sk-ssh-ed25519@openssh.com": "Ed25519",
                "ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA", "ecdsa-sha2-nistp521": "ECDSA",
                "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA"}


def _emit_ssh_key(ctx, parent, t, params, location, role_tag, method, kind="confirmed_observed", extra=None):
    algo = SSH_TYPE_MAP.get(t)
    if not algo:
        ctx.emit(Observation(asset_id=parent.id, category="key_material", algorithm="ssh-keytype:" + t, method=method, evidence_kind=kind,
                             location=location, usage_state="configured", api="ssh.key_type", title=f"SSH key of unrecognised type {t}",
                             attrs={"ambiguous": True}))
        return
    ka = ctx.add_asset(make_asset("ssh_key", f"{role_tag}:{location}", parent.id, key_type=t, path=location), method)
    ctx.emit(Observation(asset_id=ka.id, category="key_material", algorithm=algo, method=method, evidence_kind=kind, location=location,
                         usage_state="configured", role="signature", params=params, api="ssh.key",
                         title=f"SSH {role_tag} key {t}{' ' + str(params.get('key_bits')) if params.get('key_bits') else ''}",
                         attrs={"trust_tags": ["device_identity"] if role_tag == "host_key" else [], **(extra or {})}))


def scan_file(ctx: Ctx, host: Asset, path: Path, rel: str, method: str = "host.certs") -> bool:
    """Examine one file for cert/key material. Returns True if handled as crypto material."""
    name = path.name
    suffix = path.suffix.lower()
    head = read_head(path, 8192)
    if head is None:
        return False
    handled = False
    is_pem = b"-----BEGIN " in head
    # --- OpenSSH private key (parse only the clear public section) ---
    if b"-----BEGIN OPENSSH PRIVATE KEY-----" in head:
        try:
            txt = head.decode("ascii", "ignore")
            b64 = "".join(l for l in txt.splitlines() if l and not l.startswith("-----"))
            raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
            if raw.startswith(b"openssh-key-v1\x00"):
                off = len(b"openssh-key-v1\x00")
                for _ in range(3):  # ciphername, kdfname, kdfoptions
                    ln = struct.unpack(">I", raw[off:off + 4])[0]
                    off += 4 + ln
                off += 4  # nkeys
                ln = struct.unpack(">I", raw[off:off + 4])[0]
                blob = raw[off + 4:off + 4 + ln]
                t, params = ssh_blob_type(blob)
                mode = oct(os.stat(path).st_mode & 0o777)
                _emit_ssh_key(ctx, host, t, params, rel, "private_key_file", method, extra={"file_mode": mode, "private_key_on_disk": True,
                                                                                         "classical_flags": [("medium", f"private key file with mode {mode}")] if (os.stat(path).st_mode & 0o077) else []})
                handled = True
        except Exception as e:  # noqa: BLE001
            ctx.note(f"openssh key parse failed at {rel}: {e}")
        return handled
    # --- PEM private keys: header label only ---
    m = PEM_HEADER_RE.search(head.decode("latin-1")) if is_pem else None
    if m:
        label = m.group(1)
        algo = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC-KEYTYPE", "DSA PRIVATE KEY": "DSA"}.get(label)
        mode = os.stat(path).st_mode & 0o777
        flags = [("medium", f"private key file readable by group/other (mode {oct(mode)})")] if mode & 0o077 else []
        in_test = is_test_path(rel)
        ctx.emit(Observation(asset_id=host.id, category="key_material", algorithm=algo or f"pem-private-key:{label}", method=method,
                             evidence_kind="confirmed_observed", location=rel, usage_state="test_or_dev" if in_test else "configured",
                             role="signature" if algo else "", api="pem.private_key_header",
                             title=f"Private key file on disk ({label})", detail={"pem_label": label, "file_mode": oct(mode), "key_body_read": False},
                             limitations=["key size/type not decoded: private-key bodies are never parsed"] if label == "PRIVATE KEY" or label == "ENCRYPTED PRIVATE KEY" else [],
                             attrs={"private_key_on_disk": True, "classical_flags": flags, "ambiguous": algo is None}))
        handled = True
    # --- certificates ---
    certs: list[bytes] = []
    if is_pem and b"BEGIN CERTIFICATE" in head or (is_pem and suffix in CERT_EXT):
        text = read_text_safe(path, 4_000_000)
        if text:
            certs = x509.pem_certs(text)
    elif suffix in (".der", ".cer", ".crt") and x509.is_der_cert(head):
        try:
            certs = [path.read_bytes()]
        except OSError:
            pass
    ts = any(h in ("/" + rel.replace(os.sep, "/")) for h in TRUST_STORE_HINTS) or len(certs) > 20
    for i, der in enumerate(certs[:2000]):
        cert_observations(ctx, host, der, f"{rel}#{i}" if len(certs) > 1 else rel, method, trust_store=ts)
        handled = True
    # --- SSH public keys / authorized_keys / known_hosts ---
    lname = name.lower()
    if lname.endswith(".pub") or lname in ("authorized_keys", "authorized_keys2", "known_hosts", "ssh_known_hosts") or "ssh_host_" in lname:
        text = read_text_safe(path, 2_000_000)
        if text:
            role = "host_key" if "ssh_host_" in lname else "known_host_key" if "known_hosts" in lname else "authorized_key" if "authorized" in lname else "public_key"
            for ln_no, line in enumerate(text.splitlines(), 1):
                toks = line.split()
                for j, tok in enumerate(toks):
                    if tok in SSH_TYPE_MAP and j + 1 < len(toks):
                        try:
                            blob = base64.b64decode(toks[j + 1] + "=" * (-len(toks[j + 1]) % 4))
                        except Exception:  # noqa: BLE001
                            break
                        t, params = ssh_blob_type(blob)
                        if t:
                            _emit_ssh_key(ctx, host, t, params, f"{rel}:{ln_no}", role, method)
                            handled = True
                        break
    return handled
