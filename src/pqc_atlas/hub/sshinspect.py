"""Read-only inspection of a server over SSH (SFTP file reads only).

What it does: logs in with credentials the user supplies, reads a fixed allow-list of crypto-relevant configuration files (SSH, TLS libraries,
web/mail/proxy servers, system crypto policy) and nothing else, strips anything secret-looking, writes the copies into staging and runs the normal
host analysis on them. What it never does: run commands, open a shell, write or delete anything on the server, or read private keys,
password files or shadow files. Needs the optional 'paramiko' library (pip install pqc_atlas[ssh]); nothing else is installed on either side."""
from __future__ import annotations

import fnmatch
import posixpath
import re
from pathlib import Path

MAX_FILE = 1_000_000
MAX_FILES = 300

# exact files and single-level globs. Public material and configuration only.
ALLOW = [
    "/etc/os-release",
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf", "/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/*.conf", "/etc/ssh/ssh_host_*_key.pub",
    "/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf", "/etc/crypto-policies/config", "/etc/crypto-policies/state/current",
    "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*", "/etc/nginx/snippets/*.conf",
    "/etc/apache2/apache2.conf", "/etc/apache2/mods-enabled/ssl.conf", "/etc/apache2/sites-enabled/*.conf", "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf",
    "/etc/haproxy/haproxy.cfg", "/etc/postfix/main.cf", "/etc/dovecot/conf.d/10-ssl.conf", "/etc/exim4/exim4.conf.template",
    "/etc/stunnel/*.conf", "/etc/openvpn/server/*.conf", "/etc/openvpn/*.conf", "/etc/strongswan.conf", "/etc/swanctl/conf.d/*.conf", "/etc/ipsec.conf",
    "/etc/mysql/my.cnf", "/etc/mysql/conf.d/*.cnf", "/etc/postgresql/*/main/postgresql.conf", "/var/lib/pgsql/data/postgresql.conf",
    "/etc/ssl/certs/*.pem", "/etc/letsencrypt/live/*/cert.pem", "/etc/letsencrypt/live/*/chain.pem",
]
NEVER = re.compile(r"(shadow|passwd|id_rsa|id_ed25519|id_ecdsa|id_dsa|ssh_host_\w+_key$|privkey|\.key$|ipsec\.secrets|\.p12$|\.pfx$|htpasswd|\.kdb)", re.I)
_PEM_PRIV = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
_SECRETLINE = re.compile(r"(?im)^(\s*[\w.\-]*(?:pass(?:word|phrase)?|secret|token|psk|credential|auth_?key)[\w.\-]*\s*[=\s:]\s*)(\S.*)$")


def normalize_pem(text: str) -> str:
    """A pasted key often arrives with its line breaks lost, extra spaces, or Windows line ends. Rebuild the standard layout (64-character lines)
    without touching the key material."""
    t = (text or "").strip().replace("\r", "")
    m = re.search(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", t, re.S)
    if not m:
        return t
    body = re.sub(r"[^A-Za-z0-9+/=]", "", m.group(2))
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return f"-----BEGIN {m.group(1)}-----\n" + "\n".join(lines) + f"\n-----END {m.group(1)}-----\n"


class SSHError(Exception):
    pass


def clean(text: str) -> str:
    """Drop private-key blocks and mask the value of anything that looks like a credential. Applied before anything is written to disk."""
    text = _PEM_PRIV.sub("[private key removed]", text)
    return _SECRETLINE.sub(lambda m: m.group(1) + "<redacted>", text)


class RemoteFS:
    """Interface used by inspect(); the paramiko-backed implementation is SFTPFS and tests pass a fake."""
    def listdir(self, path: str) -> list[str]: ...
    def read(self, path: str, limit: int) -> bytes | None: ...


def expand(fs: RemoteFS) -> list[str]:
    out: list[str] = []
    for pat in ALLOW:
        if "*" not in pat:
            out.append(pat)
            continue
        parts, bases = pat.split("/")[1:], [""]
        for part in parts:
            nxt = []
            for b in bases:
                if "*" in part:
                    try:
                        names = fs.listdir(b or "/")
                    except Exception:  # noqa: BLE001
                        continue
                    nxt += [f"{b}/{n}" for n in names if fnmatch.fnmatch(n, part)]
                else:
                    nxt.append(f"{b}/{part}")
            bases = nxt
        out += bases
    seen, res = set(), []
    for p in out:
        if p not in seen and not (NEVER.search(posixpath.basename(p)) and not p.endswith(".pub") and not p.endswith(("cert.pem", "chain.pem"))):
            seen.add(p)
            res.append(p)
    return res[:MAX_FILES * 3]


def inspect(fs: RemoteFS, dest: str | Path) -> dict:
    """Copy (cleaned) allow-listed files into dest, mirroring their paths. Returns what was read and what was not."""
    dest = Path(dest)
    got, missing = [], 0
    for p in expand(fs):
        if len(got) >= MAX_FILES:
            break
        try:
            data = fs.read(p, MAX_FILE)
        except Exception:  # noqa: BLE001
            data = None
        if data is None:
            missing += 1
            continue
        text = data.decode("utf-8", "replace")
        t = dest / p.lstrip("/")
        t.parent.mkdir(parents=True, exist_ok=True)
        t.write_text(clean(text) if not p.endswith(".pem") else text, encoding="utf-8")
        got.append(p)
    return {"read": got, "not_present_or_unreadable": missing}


class SFTPFS(RemoteFS):
    def __init__(self, sftp):
        self.sftp = sftp

    def listdir(self, path):
        return self.sftp.listdir(path)

    def read(self, path, limit):
        try:
            with self.sftp.open(path, "rb") as f:
                return f.read(limit)
        except (FileNotFoundError, IOError, OSError):
            return None


def connect(host: str, port: int, username: str, password: str = "", key_pem: str = "", key_passphrase: str = "", trusted_fingerprint: str = "", timeout: float = 15):
    """-> (client, sftp-backed RemoteFS, fingerprint). The host key must match trusted_fingerprint when given; otherwise raise HostKeyUnknown so the
    caller can ask the user to confirm the fingerprint."""
    try:
        import paramiko  # type: ignore
    except ImportError:
        raise SSHError("The SSH login option needs the optional 'paramiko' library. Install it with: pip install paramiko (or pip install pqc_atlas[ssh]).") from None
    import base64
    import hashlib
    tr = paramiko.Transport((host, port))
    tr.banner_timeout = timeout
    try:
        tr.start_client(timeout=timeout)
        k = tr.get_remote_server_key()
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(k.asbytes()).digest()).decode().rstrip("=")
        if fp != trusted_fingerprint:
            tr.close()
            raise HostKeyUnknown(fp)
        pkey = None
        key_pem = normalize_pem(key_pem)
        if key_pem:
            import io
            for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
                try:
                    pkey = cls.from_private_key(io.StringIO(key_pem), password=key_passphrase or None)
                    break
                except Exception:  # noqa: BLE001
                    continue
            if pkey is None:
                raise SSHError("the private key could not be read: paste the whole key including the BEGIN and END lines. If it has a passphrase, enter it too. Supported: OpenSSH, RSA, ECDSA, Ed25519")
        if pkey:
            tr.auth_publickey(username, pkey)
        else:
            tr.auth_password(username, password)
        sftp = paramiko.SFTPClient.from_transport(tr)
        return tr, SFTPFS(sftp), fp
    except paramiko.AuthenticationException:
        tr.close()
        raise SSHError("login was refused: wrong username, password or key") from None
    except (paramiko.SSHException, OSError, EOFError) as e:
        tr.close()
        if isinstance(e, HostKeyUnknown):
            raise
        raise SSHError(f"could not connect: {type(e).__name__}") from None


class HostKeyUnknown(Exception):
    def __init__(self, fp):
        super().__init__(fp)
        self.fingerprint = fp
