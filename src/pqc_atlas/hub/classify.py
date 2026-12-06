"""Recognizer registry: look at an upload and propose what it is. Recognizers are plain functions registered with @recognizer; new formats are added
by registering another one (no core change). Each returns Candidates with a confidence and a human-readable reason. Nothing here executes the data."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field

from ..collectors import config as CFG

RECOGNIZERS = []
HOST_RE = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
HOSTPORT_RE = re.compile(r"^([a-z0-9.-]+|\[[0-9a-f:]+\]):(\d{1,5})$", re.I)
TYPE_SYNONYMS = {"domain": "domain", "dns": "domain", "fqdn": "domain", "host": "server", "hostname": "server", "server": "server", "vm": "vm", "ip": "ip_address", "ip_address": "ip_address",
                 "firewall": "firewall", "fortigate": "firewall", "vpn": "vpn_gateway", "waf": "waf", "lb": "load_balancer", "loadbalancer": "load_balancer", "load_balancer": "load_balancer",
                 "router": "router", "switch": "switch", "database": "database", "db": "database", "endpoint": "endpoint", "url": "endpoint", "api": "endpoint", "cdn": "cdn",
                 "repo": "repository", "repository": "repository", "k8s": "k8s_cluster", "cluster": "k8s_cluster", "certificate": "certificate", "cert": "certificate", "saas": "saas_platform",
                 "workstation": "workstation", "pc": "workstation", "proxy": "reverse_proxy", "gateway": "api_gateway", "storage": "storage", "kms": "kms", "hsm": "hsm", "idp": "identity_provider"}


def recognizer(fn):
    RECOGNIZERS.append(fn)
    return fn


@dataclass
class Candidate:
    id: str
    label: str
    conf: float
    reason: str
    kind: str                     # ingest strategy
    wtype: str = ""               # workspace asset type suggested
    params: dict = field(default_factory=dict)

    def to_dict(self):
        return self.__dict__.copy()


def _text(data: bytes) -> str | None:
    if b"\x00" in data[:4096]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1") if len(data) < 5_000_000 else None


def sniff(name: str, data: bytes) -> dict:
    n = name.lower()
    if data[:4] == b"PK\x03\x04":
        return {"fmt": "zip"}
    if data[:2] == b"\x1f\x8b" or n.endswith((".tar", ".tgz", ".tar.gz")) or (len(data) > 262 and data[257:262] == b"ustar"):
        return {"fmt": "tar"}
    t = _text(data)
    if t is None:
        return {"fmt": "binary"}
    s = t.lstrip()
    if s[:1] in "{[":
        try:
            return {"fmt": "json", "text": t, "obj": json.loads(t)}
        except json.JSONDecodeError:
            pass
    if "-----BEGIN " in t:
        return {"fmt": "pem", "text": t}
    return {"fmt": "text", "text": t}


def classify_host_token(tok: str) -> tuple[str, str] | None:
    """-> (workspace type, normalised value) for one host-like token, else None."""
    tok = tok.strip().strip(",;")
    if not tok or tok.startswith("#"):
        return None
    if re.match(r"^https?://", tok, re.I):
        return "endpoint", tok
    try:
        ipaddress.ip_address(tok.strip("[]"))
        return "ip_address", tok
    except ValueError:
        pass
    try:
        if "/" in tok:
            ipaddress.ip_network(tok, strict=False)
            return "ip_range", tok
    except ValueError:
        pass
    if HOSTPORT_RE.match(tok):
        return "endpoint", tok
    if HOST_RE.match(tok):
        labels = tok.lstrip("*.").split(".")
        return ("subdomain" if len(labels) > 2 and not tok.startswith("*.") else "domain"), tok.lower()
    return None


def parse_ports(v) -> list[int]:
    """'443, 8443' / [443] / 443 -> sorted unique valid ports."""
    toks = re.split(r"[,\s;]+", v) if isinstance(v, str) else ([v] if isinstance(v, int) else list(v or []))
    out = set()
    for t in toks:
        try:
            n = int(t)
        except (TypeError, ValueError):
            continue
        if 0 < n < 65536:
            out.add(n)
    return sorted(out)


def parse_target(tok: str) -> tuple[str, str, list[int], str] | None:
    """One pasted token -> (workspace type, host or value, ports, note). 'host:443,8443' and URLs such as
    'https://h.example:8443/path' all give the same host asset (a host is never re-added per port; a URL path is
    dropped because TLS is assessed per host:port). An explicit port is scanned exactly as given, never widened
    with 443. 'http://' WITHOUT a port is recorded as plain HTTP on port 80 (a note, not a TLS target); bare IPv6
    stays whole ('fd00::1'), bracketed forms may carry a port ('[fd00::1]:8443')."""
    tok = tok.strip().strip(";,")
    if not tok or tok.startswith("#"):
        return None
    scheme = ""
    m = re.match(r"^(https?)://([^/?#]+)", tok, re.I)
    if m:
        scheme, tok = m[1].lower(), m[2]                       # any path/query/fragment after the host is dropped
    host, ports = tok, []
    b = re.fullmatch(r"\[([0-9a-f:]+)\](?::(\d{1,5}))?", tok, re.I)
    if b:
        host, ports = b[1], [int(b[2])] if b[2] else []
    elif tok.count(":") == 1:
        h, p = tok.split(":", 1)
        if re.fullmatch(r"\d{1,5}(?:,\d{1,5})*", p):
            host, ports = h, parse_ports(p)
    c = classify_host_token(host)
    if not c and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", host, re.I) and not host.startswith("*."):
        c = ("server", host)                                   # single-label hostname ('host:8000') is still a target
    if not c:
        return None
    note = ""
    if scheme == "http" and not ports:                         # no port given: nothing to scan but port 80, and no TLS there
        ports = [80]
        note = "plain HTTP on port 80, no TLS"
    return c[0], c[1], list(ports), note


@recognizer
def r_host_list(name, info):
    if info["fmt"] != "text":
        return []
    lines = [l.strip() for l in info["text"].splitlines() if l.strip() and not l.strip().startswith("#")]
    if not lines or len(lines) > 200_000:
        return []
    hits = [classify_host_token(l.split()[0]) for l in lines if len(l.split()) <= 2]
    ok = sum(1 for h in hits if h)
    if ok and ok / len(lines) >= 0.8:
        return [Candidate("host_list", f"List of {ok} hosts / domains / IPs / URLs", min(0.97, 0.7 + 0.27 * ok / len(lines)), f"{ok} of {len(lines)} lines look like hosts, domains, IPs, CIDRs or URLs", "declared_list")]
    return []


@recognizer
def r_csv(name, info):
    if info["fmt"] != "text" or "," not in info["text"][:4000]:
        return []
    try:
        rows = list(csv.DictReader(io.StringIO(info["text"])))
    except csv.Error:
        return []
    if not rows or not rows[0] or len(rows[0]) < 2:
        return []
    cols = [c.strip().lower() for c in rows[0].keys() if c]
    namecol = next((c for c in cols if c in ("name", "host", "hostname", "fqdn", "domain", "address", "ip", "url", "asset", "endpoint")), None)
    if not namecol:
        return []
    typecol = next((c for c in cols if c in ("type", "asset_type", "kind", "category", "class")), None)
    return [Candidate("asset_csv", f"Asset inventory table ({len(rows)} rows)", 0.9 if typecol else 0.82, f"CSV with a '{namecol}' column" + (f" and a '{typecol}' column used to infer types" if typecol else "; types inferred from values"),
                      "declared_csv", params={"namecol": namecol, "typecol": typecol, "rows": len(rows), "columns": cols})]


@recognizer
def r_pem(name, info):
    if info["fmt"] != "pem":
        return []
    t = info["text"]
    kinds = set(re.findall(r"-----BEGIN ([A-Z0-9 ]+)-----", t))
    out = []
    if any("CERTIFICATE" in k for k in kinds):
        out.append(Candidate("pem_cert", f"Certificate file ({len(re.findall('BEGIN CERTIFICATE', t))} cert(s))", 0.95, "PEM CERTIFICATE block(s)", "pem", "certificate"))
    if any("PRIVATE KEY" in k for k in kinds):
        out.append(Candidate("pem_key", "File containing a PRIVATE KEY", 0.95, "PEM private-key block: only metadata (algorithm, size) is read; the key material is never stored or shown", "pem", "key_material"))
    return out


@recognizer
def r_fortios(name, info):
    if info["fmt"] != "text":
        return []
    t = info["text"]
    if re.search(r"(?m)^#config-version=FG|^config system global\b", t[:200_000]):
        return [Candidate("fortios", "FortiGate / FortiOS configuration", 0.96, "FortiOS 'config ... end' syntax", "fortios", "firewall")]
    return []


@recognizer
def r_config(name, info):
    if info["fmt"] != "text":
        return []
    t, out = info["text"], []
    kind = CFG.config_kind(name)
    if kind:
        out.append(Candidate(f"cfg_{kind}", f"{kind} configuration", 0.9, f"file name matches the conventional {kind} config", "config", {"nginx": "web_server", "apache": "web_server", "haproxy": "load_balancer", "sshd": "server", "ipsec": "vpn_gateway", "openvpn": "vpn_gateway", "wireguard": "vpn_gateway"}.get(kind, "config_file"), {"cfg_kind": kind}))
        return out
    probes = [("nginx", r"(?m)^\s*(server|http)\s*\{|ssl_protocols|ssl_certificate\b", "web_server"), ("sshd", r"(?mi)^\s*(KexAlgorithms|HostKeyAlgorithms|PermitRootLogin|Ciphers)\s", "server"),
              ("haproxy", r"(?m)^\s*(frontend|backend|global)\b[\s\S]*?\bbind\b", "load_balancer"), ("apache", r"(?i)SSLProtocol|SSLCipherSuite|<VirtualHost", "web_server"),
              ("openssl_cnf", r"(?m)^\[ *(req|ca|default_ca|tls_system_default) *\]", "config_file")]
    for k, rx, wt in probes:
        if re.search(rx, t[:300_000]):
            out.append(Candidate(f"cfg_{k}", f"{k} configuration (by content)", 0.62, f"content looks like a {k} config but the file name does not say so - please confirm", "config", wt, {"cfg_kind": k}))
    return out


@recognizer
def r_cdn(name, info):
    o = info.get("obj")
    if info["fmt"] != "json" or not isinstance(o, dict):
        return []
    if o.get("format") == "pqc-atlas-cloud/1":
        return [Candidate("cloud_native", f"Cloud inventory ({o.get('provider', '?')}, {len(o.get('exports', []))} export(s))", 0.98, "pqc-atlas-cloud/1 format", "cloud_envelope", "cloud_resource")]
    if o.get("format") == "pqc-atlas-cdn/1":
        return [Candidate("cdn_native", f"CDN export ({o.get('provider', '?')}, {len(o.get('zones', []))} zones)", 0.98, "pqc-atlas-cdn/1 format", "cdn", "cdn_zone")]
    return []


@recognizer
def r_cloud(name, info):
    o = info.get("obj")
    if info["fmt"] != "json":
        return []
    out = []
    if isinstance(o, dict):
        ks = set(o)
        if "Keys" in ks or "KeyMetadata" in ks:
            out.append(Candidate("aws_kms", "AWS KMS key list/describe export", 0.9, "KeyMetadata/Keys structure", "cloud", "kms_key", {"provider": "aws-kms"}))
        if "CertificateSummaryList" in ks or "Certificate" in ks and "DomainName" in str(o)[:2000]:
            out.append(Candidate("aws_acm", "AWS ACM certificate export", 0.88, "CertificateSummaryList / ACM Certificate", "cloud", "certificate", {"provider": "aws-acm"}))
        if "cryptoKeys" in ks or ("cryptoKeyVersions" in ks):
            out.append(Candidate("gcp_kms", "GCP Cloud KMS export", 0.9, "cryptoKeys structure", "cloud", "kms_key", {"provider": "gcp-kms"}))
        if "keys" in ks and "keyVault" not in ks and not out and isinstance(o.get("keys"), list) and o["keys"] and isinstance(o["keys"][0], dict) and ("kid" in o["keys"][0] or "key" in o["keys"][0]):
            out.append(Candidate("azure_kv", "Azure Key Vault key list", 0.78, "keys with kid/key entries", "cloud", "key_vault", {"provider": "azure-keyvault"}))
        if o.get("bomFormat") == "CycloneDX" or "spdxVersion" in ks:
            out.append(Candidate("sbom", "SBOM (CycloneDX/SPDX)", 0.97, "bomFormat / spdxVersion", "sbom", "sbom"))
        if o.get("kind") == "List" and isinstance(o.get("items"), list) and o["items"]:
            kinds = sorted({i.get("kind") for i in o["items"] if isinstance(i, dict)})
            out.append(Candidate("k8s_list", f"Kubernetes object list ({', '.join(str(k) for k in kinds[:4])})", 0.9, "kubectl 'List' output", "k8s_list", "k8s_cluster"))
    elif isinstance(o, list) and o and isinstance(o[0], dict):
        k0 = o[0]
        if {"id", "type"} & set(k0) and ("name" in k0 or "properties" in k0):
            out.append(Candidate("generic_inventory", f"Generic resource inventory ({len(o)} items)", 0.55, "list of resource objects (Azure Resource Graph / AWS Config / GCP asset style): recorded as DECLARED assets, no crypto analysis", "inventory_json", "cloud_resource"))
        elif {"name", "type"} <= set(k0) or "hostname" in k0 or "host" in k0:
            out.append(Candidate("generic_inventory", f"JSON asset list ({len(o)} items)", 0.6, "list of objects with name/type fields", "inventory_json", "other"))
    return out


@recognizer
def r_archive(name, info):
    if info["fmt"] in ("zip", "tar"):
        return [Candidate("archive", "Archive", 0.5, "archives must be opened to know what they hold", "archive")]
    return []


def candidates(name: str, data: bytes) -> tuple[dict, list[Candidate]]:
    info = sniff(name, data)
    cands: list[Candidate] = []
    for r in RECOGNIZERS:
        try:
            cands += r(name, info)
        except Exception:  # noqa: BLE001  a faulty recognizer must never block an upload
            continue
    cands.sort(key=lambda c: -c.conf)
    return info, cands


def decide(cands: list[Candidate]) -> tuple[Candidate | None, bool]:
    """Auto-choose only when clearly best; otherwise the caller must ask (never guess silently)."""
    if not cands:
        return None, True
    top = cands[0]
    second = cands[1].conf if len(cands) > 1 else 0.0
    return top, not (top.conf >= 0.8 and top.conf - second >= 0.2)
