"""Builds a representative, fully synthetic test environment (no real secrets; keys are throw-away test keys).

Used by the pytest suite and by `examples/build_demo_env.py` to produce the sample report.
"""
from __future__ import annotations

import base64
import contextlib
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
from pathlib import Path


def sh(*a, cwd=None):
    return subprocess.run(a, cwd=cwd, check=True, capture_output=True, text=True)


# ---------------------------------------------------------------- minimal DER builder (for algorithms openssl 3.0 cannot generate)
def _len(n):
    return bytes([n]) if n < 128 else (b"\x81" + bytes([n]) if n < 256 else b"\x82" + struct.pack(">H", n) if n < 65536 else b"\x83" + struct.pack(">I", n)[1:])


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def oid(dotted):
    p = [int(x) for x in dotted.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for n in p[2:]:
        b = [n & 0x7F]
        n >>= 7
        while n:
            b.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(b))
    return tlv(6, out)


def fake_cert(cn: str, sig_oid: str, key_oid: str, key_len: int, sig_len: int, years=1) -> bytes:
    """Structurally valid X.509 DER with PLACEHOLDER key/signature bytes. For parser/KB tests only - NOT a usable certificate."""
    name = tlv(0x30, tlv(0x31, tlv(0x30, oid("2.5.4.3") + tlv(0x0C, cn.encode()))))
    alg = lambda o: tlv(0x30, oid(o))
    validity = tlv(0x30, tlv(0x17, b"250101000000Z") + tlv(0x17, f"{25 + years:02d}0101000000Z".encode()))
    spki = tlv(0x30, alg(key_oid) + tlv(3, b"\x00" + b"\x5a" * key_len))
    tbs = tlv(0x30, tlv(0xA0, tlv(2, b"\x02")) + tlv(2, b"\x01\x02\x03\x04") + alg(sig_oid) + name + validity + name + spki)
    cert = tlv(0x30, tbs + alg(sig_oid) + tlv(3, b"\x00" + b"\xa5" * sig_len))
    return cert


def pem(der: bytes, label="CERTIFICATE") -> str:
    b = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + f"\n-----END {label}-----\n"


# ---------------------------------------------------------------- certificates (real, via openssl CLI)
def make_certs(d: Path) -> dict[str, Path]:
    d.mkdir(parents=True, exist_ok=True)
    out = {}
    specs = {"rsa2048": ["-newkey", "rsa:2048", "-sha256"], "rsa1024_sha1": ["-newkey", "rsa:1024", "-sha1"], "ecp256": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-sha256"],
             "ed25519": ["-newkey", "ed25519"], "rsa4096": ["-newkey", "rsa:4096", "-sha384"]}
    for n, a in specs.items():
        key, crt = d / f"{n}.key", d / f"{n}.crt"
        sh("openssl", "req", "-x509", *a, "-keyout", str(key), "-out", str(crt), "-days", "365", "-subj", f"/CN={n}.test", "-nodes")
        out[n] = crt
        out[n + "_key"] = key
    # structurally valid post-quantum certificate fixtures (ML-DSA-65 = 2.16.840.1.101.3.4.3.18 ; SLH-DSA-SHA2-128s = ...3.20)
    (d / "mldsa65.crt").write_text(pem(fake_cert("pq-fixture.test", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18", 1952, 3309)))
    out["mldsa65"] = d / "mldsa65.crt"
    return out


# ---------------------------------------------------------------- host filesystem
SSHD = """# fixture
Port 22
Protocol 2
PermitRootLogin no
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1,mlkem768x25519-sha256
Ciphers aes256-gcm@openssh.com,aes128-cbc,3des-cbc
MACs hmac-sha2-256,hmac-md5
HostKeyAlgorithms ssh-ed25519,ssh-rsa
"""
NGINX = """worker_processes 1;
http { server {
  listen 443 ssl;
  ssl_protocols TLSv1 TLSv1.2 TLSv1.3;
  ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:RC4-SHA';
  ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;
  ssl_certificate /etc/ssl/site/rsa2048.crt;
} }
"""
PY_APP = '''import hashlib, hmac, os, random, ssl
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import jwt

def token(payload, key):
    return jwt.encode(payload, key, algorithm="RS256")

def make_keys():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    e = ec.generate_private_key(ec.SECP256R1())
    return k, e

def legacy_hash(data):
    return hashlib.md5(data).hexdigest()

def password_hash(pw):
    return hashlib.sha256(pw).hexdigest()

def session_token():
    return str(random.random())

def ecb(key, data):
    c = Cipher(algorithms.AES(key), modes.ECB())
    return c.encryptor().update(data)

def insecure_client():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
'''
JAVA_APP = '''import javax.crypto.Cipher;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
public class Svc {
  void run() throws Exception {
    Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(1024);
    MessageDigest md = MessageDigest.getInstance("SHA-1");
    // MessageDigest.getInstance("MD5") in a comment must NOT be reported
  }
}
'''
GO_APP = '''package main
import ("crypto/rsa"; "crypto/rand"; "crypto/mlkem"; "crypto/tls")
func main(){ k,_ := rsa.GenerateKey(rand.Reader, 2048); _ = k; _ = mlkem.GenerateKey768
 _ = tls.Config{MinVersion: tls.VersionTLS12} }
'''
HARDCODED = '''API_SECRET = "REDACTED_FIXTURE_VALUE_0123456789abcdef"
AES_KEY = bytes.fromhex("00112233445566778899aabbccddeeff")
'''
REQS = "cryptography==41.0.7\npyjwt==2.8.0\nrequests==2.31.0\npycryptodome==3.19.0\nliboqs-python==0.9.0\n"
PKG = json.dumps({"name": "demo", "dependencies": {"jsonwebtoken": "^9.0.0", "node-forge": "^1.3.1", "express": "^4.18.0", "@noble/post-quantum": "^0.2.0"}})
GH = """name: release
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: sha1sum dist/app.tar > dist/app.sha1
      - run: cosign sign --key env://COSIGN_KEY ghcr.io/org/app@sha256:abc
      - run: gpg --armor --detach-sign dist/app.tar
"""


def make_host(root: Path, certs: dict[str, Path]) -> Path:
    for p, t in (("etc/ssh/sshd_config", SSHD), ("etc/nginx/nginx.conf", NGINX), ("opt/app/svc.py", PY_APP), ("opt/app/Svc.java", JAVA_APP), ("opt/app/main.go", GO_APP),
                 ("opt/app/config_secrets.py", HARDCODED), ("opt/app/requirements.txt", REQS), ("opt/app/package.json", PKG),
                 ("etc/os-release", 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n'), ("etc/crypttab", "data /dev/sdb1 none luks,cipher=aes-xts-plain64,size=512\n"),
                 ("etc/crypto-policies/config", "LEGACY\n")):
        f = root / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(t)
    site = root / "etc/ssl/site"
    site.mkdir(parents=True, exist_ok=True)
    for n in ("rsa2048", "rsa1024_sha1", "ecp256", "ed25519", "mldsa65"):
        (site / f"{n}.crt").write_text(certs[n].read_text())
    # a private key left on disk with loose permissions: must be REPORTED but never read/stored
    k = root / "etc/ssl/private/leaked.key"
    k.parent.mkdir(parents=True, exist_ok=True)
    k.write_text(certs["rsa2048_key"].read_text())
    k.chmod(0o644)
    dp = root / "var/lib/dpkg"
    dp.mkdir(parents=True, exist_ok=True)
    (dp / "status").write_text("Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\nPackage: libssl3\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\n"
                               "Package: openssh-server\nStatus: install ok installed\nVersion: 1:9.2p1-2\n\n")
    return root


# ---------------------------------------------------------------- at-rest
def make_atrest(d: Path) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    h = bytearray(592)
    h[0:6] = b"LUKS\xba\xbe"
    h[6:8] = struct.pack(">H", 1)
    h[8:8 + 3] = b"aes"
    h[40:40 + 9] = b"xts-plain"
    h[72:72 + 6] = b"sha256"
    h[108:112] = struct.pack(">I", 64)
    (d / "disk1.luks").write_bytes(bytes(h) + b"\x00" * 1024)
    (d / "backup.tar.age").write_bytes(b"age-encryption.org/v1\n-> X25519 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\nQUJD\n--- ZmFrZW1hYw\nciphertext")
    (d / "legacy.enc").write_bytes(b"Salted__12345678" + os.urandom(64))
    pkesk = bytes([0x84, 0x0e, 3]) + b"\x01" * 8 + bytes([1]) + b"\x00" * 4   # old-format tag 1, version 3, RSA
    (d / "archive.pgp").write_bytes(pkesk)
    (d / "plain.txt").write_text("nothing to see")
    return d


# ---------------------------------------------------------------- cloud exports
def make_cloud(d: Path) -> dict[str, Path]:
    d.mkdir(parents=True, exist_ok=True)
    aws = [{"KeyId": "1111aaaa-0000", "KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "ENCRYPT_DECRYPT", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS", "KeyState": "Enabled", "Arn": "arn:aws:kms:eu-west-1:1:key/1111"},
           {"KeyId": "2222bbbb-0000", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS", "KeyState": "Enabled", "SigningAlgorithms": ["RSASSA_PKCS1_V1_5_SHA_256"]},
           {"KeyId": "3333cccc-0000", "KeySpec": "ECC_NIST_P256", "KeyUsage": "KEY_AGREEMENT", "KeyManager": "CUSTOMER", "Origin": "EXTERNAL", "KeyState": "Enabled"},
           {"KeyId": "4444dddd-0000", "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS", "KeyState": "Enabled"}]
    gcp = {"cryptoKeys": [{"name": "projects/p/locations/g/keyRings/r/cryptoKeys/k1", "purpose": "ENCRYPT_DECRYPT", "versionTemplate": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION", "protectionLevel": "HSM"}},
                          {"name": "projects/p/locations/g/keyRings/r/cryptoKeys/k2", "purpose": "ASYMMETRIC_SIGN", "versionTemplate": {"algorithm": "RSA_SIGN_PKCS1_3072_SHA256", "protectionLevel": "SOFTWARE"}}]}
    az = {"value": [{"key": {"kid": "https://v.vault.azure.net/keys/k/1", "kty": "RSA-HSM", "key_ops": ["wrapKey", "unwrapKey"], "n": base64.urlsafe_b64encode(b"\xc3" + b"\x11" * 255).decode().rstrip("=")}}]}
    acm = {"CertificateSummaryList": [{"CertificateArn": "arn:aws:acm:1:2:certificate/x", "DomainName": "shop.example.test", "KeyAlgorithm": "RSA-2048", "SignatureAlgorithm": "SHA256WITHRSA", "Type": "AMAZON_ISSUED"}]}
    out = {}
    for n, v in (("aws-kms.json", aws), ("gcp-kms.json", gcp), ("azure-kv.json", az), ("aws-acm.json", acm)):
        (d / n).write_text(json.dumps(v))
        out[n] = d / n
    return out


# ---------------------------------------------------------------- kubernetes export
def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def make_k8s(d: Path, certs: dict[str, Path], openshift=False, with_forbidden=True) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    W = lambda name, items: (d / f"{name}.json").write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
    git = "v1.29.5+abc123" if openshift else "v1.30.2"
    (d / "version.json").write_text(json.dumps({"serverVersion": {"gitVersion": git, "goVersion": "go1.22.4", "platform": "linux/amd64"}}))
    nodes = [{"metadata": {"name": f"node{i}"}, "spec": {"providerID": f"kind://docker/c/node{i}"}, "status": {"nodeInfo": {"osImage": "Debian GNU/Linux 12", "kernelVersion": "6.1.0", "containerRuntimeVersion": "containerd://1.7.2", "kubelet" "Version": "v1.30.2"}}} for i in range(2)]
    W("nodes", nodes)
    W("namespaces", [{"metadata": {"name": n}} for n in ("default", "kube-system", "shop", "secure-ns")])
    api_args = ["kube-apiserver", "--tls-min-version=VersionTLS10", "--tls-cipher-suites=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_128_CBC_SHA", "--encryption-provider-config=/etc/kubernetes/enc/enc.yaml",
                "--service-account-signing-key-file=/etc/kubernetes/pki/sa.key", "--service-account-issuer=https://kubernetes.default.svc", "--etcd-servers=https://127.0.0.1:2379"]
    pods = [
        {"metadata": {"namespace": "kube-system", "name": "kube-apiserver-node0", "ownerReferences": [{"kind": "Node", "name": "node0"}]}, "spec": {"containers": [{"name": "kube-apiserver", "image": "registry.k8s.io/kube-apiserver:v1.30.2", "command": api_args}]}, "status": {}},
        {"metadata": {"namespace": "kube-system", "name": "etcd-node0", "ownerReferences": [{"kind": "Node", "name": "node0"}]}, "spec": {"containers": [{"name": "etcd", "image": "registry.k8s.io/etcd:3.5.12", "command": ["etcd", "--listen-client-urls=http://0.0.0.0:2379", "--auto-tls=true", "--cipher-suites=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]}]}, "status": {}},
        {"metadata": {"namespace": "shop", "name": "web-7d9f-abc", "ownerReferences": [{"kind": "ReplicaSet", "name": "web-7d9f"}]},
         "spec": {"containers": [{"name": "web", "image": "shop/web:1.4", "env": [{"name": "GODEBUG", "value": "tlsmlkem=0,tlsrsakex=1"}, {"name": "DB_PASSWORD", "value": "SuperSecretValue123"}, {"name": "JAVA_TOOL_OPTIONS", "value": "-Djdk.tls.client.protocols=TLSv1,TLSv1.2"}]},
                                  {"name": "istio-proxy", "image": "docker.io/istio/proxyv2:1.21.0"}], "volumes": [{"name": "tls", "secret": {"secretName": "web-tls"}}]},
         "status": {"containerStatuses": [{"name": "web", "image": "shop/web:1.4", "imageID": "docker.io/shop/web@sha256:" + "ab" * 32}]}},
        {"metadata": {"namespace": "secure-ns", "name": "api-0", "ownerReferences": [{"kind": "StatefulSet", "name": "api"}]}, "spec": {"containers": [{"name": "api", "image": "shop/api@sha256:" + "cd" * 32, "args": ["--tls-min-version=VersionTLS13"]}]}, "status": {}},
    ]
    W("pods", pods)
    W("deployments", [{"metadata": {"namespace": "shop", "name": "web"}, "spec": {"template": {"spec": pods[2]["spec"]}}}])
    W("statefulsets", [{"metadata": {"namespace": "secure-ns", "name": "api"}, "spec": {"template": {"spec": pods[3]["spec"]}}}])
    for k in ("daemonsets", "jobs", "cronjobs", "serviceaccounts", "persistentvolumeclaims", "csidrivers", "csrs", "apiservices"):
        W(k, [])
    W("serviceaccounts", [{"metadata": {"namespace": "shop", "name": "web", "annotations": {"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/x"}}}])
    leaf = certs["rsa2048"].read_text()
    W("secrets", [{"metadata": {"namespace": "shop", "name": "web-tls", "annotations": {"cert-manager.io/issuer-name": "corp-ca"}}, "type": "kubernetes.io/tls", "data": {"tls.crt": _b64(leaf), "tls.key": _b64("-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYBYTES\n-----END PRIVATE KEY-----\n")}},
                  {"metadata": {"namespace": "shop", "name": "db-creds"}, "type": "Opaque", "data": {"password": _b64("hunter2-super-secret")}}])
    rootca = certs["ecp256"].read_text()
    W("configmaps", [{"metadata": {"namespace": n, "name": "kube-root-ca.crt"}, "data": {"ca.crt": rootca}} for n in ("default", "kube-system", "shop", "secure-ns")])
    W("services", [{"metadata": {"namespace": "shop", "name": "lb", "annotations": {"service.beta.kubernetes.io/aws-load-balancer-ssl-cert": "arn:aws:acm:x", "service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy": "ELBSecurityPolicy-TLS-1-0-2015-04"}}, "spec": {"type": "LoadBalancer"}}])
    W("ingresses", [{"metadata": {"namespace": "shop", "name": "web", "annotations": {"nginx.ingress.kubernetes.io/ssl-protocols": "TLSv1 TLSv1.2"}}, "spec": {"tls": [{"hosts": ["shop.example.test"], "secretName": "web-tls"}], "rules": [{"host": "shop.example.test"}, {"host": "plain.example.test"}]}}])
    W("networkpolicies", [{"metadata": {"namespace": "shop", "name": "deny"}}])
    W("storageclasses", [{"metadata": {"name": "gp3-enc"}, "provisioner": "ebs.csi.aws.com", "parameters": {"encrypted": "true", "kmsKeyId": "arn:aws:kms:eu-west-1:1:key/1111"}},
                         {"metadata": {"name": "fast"}, "provisioner": "ebs.csi.aws.com", "parameters": {"type": "io2"}}, {"metadata": {"name": "nfs"}, "provisioner": "nfs.csi.k8s.io", "parameters": {}}])
    W("persistentvolumes", [{"metadata": {"name": "pv1"}, "spec": {"csi": {"driver": "ebs.csi.aws.com"}}}])
    W("validatingwebhookconfigurations", [{"metadata": {"name": "kyverno-resource-validating-webhook-cfg"}, "webhooks": [{"clientConfig": {"caBundle": _b64(certs["rsa4096"].read_text())}}]}])
    W("mutatingwebhookconfigurations", [])
    W("kyverno_clusterpolicies", [{"metadata": {"name": "verify-images"}, "spec": {"rules": [{"verifyImages": [{"attestors": [{"entries": [{"keys": {"publicKeys": sh("openssl", "pkey", "-in", str(certs["ecp256_key"]), "-pubout").stdout}}]}]}]}]}}])
    W("certmanager_certificates", [{"metadata": {"namespace": "shop", "name": "web"}, "spec": {"secretName": "web-tls", "issuerRef": {"name": "corp-ca", "kind": "ClusterIssuer"}}},
                                   {"metadata": {"namespace": "shop", "name": "api"}, "spec": {"secretName": "api-tls", "privateKey": {"algorithm": "ECDSA", "size": 256}, "issuerRef": {"name": "corp-ca"}}}])
    W("istio_peerauth", [{"metadata": {"namespace": "shop", "name": "default"}, "spec": {"mtls": {"mode": "PERMISSIVE"}}}])
    (d / "jwks.json").write_text(json.dumps({"keys": [{"kty": "RSA", "alg": "RS256", "kid": "abc123", "n": base64.urlsafe_b64encode(b"\xc3" + b"\x22" * 255).decode().rstrip("="), "e": "AQAB"}]}))
    if openshift:
        W("os_clusterversion", [{"metadata": {"name": "version"}, "status": {"desired": {"version": "4.15.3"}}}])
        W("os_apiserver", [{"metadata": {"name": "cluster"}, "spec": {"tlsSecurityProfile": {"type": "Old"}, "encryption": {"type": "aescbc"}}}])
        W("ingresscontrollers", [{"metadata": {"namespace": "openshift-ingress-operator", "name": "default"}, "spec": {}}])
        W("routes", [{"metadata": {"namespace": "shop", "name": "web"}, "spec": {"host": "web.apps.example.test", "tls": {"termination": "edge", "insecureEdgeTerminationPolicy": "Allow", "key": "-----BEGIN PRIVATE KEY-----\nROUTEKEYSECRET\n-----END PRIVATE KEY-----"}}}])
        W("os_infrastructure", [{"metadata": {"name": "cluster"}, "status": {"controlPlaneTopology": "HighlyAvailable", "platformStatus": {"type": "AWS"}}}])
    if with_forbidden:
        (d / "csrs.json").unlink(missing_ok=True)
        (d / "csrs.status").write_text("Error from server (Forbidden): certificatesigningrequests.certificates.k8s.io is forbidden: User cannot list resource")
    return d


# ---------------------------------------------------------------- repository
def make_repo(d: Path) -> Path:
    (d / ".github/workflows").mkdir(parents=True, exist_ok=True)
    (d / ".github/workflows/release.yml").write_text(GH)
    (d / "src").mkdir(exist_ok=True)
    (d / "src/app.py").write_text(PY_APP)
    (d / "requirements.txt").write_text(REQS)
    return d


# ---------------------------------------------------------------- live TLS servers (Python ssl; OpenSSL 3.x in this interpreter)
@contextlib.contextmanager
def tls_server(kind: str, cert: Path, key: Path):
    """kind: classical (P-256 only) | hybrid (default groups incl. ML-KEM when the interpreter's OpenSSL supports it) | legacy12 (TLS1.2 RSA-kex CBC)"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    if kind == "classical":
        ctx.set_ecdh_curve("prime256v1")
    elif kind == "hybrid":
        with contextlib.suppress(Exception):
            ctx.set_ecdh_curve("X25519MLKEM768:X25519")
    elif kind == "legacy12":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("AES128-SHA:@SECLEVEL=0")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    s.settimeout(0.3)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except (socket.timeout, OSError):
                continue
            try:
                c.settimeout(3)
                with ctx.wrap_socket(c, server_side=True) as t:
                    with contextlib.suppress(Exception):
                        t.recv(1)
            except Exception:  # noqa: BLE001
                with contextlib.suppress(Exception):
                    c.close()
    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        yield s.getsockname()[1]
    finally:
        stop.set()
        th.join(timeout=2)
        s.close()


def build_all(root: Path) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    certs = make_certs(root / "certs")
    return {"certs": certs, "host": make_host(root / "host", certs), "atrest": make_atrest(root / "atrest"), "cloud": make_cloud(root / "cloud"),
            "k8s": make_k8s(root / "k8s", certs), "k8s_os": make_k8s(root / "k8s_os", certs, openshift=True), "repo": make_repo(root / "repo")}
