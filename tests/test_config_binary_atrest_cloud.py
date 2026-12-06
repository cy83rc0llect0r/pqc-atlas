import json
import shutil
import struct
from pathlib import Path

import pytest

from conftest import findings, run_with, status_of


def host_scan(tmp_path, files: dict[str, bytes | str], name="h", **run_extra):
    root = tmp_path / "root"
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return run_with(tmp_path, {"hosts": [{"name": name, "path": str(root)}]}, collectors=["host"], run_extra=run_extra)


def test_sshd_config(env, tmp_path):
    r = host_scan(tmp_path, {"etc/ssh/sshd_config": (Path(env["host"]) / "etc/ssh/sshd_config").read_text()})
    names = {f.algorithm for f in r.findings.values()}
    assert {"3DES", "mlkem768x25519-sha256"} <= names or "3DES" in names
    hyb = [f for f in r.findings.values() if f.algorithm == "mlkem768x25519-sha256"][0]
    assert hyb.usage_state == "configured" and hyb.migration_readiness.level == "hybrid_configured_unverified", "configured hybrid is NOT in-use"
    assert all(f.usage_state != "observed_in_use" for f in r.findings.values())


def test_nginx_config_pq_group_configured_unverified(env, tmp_path):
    r = host_scan(tmp_path, {"etc/nginx/nginx.conf": (Path(env["host"]) / "etc/nginx/nginx.conf").read_text()})
    pq = [f for f in r.findings.values() if f.algorithm == "X25519MLKEM768"][0]
    assert pq.migration_readiness.level == "hybrid_configured_unverified"
    assert findings(r, algorithm="RC4") and findings(r, algorithm="TLSv1.0")


def test_misconfigured_pqc_config_vs_reality_not_ready(tmp_path):
    """PQ group listed in config AND legacy-only protocols/RC4 => the asset must not be reported as PQ-ready."""
    from pqc_atlas.reports import core
    r = host_scan(tmp_path, {"etc/nginx/nginx.conf": "http{server{listen 443 ssl; ssl_protocols TLSv1 TLSv1.1; ssl_ecdh_curve X25519MLKEM768; ssl_ciphers RC4-SHA;}}\n"})
    cls = core.readiness_by_asset(r)[0]["readiness_class"]
    assert cls == "not_ready"


def test_java_security_and_crypto_policy(tmp_path):
    r = host_scan(tmp_path, {"etc/crypto-policies/config": "LEGACY\n", "usr/lib/jvm/conf/security/java.security": "jdk.tls.disabledAlgorithms=\njdk.certpath.disabledAlgorithms=\n"})
    assert findings(r, title_has="legacy")


def test_wireguard_and_ipsec_configs(tmp_path):
    r = host_scan(tmp_path, {"etc/wireguard/wg0.conf": "[Interface]\nPrivateKey = REDACTEDKEYVALUEREDACTEDKEYVALUE12345=\nAddress=10.0.0.1/24\n[Peer]\nPublicKey = abc\n",
                              "etc/ipsec.conf": "conn x\n  ike=aes128-sha1-modp1024!\n  esp=aes128-sha1!\n"})
    blob = json.dumps(r.to_dict(), default=str)
    assert "REDACTEDKEYVALUE" not in blob
    assert findings(r, algorithm="X25519") or findings(r, algorithm="DH")


def test_elf_binary_library_and_pq_strings(tmp_path):
    libs = list(Path("/usr/lib").rglob("libcrypto.so*"))
    if not libs:
        pytest.skip("no libcrypto on this system")
    r = host_scan(tmp_path, {"usr/lib/libcrypto.so.3": libs[0].read_bytes()}, max_file_bytes=50_000_000)
    assert any(f.category == "library" or f.pqc_state == "component" for f in r.findings.values())
    # build-capability evidence is never usage
    assert not [f for f in r.findings.values() if f.pqc_state in ("pqc", "hybrid") and f.usage_state == "observed_in_use"]


def test_binary_with_pq_strings_is_capability_not_usage(tmp_path):
    elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 57 + b"junk X25519MLKEM768 ML-KEM-768 \x00" * 3 + b"\x00" * 128
    r = host_scan(tmp_path, {"usr/local/bin/mytool": elf})
    assert not [f for f in r.findings.values() if f.usage_state == "observed_in_use"]
    for f in r.findings.values():
        if f.pqc_state in ("pqc", "hybrid"):
            assert f.usage_state in ("supported_not_enabled", "declared_only", "configured", "used_in_code") and f.evidence_quality in ("heuristic", "inferred", "declared")


def test_truncated_binary_does_not_crash(tmp_path):
    r = host_scan(tmp_path, {"usr/bin/x": b"\x7fELF\x02\x01\x01\x00", "usr/bin/y": b"MZ\x90\x00", "usr/bin/z": b"\xcf\xfa\xed\xfe"})
    assert status_of(r, "h") in ("assessed", "partially_assessed")


def test_certs_on_host_chain_and_weak(env, tmp_path):
    r = host_scan(tmp_path, {"etc/ssl/a.crt": env["certs"]["rsa1024_sha1"].read_text(), "etc/ssl/b.crt": env["certs"]["mldsa65"].read_text()})
    weak = [f for f in findings(r, algorithm="RSA") if f.params.get("key_bits") == 1024]
    assert weak and weak[0].classical_risk.level in ("high", "critical")
    assert findings(r, algorithm="SHA-1") or any(f.params.get("hash") == "SHA-1" for f in r.findings.values())
    pq = findings(r, algorithm="ML-DSA-65")
    assert pq and pq[0].pqc_state == "pqc" and pq[0].migration_readiness.level == "pqc_configured_unverified"


def test_private_key_flag_without_content(env, tmp_path):
    r = host_scan(tmp_path, {"etc/ssl/private/k.key": env["certs"]["rsa2048_key"].read_text()})
    assert any("private" in f.title.lower() for f in r.findings.values())
    assert "BEGIN PRIVATE KEY" not in json.dumps(r.to_dict(), default=str)


def test_atrest_formats(env, tmp_path):
    r = run_with(tmp_path, {"storage": [{"name": "s", "path": str(env["atrest"])}]}, collectors=["storage"])
    algs = {(f.algorithm, f.purpose) for f in r.findings.values()}
    assert ("AES", "encryption") in algs and ("ChaCha20-Poly1305", "encryption") in algs
    assert any(f.algorithm == "X25519" and f.attrs.get("key_wrapping") for f in r.findings.values()), "age X25519 recipient = public-key key wrapping"
    assert any(f.algorithm == "RSA" for f in r.findings.values()), "OpenPGP RSA recipient"
    assert any(f.status == "unresolved" or f.algorithm == "UNKNOWN" for f in r.findings.values()), "openssl enc file cipher is unknowable"
    assert not any("plain.txt" in f.first_location for f in r.findings.values())


def test_cloud_exports_partial_by_design(env, tmp_path):
    t = [{"provider": "aws-kms", "name": "aws", "export": str(env["cloud"]["aws-kms.json"])}, {"provider": "gcp-kms", "name": "gcp", "export": str(env["cloud"]["gcp-kms.json"])},
         {"provider": "azure-keyvault", "name": "az", "export": str(env["cloud"]["azure-kv.json"])}, {"provider": "aws-acm", "name": "acm", "export": str(env["cloud"]["aws-acm.json"])}]
    r = run_with(tmp_path, {"cloud": t}, collectors=["cloud"])
    keys = [a for a in r.assets.values() if a.type == "kms_key"]
    assert len(keys) == 7
    assert all(r.statuses[k.id]["status"] == "partially_assessed" for k in keys), "key specs without usage attribution can never be 'assessed'"
    assert any(f.algorithm == "ML-DSA-65" and f.migration_readiness.level == "pqc_configured_unverified" for f in r.findings.values())
    rsa = [f for f in findings(r, algorithm="RSA") if f.attrs.get("vendor")]
    assert rsa and all(f.migration_readiness.level == "classical_blocked_vendor" for f in rsa)


def test_cloud_missing_export_is_inaccessible(tmp_path):
    r = run_with(tmp_path, {"cloud": [{"provider": "aws-kms", "name": "x", "export": str(tmp_path / "nope.json")}]}, collectors=["cloud"])
    assert status_of(r, "x") == "inaccessible"


def test_cloud_unsupported_provider_is_gap(tmp_path):
    r = run_with(tmp_path, {"cloud": [{"provider": "oracle-vault", "name": "o"}]}, collectors=["cloud"])
    assert status_of(r, "o") == "not_assessed"


def test_oversized_binary_is_reported_as_gap_not_skipped_silently(tmp_path):
    r = host_scan(tmp_path, {"usr/lib/libbig.so.1": b"\x7fELF" + b"\x00" * 4096}, max_file_bytes=1024)
    h = [a for a in r.assets.values() if a.type == "host"][0]
    rec = [c for c in r.coverage if c["asset_id"] == h.id and c["method"] == "host.binaries"][0]
    assert rec["result"] == "partial" and "over size limit" in rec["reason"]
    assert r.statuses[h.id]["status"] == "partially_assessed"
