import hashlib
import json
import os
from pathlib import Path

import pytest

from conftest import run_with
from pqc_atlas.audit import AuditLog
from pqc_atlas.redact import contains_private_key, redact_obj, redact_text
from pqc_atlas.scope import RateLimiter, ScopeError, scope_from_dict


def tree_hash(root: Path):
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(root)).encode())
            h.update(p.read_bytes())
            h.update(str(oct(p.stat().st_mode)).encode())
    return h.hexdigest()


def test_read_only_cannot_be_disabled():
    with pytest.raises(ScopeError):
        scope_from_dict({"run": {"read_only": False}})


def test_active_scan_requires_authorized_by():
    with pytest.raises(ScopeError):
        scope_from_dict({"authorization": {"active_scan": True}})


def test_scan_never_modifies_scanned_files(env, tmp_path):
    before = {k: tree_hash(env[k]) for k in ("host", "atrest", "repo", "k8s")}
    run_with(tmp_path, {"hosts": [{"name": "h", "path": str(env["host"])}], "storage": [{"path": str(env["atrest"])}], "repositories": [{"path": str(env["repo"])}],
                        "kubernetes": [{"name": "c", "export_dir": str(env["k8s"])}]})
    assert before == {k: tree_hash(env[k]) for k in before}


def test_private_key_bodies_never_in_output(env, tmp_path):
    r = run_with(tmp_path, {"hosts": [{"name": "h", "path": str(env["host"])}], "repositories": [{"path": str(env["repo"])}]})
    blob = json.dumps(r.to_dict(), default=str)
    body = [l for l in env["certs"]["rsa2048_key"].read_text().splitlines() if not l.startswith("-----")][2]
    assert body not in blob and "BEGIN PRIVATE KEY" not in blob and "BEGIN RSA PRIVATE KEY" not in blob
    assert any("private" in f.title.lower() and "key" in f.title.lower() for f in r.findings.values()), "leaked key must still be REPORTED (without content)"


def test_hardcoded_secret_values_not_stored(env, tmp_path):
    r = run_with(tmp_path, {"hosts": [{"name": "h", "path": str(env["host"])}]})
    blob = json.dumps(r.to_dict(), default=str)
    assert "REDACTED_FIXTURE_VALUE_0123456789abcdef" not in blob and "00112233445566778899aabbccddeeff" not in blob


def test_redaction_helpers():
    assert "hunter2" not in redact_text('password = "hunter2"')
    assert "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop" not in redact_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop")
    assert contains_private_key("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")
    assert "s3cr3t" not in json.dumps(redact_obj({"db": {"password": "s3cr3t"}}))


def test_audit_chain_detects_tamper(tmp_path):
    p = tmp_path / "a.jsonl"
    a = AuditLog(p)
    for i in range(5):
        a.log("x", i=i)
    assert AuditLog.verify(p)[0]
    lines = p.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["i"] = 99
    lines[2] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    assert not AuditLog.verify(p)[0]


def test_audit_records_probe_denial(tmp_path):
    run_with(tmp_path, {"network": [{"host": "127.0.0.1", "ports": [443]}]}, collectors=["network"])
    assert any(json.loads(l)["action"] == "probe_denied" for l in (tmp_path / "audit.jsonl").read_text().splitlines())


def test_rate_limiter_paces():
    import time
    rl = RateLimiter(50)
    t = time.time()
    for _ in range(15):
        rl.wait()
    assert time.time() - t >= 0.1


def test_exclusion_globs_respected(env, tmp_path):
    d = {"run": {}, "exclusions": {"path_globs": ["*/opt/app/*"]}, "targets": {"hosts": [{"name": "h", "path": str(env["host"])}]}}
    from pqc_atlas.engine import run_scan
    r = run_scan(scope_from_dict(d, base=tmp_path), audit_path=str(tmp_path / "a.jsonl"))
    assert not [f for f in r.findings.values() if f.first_location.startswith("opt/app")]
    h = [a for a in r.assets.values() if a.type == "host"][0]
    assert any(c["asset_id"] == h.id and c.get("detail", {}).get("walk", {}).get("skipped_excluded", 0) > 0 or "exclu" in c.get("reason", "") for c in r.coverage)
