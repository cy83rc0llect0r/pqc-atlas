import json
from pathlib import Path

from conftest import findings, run_with
from pqc_atlas.collectors import source_py


def scan_repo(tmp_path, files: dict[str, str]):
    root = tmp_path / "repo"
    for rel, txt in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt)
    return run_with(tmp_path, {"repositories": [{"name": "r", "path": str(root)}]}, collectors=["repositories"])


def algos(r, **kw):
    return {(f.algorithm, f.purpose) for f in findings(r, **kw)}


def test_python_rsa_keygen_and_params(tmp_path):
    r = scan_repo(tmp_path, {"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"})
    f = [x for x in findings(r, algorithm="RSA")][0]
    assert f.params.get("key_bits") == 1024 and f.classical_risk.level in ("high", "critical")


def test_import_alias_and_constant_propagation(tmp_path):
    r = scan_repo(tmp_path, {"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa as R\nBITS = 2048\nk = R.generate_private_key(65537, BITS)\n"})
    f = findings(r, algorithm="RSA")[0]
    assert f.params.get("key_bits") == 2048


def test_comment_and_string_mentions_are_not_findings(tmp_path):
    r = scan_repo(tmp_path, {"A.java": "class A { // MessageDigest.getInstance(\"MD5\")\n /* Cipher.getInstance(\"DES\") */ String s = \"use MD5 never\"; }\n",
                              "b.py": "# hashlib.md5(x)\nmsg = 'RSA and MD5 are old'\nrsa_enabled = False\n"})
    assert not [f for f in r.findings.values() if f.algorithm in ("MD5", "DES", "RSA")]


def test_test_paths_marked_test_or_dev(tmp_path):
    r = scan_repo(tmp_path, {"tests/test_x.py": "import hashlib\nhashlib.md5(b'x')\n", "src/y.py": "import hashlib\nhashlib.md5(b'x')\n"})
    # normalise separators: locations use the OS separator (tests\test_x.py on Windows)
    st = {f.first_location.split(":")[0].replace("\\", "/"): f.usage_state for f in findings(r, algorithm="MD5")}
    assert st["tests/test_x.py"] == "test_or_dev" and st["src/y.py"] != "test_or_dev"


def test_weak_rng_xor_ecb_verify_disabled(tmp_path):
    r = scan_repo(tmp_path, {"a.py": "import random, ssl, requests\ntoken = str(random.random())\nrequests.get(u, verify=False)\nfrom Crypto.Cipher import AES\nAES.new(k, AES.MODE_ECB)\n"})
    names = {f.algorithm for f in r.findings.values()}
    assert "RNG-WEAK" in names and "TLS-VERIFY-DISABLED" in names
    assert any(f.params.get("mode") == "ECB" for f in findings(r, algorithm="AES"))


def test_disabled_branch_not_reported_as_active(tmp_path):
    r = scan_repo(tmp_path, {"a.py": "import hashlib\nif False:\n    hashlib.md5(b'x')\n"})
    f = findings(r, algorithm="MD5")
    assert not f or all(x.usage_state != "used_in_code" for x in f)


def test_hardcoded_key_detected_value_not_stored(tmp_path):
    secret = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    r = scan_repo(tmp_path, {"a.py": f"AES_KEY = bytes.fromhex('{secret}')\nAPI_SECRET = 'sk_live_{secret}{secret}'\n"})
    assert any("hardcoded" in f.title.lower() or f.attrs.get("hardcoded") for f in r.findings.values())
    assert secret not in json.dumps(r.to_dict(), default=str)


def test_pq_import_is_configured_not_observed(tmp_path):
    r = scan_repo(tmp_path, {"main.go": 'package main\nimport "crypto/mlkem"\nfunc main(){ _, _ = mlkem.GenerateKey768() }\n'})
    f = [x for x in r.findings.values() if x.pqc_state == "pqc"]
    assert f and all(x.usage_state != "observed_in_use" for x in f)
    assert f[0].migration_readiness.level in ("pqc_configured_unverified", "pqc_declared_only")


def test_other_languages_basic(tmp_path):
    r = scan_repo(tmp_path, {"A.java": 'class A{ void f() throws Exception{ javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding"); java.security.MessageDigest.getInstance("SHA-1"); } }\n',
                              "a.js": "const c=require('crypto'); c.createHash('md5'); c.createCipheriv('aes-128-ecb',k,null);\n",
                              "m.rs": "use ring::signature; fn f(){ let _ = ring::signature::RSA_PKCS1_2048_8192_SHA256; }\n"})
    names = {f.algorithm for f in r.findings.values()}
    assert {"DES", "SHA-1", "MD5"} <= names


def test_dependencies_capability_is_not_usage(tmp_path):
    r = scan_repo(tmp_path, {"requirements.txt": "cryptography==41.0.7\nliboqs-python==0.9.0\nsomecryptolib-xyz==1.0\n", "package.json": json.dumps({"dependencies": {"@noble/post-quantum": "^0.2.0", "node-forge": "1.3.1"}})})
    comp = {f.raw_algorithm: f for f in r.findings.values() if f.pqc_state == "component"}
    assert comp["liboqs-python"].migration_readiness.level == "pqc_capable_not_confirmed_enabled"
    assert comp["liboqs-python"].usage_state != "observed_in_use"
    assert not [f for f in r.findings.values() if f.pqc_state in ("pqc", "hybrid")], "package presence must never create a PQC-in-use finding"


def test_sbom_cyclonedx_cbom_ingest(tmp_path):
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "openssl", "version": "3.0.2"}, {"type": "cryptographic-asset", "name": "RSA-2048",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke", "parameterSetIdentifier": "2048"}}}]}
    p = tmp_path / "bom.json"
    p.write_text(json.dumps(sbom))
    r = run_with(tmp_path, {"sbom": [{"path": str(p)}]}, collectors=["sbom"])
    assert any(f.raw_algorithm.lower() == "openssl" for f in r.findings.values()) and findings(r, algorithm="RSA")


def test_python_syntax_error_is_coverage_gap_not_crash(tmp_path):
    r = scan_repo(tmp_path, {"bad.py": "def (:\n", "ok.py": "import hashlib\nhashlib.md5(b'x')\n"})
    assert findings(r, algorithm="MD5")
    assert any(c["method"] == "src.analysis" and c["result"] in ("partial",) for c in r.coverage)


def test_analyzer_direct_api():
    hits, meta = source_py.analyze("import hashlib\nhashlib.sha256(b'')\n", "x.py")
    assert hits and meta is not None


def test_additional_lockfiles_are_parsed_not_ignored(tmp_path):
    r = scan_repo(tmp_path, {
        "requirements.txt": "flask==3.0.0\n",
        "poetry.lock": '[[package]]\nname = "pycryptodome"\nversion = "3.20.0"\n[[package]]\nname = "liboqs-python"\nversion = "0.9.0"\n',
        "Pipfile.lock": '{"default": {"paramiko": {"version": "==3.4.0"}}, "develop": {}}',
        "Cargo.toml": '[dependencies]\nring = "0.17"\n',
        "svc/packages.lock.json": '{"version": 1, "dependencies": {"net8.0": {"BouncyCastle.Cryptography": {"resolved": "2.3.0"}}}}',
    })
    names = {a.name.lower() for a in r.assets.values() if a.type == "library"} | {f.title.lower() for f in r.findings.values()}
    blob = " ".join(names)
    for lib in ("pycryptodome", "paramiko", "ring", "bouncycastle"):
        assert lib in blob, lib
    assert not [c for c in r.coverage if c["method"] == "deps.manifests" and c["result"] == "partial"]


def test_unparseable_manifest_types_become_a_partial_gap(tmp_path):
    r = scan_repo(tmp_path, {"requirements.txt": "flask==3.0.0\n", "web/yarn.lock": "# yarn lockfile v1\n", "setup.py": "from setuptools import setup\n"})
    rec = [c for c in r.coverage if c["method"] == "deps.manifests"][0]
    assert rec["result"] == "partial" and "yarn.lock" in json.dumps(rec) and "setup.py" in json.dumps(rec)
