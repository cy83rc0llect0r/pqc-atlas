import io
import json
import os
import shutil
import stat
import tarfile
import textwrap
from pathlib import Path

import pytest

from conftest import findings, run_with, status_of
from pqc_atlas.reports import core

SECRET_MARKERS = ["TOPSECRET", "hunter2", "SuperSecretValue", "ROUTEKEYSECRET", "BEGIN PRIVATE KEY"]


def clone(env, key, tmp_path, name="exp"):
    d = tmp_path / name
    shutil.copytree(env[key], d)
    return d


def jload(d, n):
    return json.loads((d / f"{n}.json").read_text())


def jsave(d, n, obj):
    (d / f"{n}.json").write_text(json.dumps(obj))


def scan(tmp_path, d, name="c", **extra):
    return run_with(tmp_path, {"kubernetes": [{"name": name, "export_dir": str(d), **extra}]}, collectors=["kubernetes"])


def cluster(run):
    return [a for a in run.assets.values() if a.type == "k8s_cluster"][0]


def creport(run):
    return core.kubernetes_cluster_report(run, cluster(run))


def test_api_reachable_cluster_is_never_fully_assessed(env, tmp_path):
    for key in ("k8s", "k8s_os"):
        r = scan(tmp_path / key if (tmp_path / key).mkdir() is None else tmp_path, env[key])
        st = r.statuses[cluster(r).id]
        assert st["status"] == "partially_assessed"
        missing = set(st["detail"]["missing"])
        assert {"k8s.node_inspection", "k8s.runtime", "k8s.images"} <= missing
        rep = creport(r)
        assert "NOT fully assessed" in rep["overall_statement"]
        assert rep["planes"]["node"]["status"] in ("not_assessed", "unavailable_managed")
        assert rep["planes"]["underlying_infrastructure"]["status"] != "assessed"
        assert rep["running_workloads_inspected"] == 0


def test_per_cluster_report_has_all_required_sections(env, tmp_path):
    rep = creport(scan(tmp_path, env["k8s"]))
    for k in ("identity", "distribution", "inventory", "planes", "control_plane_components_assessed", "infrastructure_components_assessed", "images", "running_workloads_inspected", "crypto_findings",
              "rbac_inaccessible_resources", "unavailable_via_managed_service", "excluded_by_policy", "unknown_or_unverified_crypto_behaviour", "termination_points"):
        assert k in rep, k
    assert set(rep["planes"]) == {"control_plane", "workload", "node", "underlying_infrastructure"}
    assert rep["inventory"]["pods"] == 4 and rep["inventory"]["nodes_discovered"] == 2
    assert rep["identity"]["server_version"] == "v1.30.2"


def test_secret_private_material_never_collected_or_reported(env, tmp_path):
    for key in ("k8s", "k8s_os"):
        r = scan(tmp_path, env[key])
        blob = json.dumps(r.to_dict(), default=str)
        for m in SECRET_MARKERS:
            assert m not in blob, m
    # but the certificate in the TLS secret IS analysed
    assert any(a.type == "certificate" for a in r.assets.values())


def test_rbac_denied_resource_recorded_not_hidden(env, tmp_path):
    rep = creport(scan(tmp_path, env["k8s"]))
    assert any("certificatesigningrequests" in x["resource"] for x in rep["rbac_inaccessible_resources"])


def test_pods_forbidden_makes_workload_inaccessible(env, tmp_path):
    d = clone(env, "k8s", tmp_path)
    for n in ("pods", "deployments", "statefulsets", "daemonsets", "jobs", "cronjobs"):
        (d / f"{n}.json").unlink()
        (d / f"{n}.status").write_text("Error from server (Forbidden): forbidden")
    r = scan(tmp_path, d)
    rec = [c for c in r.coverage if c["method"] == "k8s.workloads"][0]
    assert rec["result"] == "inaccessible"
    assert not findings(r, asset_type="k8s_workload")


def test_namespace_exclusion_by_policy(env, tmp_path):
    r = scan(tmp_path, env["k8s"], exclude_namespaces=["shop"])
    rep = creport(r)
    assert any(x.get("namespace") == "shop" for x in rep["excluded_by_policy"])
    assert not [a for a in r.assets.values() if a.identifiers.get("namespace") == "shop"]


def test_managed_control_plane_is_unavailable_not_assessed(env, tmp_path):
    d = clone(env, "k8s", tmp_path)
    jsave(d, "version", {"serverVersion": {"gitVersion": "v1.29.4-eks-abcdef", "goVersion": "go1.21"}})
    jsave(d, "pods", {"items": [p for p in jload(d, "pods")["items"] if p["metadata"]["namespace"] != "kube-system"]})
    r = scan(tmp_path, d)
    rep = creport(r)
    assert rep["distribution"] == "eks" and rep["managed_control_plane"] is True
    comps = {x["component"] for x in rep["unavailable_via_managed_service"]}
    assert {"kube-apiserver", "etcd", "secrets-encryption-at-rest"} <= comps
    cp = [c for c in rep["planes"]["control_plane"]["components"] if c["component"] == "kube-apiserver"][0]
    assert cp["status"] == "unavailable_managed"


def test_openshift_profile_encryption_routes(env, tmp_path):
    r = scan(tmp_path, env["k8s_os"])
    rep = creport(r)
    assert rep["distribution"] == "openshift" and rep["identity"].get("openshift_version") == "4.15.3"
    assert any(f.algorithm == "TLSv1.0" and "Old" in f.title for f in r.findings.values())
    enc = [f for f in r.findings.values() if f.category == "data_at_rest" and f.algorithm == "AES" and f.params.get("mode") == "CBC"]
    assert enc and "aescbc" in enc[0].title
    tp = {(t["kind"], t["termination"]) for t in rep["termination_points"]}
    assert ("Route", "edge") in tp and ("Ingress", "none") in tp
    assert any("insecureEdgeTerminationPolicy" in f.title for f in r.findings.values())
    ic = [f for f in r.findings.values() if "default" in f.title and f.algorithm == "TLSv1.2"]
    assert ic and ic[0].evidence_quality == "inferred", "unset OpenShift profile is a documented default, not an observation"


def test_godebug_disables_pq_group_is_not_ready(env, tmp_path):
    r = scan(tmp_path, env["k8s"])
    f = [x for x in r.findings.values() if x.algorithm == "X25519MLKEM768"][0]
    assert f.usage_state == "supported_not_enabled" and f.migration_readiness.level == "pqc_disabled_by_configuration"
    assert f.quantum_risk.level != "none"
    cls = core.readiness_by_asset(r)[0]["readiness_class"]
    assert cls == "not_ready"


def test_plaintext_paths_are_distinguished_from_edge_termination(env, tmp_path):
    r = scan(tmp_path, env["k8s"])
    plain = [f for f in r.findings.values() if f.algorithm == "PLAINTEXT-TRANSPORT"]
    hop = [f for f in r.findings.values() if f.algorithm == "INTERNAL-PLAINTEXT-HOP"]
    assert any("plain.example.test" in f.title for f in plain) and any("etcd" in f.title for f in plain)
    assert hop and all(f.classical_risk.level == "medium" for f in hop), "edge termination is a design choice: medium, not critical"
    assert all(f.quantum_class == "not_applicable" for f in plain + hop)


def test_control_plane_flags_and_no_duplicate_emission(env, tmp_path):
    r = scan(tmp_path, env["k8s"])
    v10 = [f for f in r.findings.values() if f.algorithm == "TLSv1.0" and "kube-apiserver" in f.title]
    assert len(v10) == 1
    assert any(f.algorithm == "RSA" and "static RSA" in f.title for f in r.findings.values() if "kube-apiserver" in f.title)
    assert any(f.algorithm == "TLS-VERIFY-DISABLED" and f.evidence_quality == "inferred" for f in r.findings.values()), "absent --kubelet-certificate-authority is inferred, not observed"


def test_sa_jwks_cluster_ca_and_cert_manager(env, tmp_path):
    r = scan(tmp_path, env["k8s"])
    sa = [f for f in r.findings.values() if f.attrs.get("jwt_alg") == "RS256"]
    assert sa and sa[0].params.get("key_bits") == 2048
    assert any(a.type == "certificate" and "ecp256" in a.name for a in r.assets.values())    # kube-root-ca.crt parsed
    cm = {f.params.get("key_bits") or f.params.get("curve"): f for f in r.findings.values() if f.title.startswith("cert-manager")}
    assert any(f.evidence_quality == "inferred" for f in cm.values()), "default cert-manager key is an inference"
    vk = [f for f in r.findings.values() if f.title.startswith("Image-signature verification key")]
    assert vk and vk[0].algorithm == "ECDSA"


def test_storage_unknown_is_unknown_not_unencrypted_or_encrypted(env, tmp_path):
    r = scan(tmp_path, env["k8s"])
    unk = [f for f in r.findings.values() if f.title.startswith("StorageClass") and "declares no encryption" in f.title]
    assert len(unk) == 2 and all(f.status == "unresolved" or f.algorithm == "UNKNOWN" for f in unk)
    enc = [f for f in r.findings.values() if "gp3-enc" in f.title][0]
    assert enc.attrs["key_control"] == "customer_managed_kms"
    rec = [c for c in r.coverage if c["method"] == "k8s.storage"][0]
    assert rec["result"] == "partial"


def test_encryption_config_from_file(env, tmp_path):
    cfgf = tmp_path / "enc.yaml"
    cfgf.write_text(textwrap.dedent("""\
        apiVersion: apiserver.config.k8s.io/v1
        kind: EncryptionConfiguration
        resources:
          - resources: [secrets]
            providers:
              - aescbc:
                  keys:
                    - name: key1
                      secret: VERYSECRETKEYMATERIAL12345678901=
              - identity: {}
        """))
    r = scan(tmp_path, env["k8s"], encryption_config=str(cfgf))
    blob = json.dumps(r.to_dict(), default=str)
    assert "VERYSECRETKEYMATERIAL" not in blob
    prov = [f for f in r.findings.values() if f.attrs.get("writes_with_this_provider") is not None]
    assert any(f.params.get("mode") == "CBC" and f.attrs["writes_with_this_provider"] for f in prov)
    assert any(f.algorithm == "NULL-CIPHER" and f.attrs.get("read_only_fallback") for f in prov)


def test_encryption_identity_first_means_unencrypted_writes(env, tmp_path):
    cfgf = tmp_path / "enc.yaml"
    cfgf.write_text("resources:\n  - resources: [secrets]\n    providers:\n      - identity: {}\n      - aescbc:\n          keys: []\n")
    r = scan(tmp_path, env["k8s"], encryption_config=str(cfgf))
    assert any("identity" in u["reason"] or "unencrypted" in u["reason"] for u in creport(r)["unknown_or_unverified_crypto_behaviour"])


def test_node_inspection_via_authorised_root(env, tmp_path):
    root = tmp_path / "node0root"
    (root / "etc/kubernetes/manifests").mkdir(parents=True)
    (root / "etc/kubernetes/enc").mkdir(parents=True)
    (root / "etc/kubernetes/manifests/kube-apiserver.yaml").write_text("spec:\n  containers:\n  - command:\n    - kube-apiserver\n    - --tls-min-version=VersionTLS12\n    - --encryption-provider-config=/etc/kubernetes/enc/enc.yaml\n")
    (root / "etc/kubernetes/manifests/kube-scheduler.yaml").write_text("spec:\n  containers:\n  - command:\n    - kube-scheduler\n    - --tls-min-version=VersionTLS12\n")
    (root / "etc/kubernetes/manifests/kube-controller-manager.yaml").write_text("spec:\n  containers:\n  - command:\n    - kube-controller-manager\n    - --cluster-signing-key-file=/etc/kubernetes/pki/ca.key\n")
    (root / "etc/kubernetes/enc/enc.yaml").write_text("resources:\n  - resources: [secrets]\n    providers:\n      - kms:\n          name: myKMS\n          endpoint: unix:///var/run/kms.sock\n      - identity: {}\n")
    (root / "etc/ssh").mkdir(parents=True)
    (root / "etc/ssh/sshd_config").write_text("Ciphers 3des-cbc\n")
    r = scan(tmp_path, env["k8s"], node_roots={"node0": str(root)})
    rep = creport(r)
    assert rep["inventory"]["nodes_inspected_with_node_access"] == 1
    nrec = [c for c in r.coverage if c["method"] == "k8s.node_inspection" and c["asset_id"] == cluster(r).id][0]
    assert nrec["result"] == "partial", "1 of 2 nodes inspected must not count as full node coverage"
    assert any(a.type == "host" and a.name == "c/node0" for a in r.assets.values()), "node OS crypto analysed through the host collector"
    assert any(f.algorithm == "3DES" for f in r.findings.values())
    kms = [f for f in r.findings.values() if f.attrs.get("kms_name") == "myKMS"]
    assert kms and kms[0].attrs["key_control"] == "external_kms"
    names = {c["component"]: c["status"] for c in rep["planes"]["control_plane"]["components"]}
    assert names["kube-scheduler"] == "assessed" and names["kube-controller-manager"] == "assessed" and names["secrets-encryption-at-rest"] == "assessed"
    assert rep["planes"]["node"]["status"] == "partially_assessed"


def test_live_mode_requires_authorisation(env, tmp_path):
    r = run_with(tmp_path, {"kubernetes": [{"name": "live", "mode": "live", "context": "prod"}]}, collectors=["kubernetes"])
    st = r.statuses[cluster(r).id]
    assert st["status"] == "excluded"
    assert any(json.loads(l)["action"] == "k8s_denied" for l in (tmp_path / "audit.jsonl").read_text().splitlines())


def test_live_mode_without_kubectl_fails_visibly(env, tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "emptybin"))
    r = run_with(tmp_path, {"kubernetes": [{"name": "live", "mode": "live"}]}, auth={"kubernetes_api": True}, collectors=["kubernetes"])
    assert r.statuses[cluster(r).id]["status"] in ("assessment_failed",)
    assert "kubectl" in json.dumps(r.coverage)


FAKE_KUBECTL = r'''#!/usr/bin/env python3
import json, sys, os, base64
export = os.environ["FAKE_EXPORT"]; log = os.environ["FAKE_LOG"]
args = sys.argv[1:]
open(log, "a").write(" ".join(args) + "\n")
while args and args[0].startswith("--"):
    args = args[2:] if "=" not in args[0] else args[1:]
verb = args[0]
if verb == "version":
    print(open(f"{export}/version.json").read()); sys.exit(0)
if verb == "get" and args[1] == "--raw":
    print(open(f"{export}/jwks.json").read()); sys.exit(0)
if verb == "get":
    res = args[1]
    table = json.loads(os.environ["FAKE_TABLE"])
    if res == "secrets":
        items = json.load(open(f"{export}/secrets.json"))["items"]
        for i in items:
            d = i.get("data", {}); ann = i["metadata"].get("annotations", {})
            print("\t".join([i["metadata"]["namespace"], i["metadata"]["name"], i.get("type", ""), ",".join(sorted(d)), d.get("tls.crt", "<no value>"), d.get("ca.crt", "<no value>"), ann.get("cert-manager.io/issuer-name", "<no value>")]))
        sys.exit(0)
    key = table.get(res, res)
    if key == "csrs":
        sys.stderr.write("Error from server (Forbidden): certificatesigningrequests is forbidden: User cannot list\n"); sys.exit(1)
    p = f"{export}/{key}.json"
    if os.path.exists(p):
        print(open(p).read()); sys.exit(0)
    sys.stderr.write(f"error: the server doesn't have a resource type \"{res}\"\n"); sys.exit(1)
sys.stderr.write("unsupported verb in fake\n"); sys.exit(2)
'''


def test_live_mode_is_read_only_and_equivalent_to_export(env, tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    k = bindir / "kubectl"
    k.write_text(FAKE_KUBECTL)
    k.chmod(k.stat().st_mode | stat.S_IEXEC)
    log = tmp_path / "kubectl.log"
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_EXPORT", str(env["k8s"]))
    monkeypatch.setenv("FAKE_LOG", str(log))
    from pqc_atlas.collectors.k8s_load import RESOURCES
    monkeypatch.setenv("FAKE_TABLE", json.dumps({v[0]: k for k, v in RESOURCES.items()}))
    live = run_with(tmp_path, {"kubernetes": [{"name": "c", "mode": "live"}]}, auth={"kubernetes_api": True}, collectors=["kubernetes"])
    verbs = {l.split()[0] if not l.startswith("--") else [t for t in l.split() if t in ("get", "version")][0] for l in log.read_text().splitlines()}
    assert verbs <= {"get", "version"}, f"mutating or unexpected verbs issued: {verbs}"
    assert "go-template" in log.read_text(), "Secrets must be fetched through a field-restricted template so private keys never leave the API server"
    exp = scan(tmp_path, env["k8s"])
    key = lambda r: sorted((f.algorithm, f.title) for f in r.findings.values())
    assert key(live) == key(exp)
    for m in SECRET_MARKERS:
        assert m not in json.dumps(live.to_dict(), default=str)


def make_image_tar(path: Path, files: dict[str, bytes], extra_members=()):
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as lt:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            lt.addfile(ti, io.BytesIO(data))
        for ti, data in extra_members:
            lt.addfile(ti, io.BytesIO(data) if data is not None else None)
    layer_b = layer.getvalue()
    with tarfile.open(path, "w") as t:
        for name, data in (("layer0/layer.tar", layer_b), ("config.json", json.dumps({"config": {"Cmd": ["/app"]}}).encode()),
                           ("manifest.json", json.dumps([{"Config": "config.json", "Layers": ["layer0/layer.tar"], "RepoTags": ["shop/web:1.4"]}]).encode())):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))


def test_image_tarball_inspected_and_counted(env, tmp_path):
    tar = tmp_path / "web.tar"
    evil = tarfile.TarInfo("../../escape.txt")
    evil.size = 4
    link = tarfile.TarInfo("etc/passwd_link")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc/passwd"
    make_image_tar(tar, {"etc/ssh/sshd_config": b"Ciphers 3des-cbc\n", "etc/ssl/site.crt": env["certs"]["rsa1024_sha1"].read_bytes(), "opt/app/app.py": b"import hashlib\nhashlib.md5(b'x')\n"},
                   extra_members=[(evil, b"evil"), (link, None)])
    r = scan(tmp_path, env["k8s"], image_tarballs={"shop/web:1.4": str(tar)})
    rep = creport(r)
    assert rep["images"]["inspected"] == 1 and rep["images"]["not_inspected"] == rep["images"]["unique"] - 1
    img = [a for a in r.assets.values() if a.type == "container_image"][0]
    assert any(f.algorithm == "3DES" and core.root_of(r, f.asset_id) == img.id for f in r.findings.values())
    assert not (tmp_path.parent / "escape.txt").exists() and not (tmp_path / "escape.txt").exists()
    rec = [c for c in r.coverage if c["method"] == "image.layers" and c["asset_id"] == img.id][0]
    assert rec["result"] == "partial" and rec["detail"]["skipped_unsafe"] >= 1 and rec["detail"]["skipped_links_devices"] >= 1


def test_unsupported_yaml_without_pyyaml_is_a_recorded_gap(env, tmp_path, monkeypatch):
    d = tmp_path / "yamlonly"
    d.mkdir()
    shutil.copy(env["k8s"] / "version.json", d / "version.json")
    (d / "nodes.yaml").write_text("items: []\n")
    from pqc_atlas.collectors import k8s_load
    monkeypatch.setattr(k8s_load, "yaml", None)
    r = scan(tmp_path, d)
    assert any("pyyaml" in x["reason"] for x in creport(r)["unknown_or_unverified_crypto_behaviour"]), "unreadable YAML must be reported, not skipped"


def test_nothing_readable_is_inaccessible_not_assessed(tmp_path):
    d = tmp_path / "empty"
    d.mkdir()
    r = scan(tmp_path, d)
    assert r.statuses[cluster(r).id]["status"] in ("inaccessible", "assessment_failed")
