"""Regressions found by reading a real group report: certificates two levels below a group asset were dropped (Appendix B
empty, certificate findings missing) and the HTML cap marker printed a literal <strong> tag. Synthetic data only."""
from pqc_atlas.hub import groups as G
from pqc_atlas.hub.db import Workspace
from pqc_atlas.reports import render


def test_capped_html_marker_is_markup_not_text_and_items_are_escaped():
    out = render._capped([f"h{i}.example.test:443" for i in range(20)] + ["<b>x</b>"], 3, "inventory.csv", md=False)
    assert "<strong>showing 3 of 21</strong>" in out
    assert "&lt;b&gt;" not in out                                   # only the first 3 are shown, none contains markup
    out2 = render._capped(["<b>x</b>"], 3, "inventory.csv", md=False)
    assert out2 == "&lt;b&gt;x&lt;/b&gt;"
    assert render._capped([f"h{i}" for i in range(5)], 2, "run.json", md=True) == "h0, h1 … **showing 2 of 5**; full list in run.json"


def test_impact_reads_as_sentences():
    assert render._impact_text(["a self-signed certificate is served", "externally exposed"]) == "A self-signed certificate is served. Externally exposed."
    assert render._impact_text([]) == ""


def test_group_run_includes_grandchildren_such_as_certificates(tmp_path):
    ws = Workspace(tmp_path / "ws")
    from test_asset_groups import _add_host
    g = G.create_group(ws, "Deep")
    host = _add_host(ws, "deep.example.test:443", "Deep")
    # host -> endpoint -> certificate
    import json
    row = ws.one("SELECT core_json FROM assets WHERE id=?", (host,))
    core = json.loads(row["core_json"])
    for aid, typ, parent in (("ep-1", "network_endpoint", host), ("cert-1", "certificate", "ep-1")):
        c = dict(core, id=aid, type=typ, parent_id=parent, name=aid)
        ws.x("INSERT INTO assets(id, type, name, parent_id, archived, core_json, cov_status, cov_json) VALUES(?,?,?,?,0,?,?,?)",
             (aid, typ, aid, parent, json.dumps(c), "assessed", "{}"))
    run = G.workspace_run_for_group(ws, g["id"], {"id": "r1", "started": "2026-01-01T00:00:00Z", "finished": "2026-01-01T00:01:00Z"})
    assert {"ep-1", "cert-1"} <= set(run.assets)
    ws.close()


def test_internal_ids_never_print_in_report_text():
    from pqc_atlas.reports import model
    out = model.humanize_ids("remediation owner: issuing_ca; root_ca; intermediate_ca; confirmed_trusted; not_trusted")
    for raw in ("issuing_ca", "root_ca", "intermediate_ca", "confirmed_trusted", "not_trusted", "_"):
        assert raw not in out
    assert "third party" in out


def test_algorithm_label_applies_to_group_titles():
    from pqc_atlas.reports import model
    assert model._ALGO_LABEL["EC-KEYTYPE"] == "EC"
    src = open(model.__file__).read()
    assert 'algo = _ALGO_LABEL.get(algo, algo)' in src


def test_foreign_certificate_signature_card_folds_into_hostname_mismatch():
    from types import SimpleNamespace as NS
    from pqc_atlas.reports import model
    host = NS(rule="hostname-mismatch", affected=["a.example.test:443", "b.example.test:443"], folded=[],
              title="Presented certificate does not cover the scanned hostname", key=("x",))
    plan = NS(rule="quantum-signature-no-urgent-driver", key=("certmismatch", "k"), affected=list(host.affected),
              title="Certificate does not cover the scanned hostname", algorithm="RSA", remediation_owner="organisation",
              folded=[])
    out = model._fold_identity_planning([host, plan])
    assert out == [host] and host.folded
    # a third-party CA's own finding stays a card
    ca = NS(rule="quantum-signature-no-urgent-driver", key=("certmismatch", "k2"), affected=list(host.affected),
            title="Certificate Example Root - root CA", algorithm="RSA", remediation_owner="issuing_ca", folded=[])
    assert model._fold_identity_planning([host, ca]) == [host, ca]


def test_count_variants_merge_and_wrong_name_owner_is_qualified():
    from types import SimpleNamespace as NS
    from pqc_atlas.reports import model
    assert model._merge_counts(["5 suite(s) without forward secrecy", "6 suite(s) without forward secrecy"]) == \
        ["5-6 suite(s) without forward secrecy (varies per endpoint)"]
    assert model._merge_counts(["3 suite(s) x"]) == ["3 suite(s) x"]
    g = NS(rule="hostname-mismatch", remediation_owner="organisation")
    assert model.owner_label(g).startswith("you (organisation)") and "DNS" in model.owner_label(g)
    assert model.owner_label(NS(rule="tls10-tls11", remediation_owner="organisation")) == "you (organisation)"
