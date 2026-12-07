"""Cipher suites the knowledge base cannot name must be surfaced, never dropped.

The probe enumerates the suites a server OFFERS as bare 16-bit codepoints. The
KB names only a few dozen of them, and tls_observations() used to pass every
codepoint through TLS_CIPHER_SUITES.get(), which returns None for the rest;
_collect_suite_fam() then returned early. Such suites produced no finding and
no coverage note, while the handshake was still recorded as "success". A server
offering static-RSA Camellia with SHA-1 MACs therefore got no key-transport or
weak-MAC finding for them.
"""
import pytest

from pqc_atlas.collectors import netprobe as NP
from pqc_atlas.kb import data as D
from pqc_atlas.model import Asset, Observation


class _Ctx:
    """Collects emitted observations; just the surface tls_observations() uses."""

    def __init__(self):
        self.obs = []
        self.notes = []

    def emit(self, o):
        self.obs.append(o)

    def note(self, msg):
        self.notes.append(msg)


EP = Asset(id="a1", name="192.0.2.1:443", type="network_endpoint")
LOC = "192.0.2.1:443"

# Real IANA codepoints. The KB can name some and not others.
KNOWN = {
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",     # static RSA, SHA-1 MAC
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",         # RC4
}
UNKNOWN = {
    0x0041: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",  # static RSA, SHA-1 MAC, not in KB
    0x0084: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",  # static RSA, SHA-1 MAC, not in KB
    0x0034: "TLS_RSA_WITH_AES_128_CBC_SHA256",    # static RSA, not in KB (alias of 0x003C)
}


def _tls12_result(suites, negotiated_suite=0x002F):
    """The shape probe_tls() returns for a TLS 1.2 server."""
    return {"versions": {"TLSv1.2": True, "TLSv1.3": False}, "negotiated": None,
            "suites13": [], "suites12": sorted(suites), "groups_supported": [], "certs": []}


def _run(R):
    ctx = _Ctx()
    NP.tls_observations(ctx, EP, R, LOC)
    return ctx


# --- sanity: the test's own premise -----------------------------------------------------


def test_fixture_suites_split_into_known_and_unknown():
    for c in KNOWN:
        assert D.TLS_CIPHER_SUITES.get(c), f"0x{c:04X} is expected to be IN the KB"
    for c in UNKNOWN:
        assert not D.TLS_CIPHER_SUITES.get(c), f"0x{c:04X} is expected to be NOT in the KB"


# --- supported suites the KB cannot name ------------------------------------------------


def test_unknown_supported_suites_are_surfaced_not_dropped():
    ctx = _run(_tls12_result(list(KNOWN) + list(UNKNOWN)))
    unknown_obs = [o for o in ctx.obs if str(o.algorithm).startswith("unknown-suite-0x")]
    seen = {o.detail["suite_code"] for o in unknown_obs}
    assert seen == set(UNKNOWN), f"every unnameable suite must be surfaced; got {sorted(hex(s) for s in seen)}"
    for o in unknown_obs:
        assert o.attrs.get("ambiguous") is True, "unnameable suites must be flagged for analyst triage"
        assert o.usage_state == "configured", "offered-but-not-negotiated is 'configured'"
        assert o.evidence_kind == "confirmed_observed", "the codepoint was really observed on the wire"


def test_all_offered_suites_are_accounted_for():
    """No offered suite may disappear: each is either named in a family or surfaced as unknown."""
    all_suites = list(KNOWN) + list(UNKNOWN)
    ctx = _run(_tls12_result(all_suites))
    named = {s for o in ctx.obs for s in ((o.detail or {}).get("suites") or [])}
    unknown = {o.detail["suite_code"] for o in ctx.obs if str(o.algorithm).startswith("unknown-suite-0x")}
    missing = [c for c in all_suites if D.TLS_CIPHER_SUITES.get(c) not in named and c not in unknown]
    assert missing == [], f"suites dropped without any finding: {[hex(m) for m in missing]}"


def test_known_suites_still_group_into_families_unchanged():
    """Adding unknown suites beside known ones must not disturb the known families."""
    ctx = _run(_tls12_result(list(KNOWN) + list(UNKNOWN)))
    titles = [o.title for o in ctx.obs]
    # the RC4 family still groups exactly the known RC4 suite
    rc4 = [o for o in ctx.obs if o.category == "symmetric" and o.algorithm == "RC4"]
    assert len(rc4) == 1 and rc4[0].detail["suites"] == ["TLS_RSA_WITH_RC4_128_SHA"]
    # the known static-RSA / SHA-1 suites are still reported
    assert any("Static RSA key transport" in t for t in titles)
    assert any("HMAC-SHA-1" in t for t in titles)


def test_no_unknown_suites_emits_nothing_extra():
    """A server offering only KB-known suites must not gain any unknown-suite observation."""
    ctx = _run(_tls12_result(list(KNOWN)))
    assert not [o for o in ctx.obs if str(o.algorithm).startswith("unknown-suite-0x")]


# --- TLS 1.3 group: a missing key share must not be reported as a selected group ---------


def test_tls13_without_parsable_group_does_not_report_none_as_selected():
    R = {"versions": {"TLSv1.2": True, "TLSv1.3": True}, "groups_supported": [], "certs": [],
         "suites13": [0x1301], "suites12": [],
         # the parser could not read a key_share from the ServerHello
         "negotiated": {"suite": 0x1301, "group": None, "hrr": False, "key_share_len": None}}
    ctx = _run(R)
    group_obs = [o for o in ctx.obs if o.api == "tls.negotiated_group"]
    # the false claim must be gone: nothing may say a group was selected, or name None as one
    claimed = [o for o in group_obs if "selected by server" in o.title or o.title.rstrip().endswith(": None")]
    assert claimed == [], f"must not claim a group was selected when none was parsed: {[o.title for o in claimed]}"
    # and the gap must be stated explicitly and flagged for triage, not left silent
    assert len(group_obs) == 1, "exactly one negotiated-group observation"
    assert "could not be read" in group_obs[0].title
    assert group_obs[0].attrs.get("ambiguous") is True


def test_tls13_with_a_real_group_still_reports_it():
    R = {"versions": {"TLSv1.2": True, "TLSv1.3": True}, "groups_supported": [], "certs": [],
         "suites13": [0x1301], "suites12": [],
         "negotiated": {"suite": 0x1301, "group": 0x001D, "hrr": False, "key_share_len": 32}}
    ctx = _run(R)
    sel = [o for o in ctx.obs if o.api == "tls.negotiated_group"]
    assert len(sel) == 1 and sel[0].algorithm == "X25519"
