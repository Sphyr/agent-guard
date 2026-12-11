"""
Cross-language signing parity — Python side (edge cases). [@security]

Graduated from spike Each vector's
recorded ``sig`` is the digest produced IDENTICALLY by this signer (real
sdk/python/sphyr_sdk/_signing.sign_request) and the TS signer (real
sdk/ts/guard-crypto.signRequest) — see the mirror test
sdk/ts/tests/signing-edge-parity.test.ts, which asserts the SAME recorded values.
Both sides == recorded => transitive Python<->TS parity across edge cases the
existing recorded-digest tests never exercised: unicode header values,
header-order/casing independence, whitespace preservation, control-char and
100KB bodies, method casing, colon-bearing trace_id.

Fixture is parity-verified at generation time; regenerate via
 only if the signing format legitimately changes.
"""
from __future__ import annotations

import json
import os

from sphyr_sdk._signing import sign_request

_FIXTURE = os.path.join(
    os.path.dirname(__file__), "..", "..", "..", "tests", "fixtures", "signing-parity-vectors.json"
)
with open(_FIXTURE, encoding="utf-8") as _f:
    FIXTURE = json.load(_f)

SECRET = FIXTURE["secret"]
FIXED = FIXTURE["fixed"]
VECTORS = FIXTURE["vectors"]
RELATIONS = FIXTURE["relations"]


def _materialize(v):
    """MUST match sdk/ts/tests/signing-edge-parity.test.ts materialize() byte-for-byte."""
    body = v.get("body")
    if v.get("bodyControlChars"):
        body = "a" + chr(0) + "b" + chr(1) + "\t" + "c" + chr(255)
    if body is not None and v.get("methodBodyRepeat"):
        body = body * v["methodBodyRepeat"]
    headers = v.get("headers")
    if v.get("headersGen"):
        headers = {f"x-hdr-{i}": f"v-{i}-你好" for i in range(v["headersGen"])}
    return v["method"], body, headers


def _sig_of(v):
    method, body, headers = _materialize(v)
    return sign_request(
        SECRET,
        nonce=FIXED["nonce"],
        ts=str(FIXED["ts"]),  # SDK callers pass str(fresh_ts())
        url=v.get("url", FIXED["url"]),
        method=method,
        body=body,
        headers=headers,
        cat=v.get("cat", FIXED["cat"]),
        trace_id=v.get("trace_id", FIXED["trace_id"]),
    )


def test_every_vector_matches_recorded_cross_language_digest():
    for v in VECTORS:
        sig = _sig_of(v)
        assert len(sig) == 64 and sig == sig.lower(), f"{v['id']}: malformed digest {sig!r}"
        # A drift in sign_request OR in the TS signer (which asserts the same
        # recorded value) breaks this — the digest is the parity tripwire.
        assert sig == v["sig"], (
            f"{v['id']}: Python={sig!r} != recorded {v['sig']!r}; "
            "Python sign_request or TS signRequest has drifted."
        )


def test_canonicalization_invariants():
    by_id = {v["id"]: v for v in VECTORS}
    for r in RELATIONS:
        sa = _sig_of(by_id[r["a"]])
        sb = _sig_of(by_id[r["b"]])
        if r["expect"] == "equal":
            assert sa == sb, f"{r['a']} should equal {r['b']} ({r['why']})"
        else:
            assert sa != sb, f"{r['a']} should differ from {r['b']} ({r['why']})"


def test_v2_encoding_is_unambiguous_at_cat_trace_boundary():
    """The v2 length-prefix kills the cat/trace_id collision BY CONSTRUCTION,
    independent of the cat no-colon regex. Under v1 these two distinct requests
    produced the SAME signature (cat='a:b',trace='c' vs cat='a',trace='b:c').
    """
    common = dict(nonce="n", ts="1", url="u", method="GET", body=None, headers=None)
    sig_ab_c = sign_request("s", cat="a:b", trace_id="c", **common)
    sig_a_bc = sign_request("s", cat="a", trace_id="b:c", **common)
    assert sig_ab_c != sig_a_bc, "v2 encoding must not collide at the cat/trace boundary"


def test_production_signers_delegate_to_sign_request():
    """Lock the dedup: the LIVE production signers (AgentGuardClient.sign /
    AsyncAgentGuardClient.sign — what sphyr_sdk.client actually calls) must
    produce byte-identical output to _signing.sign_request for every fixture
    vector. Without this, the parity suite above would only guard _signing,
    a module production never executes (the coverage gap this dedup closes).
    """
    from sphyr_sdk.agent_guard_utils import AgentGuardClient, AsyncAgentGuardClient  # noqa: PLC0415

    for cls in (AgentGuardClient, AsyncAgentGuardClient):
        client = cls.__new__(cls)
        client._secret = SECRET
        for v in VECTORS:
            method, body, headers = _materialize(v)
            via_client = client.sign(
                v.get("url", FIXED["url"]),
                method,
                body,
                headers,
                FIXED["nonce"],
                str(FIXED["ts"]),
                v.get("cat", FIXED["cat"]),
                v.get("trace_id", FIXED["trace_id"]),
            )
            assert via_client == _sig_of(v), (
                f"{cls.__name__}.sign drifted from _signing.sign_request on {v['id']}"
            )
