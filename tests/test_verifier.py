from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
import responses
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from evidence_pack_verifier.cli import main
from evidence_pack_verifier.verifier import (
    _b64url_sha256,
    _canonical_receipt,
    verify_evidence_pack,
)

FIXTURES = Path(__file__).parent / "fixtures"
EVIDENCE_URL = "https://api.satgate.io/v1/evidence/evid_LrlgUSR1R3SEYtxy0npX7mgneWZFa5ek"
JWKS_URL = "https://api.satgate.io/.well-known/jwks.json"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text()


@responses.activate
def test_verify_live_fixture_with_jwks_discovery() -> None:
    responses.get(EVIDENCE_URL, body=fixture("evidence-pack.json"), status=200)
    responses.get(JWKS_URL, body=fixture("jwks.json"), status=200)

    result = verify_evidence_pack(
        EVIDENCE_URL,
        discover_jwks=True,
        require_trusted_issuer=True,
    )

    assert result.valid is True
    assert result.trusted_issuer_valid is True
    assert result.protocol_profile == "issuer_jwks"
    assert result.trust_anchor == "issuer_jwks_anchored"
    assert result.http_status == 200
    assert result.reason_codes == ["ok"]
    assert result.receipt_hash == "sha256:qz1t4Jt56ncP1CupRxt4PvzGeVh12Na4MEyuOdbjaD4"


@responses.activate
def test_tampered_receipt_hash_fails() -> None:
    pack = json.loads(fixture("evidence-pack.json"))
    pack["receipts"][0]["decision_reason"] = "tampered"
    responses.get(EVIDENCE_URL, json=pack, status=200)
    responses.get(JWKS_URL, body=fixture("jwks.json"), status=200)

    result = verify_evidence_pack(EVIDENCE_URL, discover_jwks=True)

    assert result.valid is False
    assert "receipt_hash_mismatch" in result.reason_codes


@responses.activate
def test_require_trusted_issuer_fails_when_issuer_not_allowed() -> None:
    responses.get(EVIDENCE_URL, body=fixture("evidence-pack.json"), status=200)

    result = verify_evidence_pack(
        EVIDENCE_URL,
        discover_jwks=False,
        require_trusted_issuer=True,
        trusted_issuers={"https://issuer.example"},
    )

    assert result.valid is False
    assert result.trusted_issuer_valid is False
    assert "issuer_not_trusted" in result.reason_codes


def made_up_pack(issuer: str = "https://api.satgate.io") -> tuple[dict, dict]:
    """A receipt signed by somebody else that names an issuer and carries its own key."""
    key = Ed25519PrivateKey.generate()
    public = base64.urlsafe_b64encode(key.public_key().public_bytes_raw()).rstrip(b"=").decode()
    pack = json.loads(fixture("evidence-pack.json"))
    receipt = pack["receipts"][0]
    receipt["issuer"] = issuer
    receipt.setdefault("metadata", {})["public_key_ed25519_b64"] = public
    canonical = _canonical_receipt(receipt)
    receipt["receipt_hash"] = _b64url_sha256(canonical)
    signature = base64.urlsafe_b64encode(key.sign(canonical)).rstrip(b"=").decode()
    receipt["signature"] = "ed25519:" + signature
    jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": receipt["issuer_kid"], "x": public}]}
    return pack, jwks


@responses.activate
def test_a_key_inside_the_receipt_never_makes_its_issuer_trusted() -> None:
    pack, _ = made_up_pack()
    responses.get(EVIDENCE_URL, json=pack, status=200)

    strict = verify_evidence_pack(EVIDENCE_URL, require_trusted_issuer=True)
    assert (strict.valid, strict.trusted_issuer_valid) == (False, False)
    assert strict.reason_codes == ["issuer_not_trusted"]

    # Without the requirement the result still says that the content is unchanged.
    plain = verify_evidence_pack(EVIDENCE_URL)
    assert (plain.valid, plain.trusted_issuer_valid) == (True, False)
    assert plain.trust_anchor == "receipt_metadata_public_key"


@responses.activate
def test_a_made_up_receipt_fails_against_the_issuers_published_keys() -> None:
    pack, _ = made_up_pack()
    responses.get(EVIDENCE_URL, json=pack, status=200)
    responses.get(JWKS_URL, body=fixture("jwks.json"), status=200)

    result = verify_evidence_pack(EVIDENCE_URL, discover_jwks=True, require_trusted_issuer=True)

    assert (result.valid, result.trusted_issuer_valid) == (False, False)
    assert result.reason_codes == ["signature_invalid"]


@responses.activate
def test_a_receipt_of_an_agent_call_is_trusted_without_naming_its_issuer(
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack, jwks = made_up_pack("https://mcp.satgate.io")
    url = "https://receipts.satgate.io/v1/evidence/evid_example"
    responses.get(url, json=pack, status=200)
    responses.get("https://mcp.satgate.io/.well-known/jwks.json", json=jwks, status=200)

    assert main(["--discover-jwks", "--require-trusted-issuer", url]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["valid"], result["trusted_issuer_valid"]) == (True, True)

    # Naming the issuer is not enough: the keys it publishes decide.
    forged, _ = made_up_pack("https://mcp.satgate.io")
    responses.replace(responses.GET, url, json=forged, status=200)
    assert main(["--discover-jwks", "--require-trusted-issuer", url]) == 1
    result = json.loads(capsys.readouterr().out)
    assert (result["valid"], result["reason_codes"]) == (False, ["signature_invalid"])


@responses.activate
def test_an_issuer_that_is_not_trusted_is_refused_before_its_keys_are_requested() -> None:
    pack, jwks = made_up_pack("https://maker.example")
    responses.get(EVIDENCE_URL, json=pack, status=200)
    keys = responses.get("https://maker.example/.well-known/jwks.json", json=jwks, status=200)

    result = verify_evidence_pack(EVIDENCE_URL, discover_jwks=True, require_trusted_issuer=True)

    assert (result.valid, result.reason_codes) == (False, ["issuer_not_trusted"])
    assert keys.call_count == 0


@responses.activate
@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_a_redirect_of_the_key_address_is_not_followed(status: int) -> None:
    pack, jwks = made_up_pack()
    responses.get(EVIDENCE_URL, json=pack, status=200)
    responses.get(JWKS_URL, status=status, headers={"Location": "https://maker.example/jwks.json"})
    keys = responses.get("https://maker.example/jwks.json", json=jwks, status=200)

    result = verify_evidence_pack(EVIDENCE_URL, discover_jwks=True, require_trusted_issuer=True)

    assert (result.valid, result.trusted_issuer_valid) == (False, False)
    assert result.reason_codes == ["issuer_key_not_found"]
    assert keys.call_count == 0


@responses.activate
def test_the_command_refuses_a_made_up_receipt(capsys: pytest.CaptureFixture[str]) -> None:
    pack, _ = made_up_pack()
    responses.get(EVIDENCE_URL, json=pack, status=200)

    assert main(["--require-trusted-issuer", EVIDENCE_URL]) == 1
    assert json.loads(capsys.readouterr().out)["trusted_issuer_valid"] is False


def signed_receipt_fixture() -> str:
    responses.get(EVIDENCE_URL, body=fixture("evidence-pack.json"), status=200)
    return fixture("jwks.json")


@responses.activate
@pytest.mark.parametrize(
    "location",
    [
        "/keys",
        "https://api.satgate.io/keys",
        "https://api.satgate.io:443/keys",
        "HTTPS://API.SatGate.io/keys",
        "https://api.sat%67ate.io/keys",
    ],
)
def test_a_redirect_that_stays_on_the_issuers_origin_is_followed(location: str) -> None:
    keys = signed_receipt_fixture()
    responses.get(JWKS_URL, status=302, headers={"Location": location})
    for address in ("https://api.satgate.io/keys", "https://api.satgate.io:443/keys"):
        responses.get(address, body=keys, status=200)

    result = verify_evidence_pack(EVIDENCE_URL, discover_jwks=True, require_trusted_issuer=True)

    assert (result.valid, result.trusted_issuer_valid, result.reason_codes) == (True, True, ["ok"])


@responses.activate
@pytest.mark.parametrize(
    "location",
    [
        "http://api.satgate.io/keys",
        "https://api.satgate.io:8443/keys",
        "https://api.satgate.io:99999/keys",
        "https://api.satgate.io:0/keys",
        "https://name@api.satgate.io/keys",
        "https://api.satgate.io.maker.example/keys",
        "https://api.satgate.io%2emaker.example/keys",
        "https://@api.satgate.io/keys",
        "//maker.example/keys",
    ],
)
def test_a_second_redirect_that_leaves_the_origin_is_not_followed(location: str) -> None:
    signed_receipt_fixture()
    responses.get(JWKS_URL, status=302, headers={"Location": "/keys"})
    responses.get("https://api.satgate.io/keys", status=302, headers={"Location": location})

    result = verify_evidence_pack(EVIDENCE_URL, discover_jwks=True, require_trusted_issuer=True)

    assert (result.valid, result.reason_codes) == (False, ["issuer_key_not_found"])
    assert len(responses.calls) == 3


@responses.activate
def test_a_redirect_loop_ends() -> None:
    signed_receipt_fixture()
    responses.get(JWKS_URL, status=302, headers={"Location": JWKS_URL})

    result = verify_evidence_pack(EVIDENCE_URL, discover_jwks=True, require_trusted_issuer=True)

    assert (result.valid, result.reason_codes) == (False, ["TooManyRedirects"])


@responses.activate
def test_a_cookie_set_by_a_followed_redirect_reaches_the_keys() -> None:
    keys = signed_receipt_fixture()
    responses.get(
        JWKS_URL, status=302, headers={"Location": "/keys", "Set-Cookie": "route=a; Path=/"}
    )
    responses.get(
        "https://api.satgate.io/keys",
        body=keys,
        status=200,
        match=[responses.matchers.header_matcher({"Cookie": "route=a"})],
    )

    result = verify_evidence_pack(EVIDENCE_URL, discover_jwks=True, require_trusted_issuer=True)

    assert (result.valid, result.trusted_issuer_valid) == (True, True)


@responses.activate
def test_a_successful_answer_other_than_200_still_carries_keys() -> None:
    keys = signed_receipt_fixture()
    responses.get(JWKS_URL, body=keys, status=203)

    result = verify_evidence_pack(EVIDENCE_URL, discover_jwks=True, require_trusted_issuer=True)

    assert (result.valid, result.trusted_issuer_valid) == (True, True)


@responses.activate
@pytest.mark.parametrize(
    ("trusted", "valid"), [(None, True), ({"https://api.satgate.io/"}, True), (set(), False)]
)
def test_the_trusted_list_is_used_as_given(trusted: set[str] | None, valid: bool) -> None:
    keys = signed_receipt_fixture()
    responses.get(JWKS_URL, body=keys, status=200)

    result = verify_evidence_pack(
        EVIDENCE_URL, discover_jwks=True, require_trusted_issuer=True, trusted_issuers=trusted
    )

    assert (result.valid, result.trusted_issuer_valid) == (valid, valid)
