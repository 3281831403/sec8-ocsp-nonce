"""Public smoke tests for OCSP nonce handling."""

from __future__ import annotations

import pytest

from ocspnonce import (
    NONCE_MAX,
    STATUS_GOOD,
    STATUS_REVOKED,
    STATUS_UNKNOWN,
    decode_nonce,
    decode_response,
    default_policy,
    encode_nonce,
    encode_response,
    new_request,
    open_nonce_session,
)

SEED = bytes(range(16))
NOW = 1_700_000


def policy(now=NOW, max_age=3600, future_skew=60):
    return default_policy(now=now, max_age=max_age, future_skew=future_skew)


def test_nonce_framing_bounds() -> None:
    for size in (1, 16, NONCE_MAX):
        blob = encode_nonce(bytes([size]) * size)
        assert int.from_bytes(blob[:2], "big") == size
        assert decode_nonce(blob) == bytes([size]) * size
    for size in (0, NONCE_MAX + 1):
        with pytest.raises(ValueError):
            encode_nonce(bytes(size))
    with pytest.raises(ValueError):
        decode_nonce(encode_nonce(b"\x01\x02\x03") + b"\x00")
    with pytest.raises(ValueError):
        decode_nonce(b"\x00\x20" + b"\x00" * 31)


def test_response_round_trip_and_single_use() -> None:
    request = new_request(SEED, now=NOW)
    blob = encode_response(request["id"], STATUS_GOOD, NOW - 30, request["nonce"])
    parsed = decode_response(blob)
    assert parsed["status"] == STATUS_GOOD
    assert parsed["nonce"] == request["nonce"]
    store = {}
    first = open_nonce_session(request, blob, store, policy())
    assert first["valid"] is True
    assert first["stage"] == "settle"
    assert first["spent"] is True
    assert request["nonce"] in store
    again = open_nonce_session(request, blob, store, policy())
    assert again["valid"] is False
    assert again["stage"] == "replay"
    assert again["reason"] == "replayed_nonce"
    assert again["spent"] is False


def test_nonce_must_be_echoed_exactly() -> None:
    request = new_request(SEED, now=NOW)
    altered = bytearray(request["nonce"])
    altered[-1] ^= 0xFF
    blob = encode_response(request["id"], STATUS_GOOD, NOW - 10, bytes(altered))
    result = open_nonce_session(request, blob, {}, policy())
    assert result["valid"] is False
    assert result["stage"] == "nonce"
    assert result["reason"] == "nonce_mismatch"
    assert result["spent"] is False


def test_revoked_and_unknown_status_are_refused() -> None:
    request = new_request(SEED, now=NOW)
    store = {}
    revoked = open_nonce_session(
        request, encode_response(request["id"], STATUS_REVOKED, NOW - 5, request["nonce"]), store, policy()
    )
    assert revoked["valid"] is False
    assert revoked["stage"] == "status"
    assert revoked["reason"] == "revoked"
    unknown = open_nonce_session(
        request, encode_response(request["id"], STATUS_UNKNOWN, NOW - 5, request["nonce"]), store, policy()
    )
    assert unknown["valid"] is False
    assert unknown["stage"] == "status"
    assert unknown["reason"] == "unknown_status"
    assert store == {}


def test_freshness_signature_and_framing() -> None:
    request = new_request(SEED, now=NOW)
    stale = encode_response(request["id"], STATUS_GOOD, NOW - 100000, request["nonce"])
    result = open_nonce_session(request, stale, {}, policy())
    assert result["reason"] == "stale_response"
    ahead = encode_response(request["id"], STATUS_GOOD, NOW + 100000, request["nonce"])
    assert open_nonce_session(request, ahead, {}, policy())["reason"] == "future_response"
    good = encode_response(request["id"], STATUS_GOOD, NOW - 10, request["nonce"])
    broken = bytearray(good)
    broken[-1] ^= 0x01
    refused = open_nonce_session(request, bytes(broken), {}, policy())
    assert refused["reason"] == "bad_signature"
    assert refused["stage"] == "signature"
    trailing = open_nonce_session(request, good + b"\x00", {}, policy())
    assert trailing["valid"] is False
    assert trailing["reason"] == "malformed_response"
    assert trailing["stages"] == ["parse"]
    for bad in (good[:-1], good[:12], b""):
        with pytest.raises(ValueError):
            decode_response(bad)