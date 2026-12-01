"""OCSP nonce extension handling across a request and its response.

A nonce travels as a two byte length followed by the nonce bytes; it must be
between one and thirty two bytes long and the declared length must match the
bytes present.  A response carries the certificate status, the thisUpdate
timestamp, the echoed nonce and a signature over the request id, the status,
the timestamp and the nonce.  Accepting a response walks parse, nonce, replay,
status, freshness, signature and settle; a nonce may be spent exactly once, and
a response that is refused must not spend it.
"""

from __future__ import annotations

import hashlib
import hmac

STATUS_GOOD = 0
STATUS_REVOKED = 1
STATUS_UNKNOWN = 2
NONCE_MIN = 1
NONCE_MAX = 32
SIG_LEN = 32
ERROR = "invalid ocsp nonce"


def _xof(label, data, size):
    return hashlib.shake_128(label + b"|" + data).digest(size)


def _h(data):
    return hashlib.sha3_256(data).digest()


def default_policy(now=0, max_age=3600, future_skew=60):
    return {"now": int(now), "max_age": int(max_age), "future_skew": int(future_skew)}


def encode_nonce(nonce):
    """Wrap a nonce in its two byte length prefix."""
    data = bytes(nonce)
    if not NONCE_MIN <= len(data) <= NONCE_MAX:
        raise ValueError(ERROR)
    return len(data).to_bytes(2, "big") + data


def decode_nonce(blob):
    """Read a wrapped nonce, refusing a length that does not match."""
    data = bytes(blob)
    if len(data) < 2:
        raise ValueError(ERROR)
    declared = int.from_bytes(data[:2], "big")
    if len(data) != 2 + declared:
        raise ValueError(ERROR)
    if not NONCE_MIN <= declared <= NONCE_MAX:
        raise ValueError(ERROR)
    return data[2:]


def new_request(seed, now=0):
    """Build a request with a deterministic nonce for a fixed local vector."""
    raw = bytes(seed)
    if len(raw) != 16:
        raise ValueError(ERROR)
    nonce = _xof(b"ocsp-nonce", raw + int(now).to_bytes(8, "big"), 16)
    return {
        "id": raw,
        "nonce": nonce,
        "created": int(now),
        "blob": encode_nonce(nonce),
    }


def response_signature(request_id, status, this_update, nonce):
    return _xof(
        b"ocsp-sig",
        bytes(request_id)
        + bytes([int(status) & 0xFF])
        + int(this_update).to_bytes(8, "big")
        + bytes(nonce),
        SIG_LEN,
    )


def encode_response(request_id, status, this_update, nonce, blob_nonce=None):
    """Assemble a response, signing the fields it carries."""
    body = bytes(nonce) if blob_nonce is None else bytes(blob_nonce)
    signature = response_signature(request_id, status, this_update, body)
    return (
        bytes([int(status) & 0xFF])
        + int(this_update).to_bytes(8, "big")
        + len(body).to_bytes(2, "big")
        + body
        + signature
    )


def decode_response(blob):
    """Split a response into status, timestamp, nonce and signature."""
    data = bytes(blob)
    if len(data) < 1 + 8 + 2 + SIG_LEN:
        raise ValueError(ERROR)
    status = data[0]
    this_update = int.from_bytes(data[1:9], "big")
    nonce_len = int.from_bytes(data[9:11], "big")
    if not NONCE_MIN <= nonce_len <= NONCE_MAX:
        raise ValueError(ERROR)
    if len(data) != 11 + nonce_len + SIG_LEN:
        raise ValueError(ERROR)
    nonce = data[11 : 11 + nonce_len]
    signature = data[11 + nonce_len :]
    return {
        "status": status,
        "this_update": this_update,
        "nonce": nonce,
        "signature": signature,
    }


def open_nonce_session(request, blob, store, policy=None):
    """Check a response against its request, spending the nonce only on success."""
    policy = default_policy() if policy is None else policy
    stages = ["parse", "nonce", "replay", "status", "freshness", "signature", "settle"]
    result = {
        "valid": False,
        "stage": "parse",
        "reason": "",
        "status": None,
        "this_update": None,
        "spent": False,
        "stages": ["parse"],
    }
    try:
        request_id = bytes(request["id"])
        nonce = bytes(request["nonce"])
    except (KeyError, TypeError):
        result["reason"] = "malformed_request"
        return result
    if len(request_id) != 16:
        result["reason"] = "malformed_request"
        return result
    try:
        response = decode_response(blob)
    except ValueError:
        result["reason"] = "malformed_response"
        return result
    result["status"] = response["status"]
    result["this_update"] = response["this_update"]
    result["stage"] = "nonce"
    if response["nonce"] != nonce:
        result["reason"] = "nonce_mismatch"
        result["stages"] = stages[:2]
        return result
    result["stage"] = "replay"
    if nonce in store:
        result["reason"] = "replayed_nonce"
        result["stages"] = stages[:3]
        return result
    result["stage"] = "status"
    if response["status"] == STATUS_REVOKED:
        result["reason"] = "revoked"
        result["stages"] = stages[:4]
        return result
    if response["status"] != STATUS_GOOD:
        result["reason"] = "unknown_status"
        result["stages"] = stages[:4]
        return result
    result["stage"] = "freshness"
    now = int(policy["now"])
    if response["this_update"] < now - int(policy["max_age"]):
        result["reason"] = "stale_response"
        result["stages"] = stages[:5]
        return result
    if response["this_update"] > now + int(policy["future_skew"]):
        result["reason"] = "future_response"
        result["stages"] = stages[:5]
        return result
    result["stage"] = "signature"
    expected = response_signature(
        request_id, response["status"], response["this_update"], response["nonce"]
    )
    if not hmac.compare_digest(expected, response["signature"]):
        result["reason"] = "bad_signature"
        result["stages"] = stages[:6]
        return result
    store[nonce] = now
    result["valid"] = True
    result["stage"] = "settle"
    result["spent"] = True
    result["stages"] = stages
    return result