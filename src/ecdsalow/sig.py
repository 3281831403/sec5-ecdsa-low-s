"""ECDSA verification on two prime-order curves with low-S normalization.

Signatures use strict DER encoding.  Any malformed encoding, out-of-range
scalar, invalid public key or unknown curve must fail with a single
``ValueError`` whose text is exactly ``verification failed``; only a
well-formed but non-matching signature returns ``False``.
"""

from __future__ import annotations

import hashlib

_ERROR = "verification failed"

_CURVES = {
    "P-256": {
        "p": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "a": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        "b": 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        "n": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "gx": 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        "gy": 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    },
    "secp256k1": {
        "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        "a": 0x0000000000000000000000000000000000000000000000000000000000000000,
        "b": 0x0000000000000000000000000000000000000000000000000000000000000007,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        "gx": 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        "gy": 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    },
}


def _curve(name):
    params = _CURVES.get(name)
    if params is None:
        raise ValueError(_ERROR)
    return params


def _generator(params):
    return (params["gx"], params["gy"])


def _on_curve(point, params):
    p = params["p"]
    x, y = point
    return (y * y - (x * x * x + params["a"] * x + params["b"])) % p == 0


def _point_add(left, right, params):
    p = params["p"]
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        slope = (3 * x1 * x1 + params["a"]) * pow(2 * y1 % p, -1, p) % p
    else:
        slope = (y2 - y1) * pow((x2 - x1) % p, -1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    y3 = (slope * (x1 - x3) - y1) % p
    return (x3, y3)


def _point_mul(scalar, point, params):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend, params)
        addend = _point_add(addend, addend, params)
        scalar >>= 1
    return result


def _read_int(raw, position):
    """Parse one strict DER INTEGER at ``position``.

    The integer must use the minimal positive encoding: no redundant
    leading zero, no sign bit, no empty body.
    """
    if position + 2 > len(raw):
        raise ValueError(_ERROR)
    if raw[position] != 0x02:
        raise ValueError(_ERROR)
    length = raw[position + 1]
    if length == 0 or length & 0x80:
        raise ValueError(_ERROR)
    end = position + 2 + length
    if end > len(raw):
        raise ValueError(_ERROR)
    body = raw[position + 2:end]
    # The sign bit must never be set.
    if body[0] & 0x80:
        raise ValueError(_ERROR)
    if length >= 2:
        # A leading 0x00 is only a minimal encoding when it is needed
        # to keep the value positive; anything else is redundant.
        if body[0] == 0x00 and not (body[1] & 0x80):
            raise ValueError(_ERROR)
    return int.from_bytes(body, "big"), end


def _parse_der(sig):
    """Parse a strict DER ECDSA signature into ``(r, s)``."""
    if not isinstance(sig, (bytes, bytearray)):
        raise ValueError(_ERROR)
    raw = bytes(sig)
    if len(raw) < 8:
        raise ValueError(_ERROR)
    if raw[0] != 0x30:
        raise ValueError(_ERROR)
    # Strict short-form outer length; it must match the actual body size.
    outer_length = raw[1]
    if outer_length & 0x80 or outer_length != len(raw) - 2:
        raise ValueError(_ERROR)
    r, position = _read_int(raw, 2)
    s, position = _read_int(raw, position)
    if position != len(raw):
        raise ValueError(_ERROR)
    return r, s


def _encode_int(value):
    size = (value.bit_length() + 7) // 8 or 1
    body = value.to_bytes(size, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + bytes([len(body)]) + body


def _encode_der(r, s):
    body = _encode_int(r) + _encode_int(s)
    return b"\x30" + bytes([len(body)]) + body


def _digest_scalar(msg, n):
    """Return e from the leftmost order-sized bytes of the digest.

    The full digest is never reduced modulo n; only the leftmost
    ``ceil(bit_length(n) / 8)`` bytes are read as an integer.
    """
    digest = hashlib.sha512(bytes(msg)).digest()
    size = (n.bit_length() + 7) // 8
    return int.from_bytes(digest[:size], "big")


def _decode_public_key(pk, params):
    if not isinstance(pk, (bytes, bytearray)):
        raise ValueError(_ERROR)
    raw = bytes(pk)
    if len(raw) != 65 or raw[0] != 0x04:
        raise ValueError(_ERROR)
    p = params["p"]
    x = int.from_bytes(raw[1:33], "big")
    y = int.from_bytes(raw[33:], "big")
    if x >= p or y >= p:
        raise ValueError(_ERROR)
    point = (x, y)
    if not _on_curve(point, params):
        raise ValueError(_ERROR)
    return point


def check_range(r, s, n):
    """Return True only when r and s both lie strictly in [1, n-1]."""
    if not isinstance(n, int) or isinstance(n, bool) or n <= 2:
        return False
    if isinstance(r, bool) or isinstance(s, bool):
        return False
    if not isinstance(r, int) or not isinstance(s, int):
        return False
    return 1 <= r <= n - 1 and 1 <= s <= n - 1


def normalize_sig(sig, n):
    """Return the low-S form of a signature as strict DER bytes.

    When ``s > n / 2`` it is replaced by ``n - s``; when ``s`` equals
    ``n / 2`` it is left untouched.  Normalizing an already-low-S
    signature yields identical bytes.
    """
    r, s = _parse_der(sig)
    if not check_range(r, s, n):
        raise ValueError(_ERROR)
    if s > n // 2:
        s = n - s
    return _encode_der(r, s)


def verify(pk, msg, sig, curve):
    """Return True only for a valid signature on the named curve."""
    params = _curve(curve)
    if not isinstance(msg, (bytes, bytearray)):
        raise ValueError(_ERROR)
    point = _decode_public_key(pk, params)
    r, s = _parse_der(sig)
    n = params["n"]
    if not check_range(r, s, n):
        raise ValueError(_ERROR)
    # Verify against the low-S form; s == n/2 stays unchanged.
    if s > n // 2:
        s = n - s
    e = _digest_scalar(msg, n)
    w = pow(s, -1, n)
    u1 = (e * w) % n
    u2 = (r * w) % n
    candidate = _point_add(
        _point_mul(u1, _generator(params), params),
        _point_mul(u2, point, params),
        params,
    )
    if candidate is None:
        return False
    return candidate[0] % n == r


def batch_verify(items):
    """Verify independent signatures; malformed or duplicate items yield False.

    Each item supplies its own curve, public key and message.  An
    exception while processing one item only makes that item False.
    Within one batch the same ``(curve, r, s)`` passes at most once;
    every later occurrence is False.
    """
    results = []
    seen = set()
    for item in items:
        try:
            curve = item["curve"]
            sig = item["sig"]
            r, s = _parse_der(sig)
            key = (curve, r, s)
            if key in seen:
                results.append(False)
                continue
            ok = bool(verify(item["pk"], item["msg"], sig, curve))
            results.append(ok)
            # Only a signature that actually passes claims the key, so a
            # failed item cannot block a later, legitimate submission.
            if ok:
                seen.add(key)
        except Exception:
            results.append(False)
    return results
