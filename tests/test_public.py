"""Public contract tests for ECDSA verification and low-S normalization."""

from __future__ import annotations

import pytest

from ecdsalow import batch_verify, check_range, normalize_sig, verify

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
MSG = b"pay 100 to 256"
PK = bytes.fromhex(
    "047c2b63a880885280c170cd1c0fb7b9e4864f4ccaa2c6e58d0f623353705af263"
    "3c46af96ec4382568c01597d66b7f137932d71168bfb0b4a5735aac023ec6d03"
)
SIG = bytes.fromhex(
    "3045022100fe9e0d34f467644a68e7f3d23344774cecadba33779f1be6d3c9f4b82a73280c"
    "02205d1178e6f8a54e0dc51a27f20761c384b716ad0f57d8fa551ff9089b7abac07a"
)
SIG_HIGH = bytes.fromhex(
    "3046022100fe9e0d34f467644a68e7f3d23344774cecadba33779f1be6d3c9f4b82a73280c"
    "022100a2ee8718075ab1f33ae5d80df89e3c7b05d04d9e4f3ea42fd3c0c22781a864d7"
)
NONMIN_DER = bytes.fromhex(
    "304602220000fe9e0d34f467644a68e7f3d23344774cecadba33779f1be6d3c9f4b82a73280c"
    "02205d1178e6f8a54e0dc51a27f20761c384b716ad0f57d8fa551ff9089b7abac07a"
)
MSG_K1 = b"pay 100 to K1"
PK_K1 = bytes.fromhex(
    "04a16fa82ba9a3c70f66f13ae4ff5d728f2c96c2d362f8350af866685f3b3684bb"
    "9549ad8e0eec8f21e15ebb369559719eedcd6a22ac64bb1255f586623c8d1db7"
)
SIG_K1 = bytes.fromhex(
    "30440220348700cde8eae776236542416b375de77b2a41aca18961e590a902a6760e683d"
    "022078040d550048181e47fbaac29ec6ad228eb6f6d269c4359f8dd8e91efe2898e9"
)


def test_valid_signature_verifies() -> None:
    assert verify(PK, MSG, SIG, "P-256") is True


def test_high_s_signature_normalizes_to_low_s() -> None:
    assert normalize_sig(SIG_HIGH, N) == SIG


def test_zero_scalar_is_out_of_range() -> None:
    assert check_range(0, 1, N) is False


def test_non_minimal_der_is_rejected() -> None:
    with pytest.raises(ValueError):
        verify(PK, MSG, NONMIN_DER, "P-256")


def test_batch_uses_each_item_curve() -> None:
    items = [
        {"pk": PK, "msg": MSG, "sig": SIG, "curve": "P-256"},
        {"pk": PK_K1, "msg": MSG_K1, "sig": SIG_K1, "curve": "secp256k1"},
    ]
    assert batch_verify(items) == [True, True]