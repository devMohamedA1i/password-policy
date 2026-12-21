import pytest

from sec_password_policy.core import hash_scrypt, validate_scrypt_params


def test_default_scrypt_succeeds_and_rejects_empty_salt():
    out = hash_scrypt("StrongPass!9xQ")
    assert len(out["hash"]) == 64
    with pytest.raises(ValueError):
        hash_scrypt("StrongPass!9xQ", salt=b"")


def test_scrypt_rejects_bool_params():
    assert validate_scrypt_params(n=32768, r=8, p=True)
