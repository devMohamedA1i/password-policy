from sec_password_policy import (
    analyze_password,
    hash_scrypt,
    validate_argon2_params,
    validate_scrypt_params,
)
from sec_password_policy.cli import main


def test_weak_passwords():
    report = analyze_password("password")
    assert not report.ok
    assert "common_password" in report.issues
    assert analyze_password("abc12345").issues


def test_strong_password():
    report = analyze_password("Correct-Horse-Battery-9!")
    assert report.ok, report.issues
    assert report.score >= 3


def test_kdf_params():
    assert validate_scrypt_params() == []
    assert validate_scrypt_params(n=1024)
    assert validate_argon2_params() == []
    assert validate_argon2_params(memory_kib=1024)


def test_hash_scrypt():
    result = hash_scrypt("hunter2", salt=b"0123456789abcdef", n=1024, r=8, p=1)
    assert result["algorithm"] == "scrypt"
    assert len(result["hash"]) == 64


def test_cli(monkeypatch, capsys):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO("Correct-Horse-Battery-9!\n"))
    assert main(["check", "--json"]) == 0
    assert '"score"' in capsys.readouterr().out
