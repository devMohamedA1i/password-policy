# sec-password-policy

Entropy estimator, common-pattern blocker, and Argon2/scrypt parameter validator for password policies.
Written in Python for application security and software supply-chain safety, it runs locally and its test suite is fully testable offline.

## Problem

Length-only rules accept `Password123!` and reject strong passphrases. This policy estimates entropy with sequence/repeat penalties and validates modern KDF parameters.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Check a password on stdin:

```bash
printf "Correct-Horse-Battery-9!" | sec-password-policy check --json --fail-on-issues
```

3. Validate KDF parameters:

```bash
sec-password-policy kdf --algorithm scrypt --n 32768
sec-password-policy kdf --algorithm argon2 --time-cost 3 --memory-kib 65536
```

## Architecture

Entropy uses charset size with penalties for sequences and repeats. Policy distinguishes length, character classes, common passwords, and low entropy. Argon2/scrypt validators encode current minimum parameter guidance; `hash_scrypt` demonstrates stdlib scrypt storage.

## Usage

```python
from sec_password_policy import analyze_password

print(analyze_password("Correct-Horse-Battery-9!").to_dict())
```

CLI commands: `check [--min-entropy N] [--json] [--fail-on-issues]` and `kdf [--algorithm scrypt|argon2] [--n N] [--time-cost N] [--memory-kib N]`.

## License

Apache-2.0. See [LICENSE](LICENSE).
