"""Password entropy estimation and KDF parameter validation."""

from __future__ import annotations

import hashlib
import math
import os
import re
from dataclasses import dataclass

COMMON = {
    "password",
    "password123",
    "123456",
    "12345678",
    "qwerty",
    "letmein",
    "admin",
    "welcome",
    "changeme",
    "iloveyou",
}
SEQUENCES = [
    "abc",
    "bcd",
    "cde",
    "def",
    "efg",
    "fgh",
    "ghi",
    "hij",
    "ijk",
    "jkl",
    "klm",
    "lmn",
    "mno",
    "nop",
    "opq",
    "pqr",
    "qrs",
    "rst",
    "stu",
    "tuv",
    "uvw",
    "vwx",
    "wxy",
    "xyz",
    "123",
    "234",
    "345",
    "456",
    "567",
    "678",
    "789",
]


@dataclass(frozen=True, slots=True)
class PasswordReport:
    entropy_bits: float
    score: int
    issues: tuple[str, ...]

    @property
    def ok(self):
        return not self.issues

    def to_dict(self):
        return {
            "entropy_bits": round(self.entropy_bits, 2),
            "score": self.score,
            "ok": self.ok,
            "issues": list(self.issues),
        }


def _charset_size(password):
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"\d", password):
        size += 10
    if re.search(r"[^A-Za-z0-9]", password):
        size += 33
    return size


def estimate_entropy(password):
    if not password:
        return 0.0
    size = _charset_size(password)
    entropy = len(password) * math.log2(size) if size else 0.0
    lowered = password.lower()
    if any(seq in lowered for seq in SEQUENCES):
        entropy *= 0.6
    if re.search(r"(.)\1\1", password):
        entropy *= 0.8
    return max(0.0, entropy)


def analyze_password(password, min_entropy=50.0):
    issues = []
    if len(password) < 12:
        issues.append("too_short")
    if password.strip().lower() in COMMON:
        issues.append("common_password")
    if _charset_size(password) < 62:
        issues.append("missing_character_classes")
    if any(seq in password.lower() for seq in SEQUENCES):
        issues.append("keyboard_or_numeric_sequence")
    if re.search(r"(.)\1\1", password):
        issues.append("repeated_characters")
    entropy = estimate_entropy(password)
    if entropy < min_entropy:
        issues.append("low_entropy")
    score = (
        0
        if entropy < 28
        else 1
        if entropy < 50
        else 2
        if entropy < 75
        else 3
        if entropy < 100
        else 4
    )
    return PasswordReport(round(entropy, 2), score, tuple(issues))


def validate_scrypt_params(n=32768, r=8, p=1, maxmem=0):
    issues = []
    if isinstance(n, bool) or n < 32768 or (n & (n - 1)) != 0:
        issues.append("scrypt_n_too_low_or_not_power_of_two")
    if isinstance(r, bool) or r < 8:
        issues.append("scrypt_r_too_low")
    if isinstance(p, bool) or p < 1:
        issues.append("scrypt_p_too_low")
    return issues


def validate_argon2_params(time_cost=3, memory_kib=65536, parallelism=4):
    issues = []
    if isinstance(time_cost, bool) or time_cost < 3:
        issues.append("argon2_time_cost_too_low")
    if isinstance(memory_kib, bool) or memory_kib < 47104:
        issues.append("argon2_memory_too_low")
    if isinstance(parallelism, bool) or parallelism < 1:
        issues.append("argon2_parallelism_too_low")
    return issues


def hash_scrypt(password, salt=None, n=32768, r=8, p=1):
    if salt is None:
        salt = os.urandom(16)
    elif len(salt) == 0:
        raise ValueError("salt must not be empty")
    maxmem = max(64 * 1024 * 1024, 256 * r * n)
    derived = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=32)
    return {
        "algorithm": "scrypt",
        "n": n,
        "r": r,
        "p": p,
        "salt": salt.hex(),
        "hash": derived.hex(),
    }
