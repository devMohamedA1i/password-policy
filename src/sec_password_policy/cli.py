"""CLI for sec-password-policy."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import analyze_password, validate_argon2_params, validate_scrypt_params


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-password-policy", description="Check password entropy and KDF parameters."
    )
    sub = p.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="analyze a password from stdin")
    check.add_argument("--min-entropy", type=float, default=50.0)
    check.add_argument("--json", action="store_true")
    check.add_argument("--fail-on-issues", action="store_true")
    kdf = sub.add_parser("kdf", help="validate scrypt/argon2 parameters")
    kdf.add_argument("--algorithm", choices=["scrypt", "argon2"], default="scrypt")
    kdf.add_argument("--n", type=int, default=32768)
    kdf.add_argument("--time-cost", type=int, default=3)
    kdf.add_argument("--memory-kib", type=int, default=65536)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "kdf":
            issues = (
                validate_scrypt_params(n=args.n)
                if args.algorithm == "scrypt"
                else validate_argon2_params(time_cost=args.time_cost, memory_kib=args.memory_kib)
            )
            print(json.dumps({"algorithm": args.algorithm, "issues": issues, "ok": not issues}))
            return 1 if issues else 0
        password = sys.stdin.read().rstrip("\n")
        report = analyze_password(password, min_entropy=args.min_entropy)
        print(
            json.dumps(report.to_dict(), indent=2)
            if args.json
            else f"entropy={report.entropy_bits} score={report.score} issues={list(report.issues)}"
        )
        return 1 if args.fail_on_issues and not report.ok else 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
