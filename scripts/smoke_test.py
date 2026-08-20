"""Manual end-to-end smoke test against the real Anthropic API.

Not part of the automated test suite. Run explicitly:
    ANTHROPIC_API_KEY=... python scripts/smoke_test.py
"""
import sys

from detectgen import cli


def main() -> int:
    return cli.main([
        "generate",
        "--scenario",
        "An attacker is attempting to brute-force SSH logins against a jump host "
        "from a single external IP address.",
        "--output-dir",
        "usecases",
    ])


if __name__ == "__main__":
    sys.exit(main())
