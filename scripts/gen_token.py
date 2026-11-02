#!/usr/bin/env python3
"""Generate a secure, high-entropy bearer token for Saha personal mode.

Guarantees token length is at least 40 characters as required by personal mode.
Supports --print-hash to display the token and its SHA-256 hash for SAHA_PERSONAL_TOKEN_HASH.
"""

import argparse
import hashlib
import secrets
import sys


def generate_personal_token() -> str:
    # 32 random bytes -> 64 hex characters + prefix = 78 chars
    token = f"saha-personal-{secrets.token_hex(32)}"
    assert len(token) >= 40, f"Token length {len(token)} must be at least 40 characters"
    return token


def hash_token(token: str) -> str:
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a secure personal owner token.")
    parser.add_argument(
        "--print-hash",
        action="store_true",
        help="Print both the bearer token and its SHA-256 hash for SAHA_PERSONAL_TOKEN_HASH.",
    )
    args = parser.parse_args()

    token = generate_personal_token()
    token_hash = hash_token(token)

    if args.print_hash:
        print(f"Token: {token}")
        print(f"SAHA_PERSONAL_TOKEN_HASH: {token_hash}")
    else:
        print(token)
    return 0


if __name__ == "__main__":
    sys.exit(main())
