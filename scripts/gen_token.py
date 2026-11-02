#!/usr/bin/env python3
"""Generate a secure, high-entropy bearer token for Saha personal mode.

Guarantees token length is at least 40 characters as required by personal mode.
"""

import secrets
import sys


def generate_personal_token() -> str:
    # 32 random bytes -> 64 hex characters + prefix = 78 chars
    token = f"saha-personal-{secrets.token_hex(32)}"
    assert len(token) >= 40, f"Token length {len(token)} must be at least 40 characters"
    return token


def main() -> int:
    token = generate_personal_token()
    print(token)
    return 0


if __name__ == "__main__":
    sys.exit(main())
