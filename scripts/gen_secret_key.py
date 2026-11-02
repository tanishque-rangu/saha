#!/usr/bin/env python3
"""Generate a cryptographically secure Fernet key for SAHA_SECRET_KEY.

Fernet keys are 32 random bytes, urlsafe base64-encoded (44 characters).
This key is required by Saha personal mode for encrypting connector credentials
and system backups.

CRITICAL SECURITY NOTICE:
Store this key securely (e.g. in your secret manager or environment).
If you lose SAHA_SECRET_KEY, all encrypted credentials and backups will be
permanently unrecoverable.
"""

import sys
from cryptography.fernet import Fernet


def generate_fernet_key() -> str:
    """Generate a valid, urlsafe base64-encoded 32-byte Fernet key."""
    return Fernet.generate_key().decode("utf-8")


def main() -> int:
    key = generate_fernet_key()
    print(key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
