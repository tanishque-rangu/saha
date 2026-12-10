#!/usr/bin/env python3
"""Re-encrypt stored connector credentials when rotating SAHA_SECRET_KEY.

Decrypts credentials encrypted under an old Fernet key and re-encrypts
them under a newly generated Fernet key in an atomic database transaction.
"""

import argparse
import os
import sys
from typing import Optional

from cryptography.fernet import Fernet

from backend.db import get_db, init_db
from backend.secrets_store import validate_fernet_key


def reencrypt_connector_credentials(
    old_key: str,
    new_key: str,
    db_path: Optional[str] = None,
) -> int:
    """Re-encrypt all records in connector_credentials table."""
    old_key_bytes = validate_fernet_key(old_key)
    new_key_bytes = validate_fernet_key(new_key)

    old_cipher = Fernet(old_key_bytes)
    new_cipher = Fernet(new_key_bytes)

    init_db(db_path)
    count = 0

    with get_db(db_path) as conn:
        rows = conn.execute("SELECT owner_id, connector_id, encrypted_data FROM connector_credentials").fetchall()
        for row in rows:
            owner_id = row["owner_id"]
            connector_id = row["connector_id"]
            enc_data = row["encrypted_data"]

            # Decrypt with old key
            decrypted_plaintext = old_cipher.decrypt(enc_data)

            # Re-encrypt with new key
            new_enc_data = new_cipher.encrypt(decrypted_plaintext)

            conn.execute(
                """
                UPDATE connector_credentials
                SET encrypted_data = ?
                WHERE owner_id = ? AND connector_id = ?
                """,
                (new_enc_data, owner_id, connector_id),
            )
            count += 1

    return count


def main() -> int:
    parser = argparse.ArgumentParser(description="Re-encrypt stored credentials with a new Fernet key.")
    parser.add_argument("--old-key", default=os.getenv("OLD_SAHA_SECRET_KEY"), help="Current/old SAHA_SECRET_KEY")
    parser.add_argument("--new-key", default=os.getenv("NEW_SAHA_SECRET_KEY"), help="New SAHA_SECRET_KEY")
    parser.add_argument("--db-path", default=os.getenv("SAHA_DB_PATH"), help="Path to SQLite database")

    args = parser.parse_args()

    if not args.old_key or not args.new_key:
        print("Error: Both --old-key (or OLD_SAHA_SECRET_KEY) and --new-key (or NEW_SAHA_SECRET_KEY) are required.", file=sys.stderr)
        return 1

    try:
        updated = reencrypt_connector_credentials(args.old_key, args.new_key, db_path=args.db_path)
        print(f"Successfully re-encrypted {updated} connector credential record(s).")
        return 0
    except Exception as e:
        print(f"Error re-encrypting credentials: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
