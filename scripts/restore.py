#!/usr/bin/env python3
"""Encrypted restore and verification script for Saha Personal Mode (C7).

Performs:
1. Decrypts backup archive using authenticated symmetric cipher (SAHA_SECRET_KEY).
2. Restores database, vault, and workspace to target directory.
3. Runs full SQLite integrity check (PRAGMA integrity_check) on restored database.
"""

import argparse
import io
import os
import sqlite3
import sys
import zipfile
from pathlib import Path
from typing import Optional

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.secrets_store import get_cipher


def restore_backup(
    backup_file: str,
    target_dir: str,
    secret_key: Optional[str] = None,
) -> Path:
    b_path = Path(backup_file).resolve()
    if not b_path.exists():
        raise FileNotFoundError(f"Backup file not found: {b_path}")

    dest_dir = Path(target_dir).resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)

    # 1. Decrypt
    cipher = get_cipher(secret_key)
    encrypted_bytes = b_path.read_bytes()
    decrypted_bytes = cipher.decrypt(encrypted_bytes)

    # 2. Extract zip archive
    zip_buffer = io.BytesIO(decrypted_bytes)
    with zipfile.ZipFile(zip_buffer, "r") as zf:
        zf.extractall(dest_dir)

    # 3. Verify SQLite integrity
    restored_db = dest_dir / "saha.db"
    if not restored_db.exists():
        raise FileNotFoundError(f"Database saha.db not found in restored archive: {dest_dir}")

    conn = sqlite3.connect(str(restored_db))
    cur = conn.cursor()
    cur.execute("PRAGMA integrity_check;")
    rows = cur.fetchall()
    conn.close()

    if not rows or rows[0][0].lower() != "ok":
        raise RuntimeError(f"Database integrity check failed on {restored_db}: {rows}")

    return dest_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="Restore and verify encrypted Saha backup")
    parser.add_argument("backup_file", help="Path to .enc backup file")
    parser.add_argument("--target-dir", required=True, help="Directory to restore contents into")
    args = parser.parse_args()

    try:
        out = restore_backup(args.backup_file, args.target_dir)
        print(f"Restore successful. Integrity check: OK. Restored to {out}")
        return 0
    except Exception as e:
        print(f"Restore failed: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
