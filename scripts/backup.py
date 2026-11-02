#!/usr/bin/env python3
"""Consistent, encrypted backup script for Saha Personal Mode (C7).

Performs:
1. Consistent SQLite snapshot using the sqlite3 backup API.
2. Archives the snapshot, vault directory, and workspace directory.
3. Encrypts the archive using authenticated symmetric encryption (Fernet / SAHA_SECRET_KEY).
4. Saves timestamped backup file and enforces retention limit (deleting older backups).
"""

import argparse
import io
import os
import sqlite3
import sys
import tempfile
import time
import zipfile
from typing import Optional
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.secrets_store import get_cipher


def create_backup(
    db_path: Optional[str] = None,
    vault_dir: Optional[str] = None,
    workspace_dir: Optional[str] = None,
    out_dir: Optional[str] = None,
    retention: int = 5,
    secret_key: Optional[str] = None,
) -> Path:
    # 1. Resolve cipher and secret key
    cipher = get_cipher(secret_key)

    # 2. Resolve paths
    db_file = Path(db_path or os.getenv("SAHA_DB_PATH", str(PROJECT_ROOT / "saha.db"))).resolve()
    v_dir = Path(vault_dir or os.getenv("SAHA_VAULT_ROOT", str(PROJECT_ROOT / "vault"))).resolve()
    w_dir = Path(workspace_dir or os.getenv("SAHA_WORKSPACE_ROOT", str(PROJECT_ROOT / "workspace"))).resolve()
    backups_dir = Path(out_dir or os.getenv("SAHA_BACKUPS_ROOT", str(PROJECT_ROOT / "backups"))).resolve()
    backups_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="saha_backup_") as tmp_str:
        tmp_path = Path(tmp_str)
        temp_db_path = tmp_path / "saha.db"

        # 3. Consistent SQLite backup using sqlite3 backup API
        if db_file.exists():
            src_conn = sqlite3.connect(str(db_file))
            dest_conn = sqlite3.connect(str(temp_db_path))
            src_conn.backup(dest_conn)
            dest_conn.close()
            src_conn.close()
        else:
            # Initialize an empty db if not yet created
            sqlite3.connect(str(temp_db_path)).close()

        # 4. Pack into zip archive in memory
        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            # Add database
            if temp_db_path.exists():
                zf.write(temp_db_path, arcname="saha.db")

            # Add vault directory
            if v_dir.exists():
                for p in v_dir.rglob("*"):
                    if p.is_file():
                        rel = p.relative_to(v_dir)
                        zf.write(p, arcname=f"vault/{rel.as_posix()}")

            # Add workspace directory
            if w_dir.exists():
                for p in w_dir.rglob("*"):
                    if p.is_file():
                        rel = p.relative_to(w_dir)
                        zf.write(p, arcname=f"workspace/{rel.as_posix()}")

        archive_bytes = zip_buffer.getvalue()

        # 5. Encrypt with authenticated cipher
        encrypted_bytes = cipher.encrypt(archive_bytes)

        # 6. Save timestamped backup
        timestamp_str = time.strftime("%Y%m%d_%H%M%S")
        backup_file = backups_dir / f"saha_backup_{timestamp_str}.enc"
        backup_file.write_bytes(encrypted_bytes)

        # 7. Apply retention (keep newest N copies)
        existing_backups = sorted(
            backups_dir.glob("saha_backup_*.enc"),
            key=lambda f: f.stat().st_mtime,
            reverse=True,
        )
        if len(existing_backups) > retention:
            for old_backup in existing_backups[retention:]:
                try:
                    old_backup.unlink()
                except Exception:
                    pass

        return backup_file


def main() -> int:
    parser = argparse.ArgumentParser(description="Create consistent encrypted Saha backup")
    parser.add_argument("--db", help="Path to sqlite db")
    parser.add_argument("--vault", help="Path to vault directory")
    parser.add_argument("--workspace", help="Path to workspace directory")
    parser.add_argument("--out-dir", help="Output directory for backups")
    parser.add_argument("--retention", type=int, default=5, help="Number of backups to retain")
    args = parser.parse_args()

    try:
        dest = create_backup(
            db_path=args.db,
            vault_dir=args.vault,
            workspace_dir=args.workspace,
            out_dir=args.out_dir,
            retention=args.retention,
        )
        print(f"Backup created successfully: {dest}")
        return 0
    except Exception as e:
        print(f"Backup failed: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    from typing import Optional
    sys.exit(main())
