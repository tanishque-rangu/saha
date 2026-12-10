"""Encrypted Credential Store for Saha Personal Mode.

Encrypts connector credentials at rest with authenticated symmetric encryption (Fernet / AES-HMAC).
Key is strictly validated as a valid 32-byte urlsafe base64-encoded Fernet key from SAHA_SECRET_KEY.
Refuses to start in personal mode without a valid SAHA_SECRET_KEY.

KEY STORAGE & BACKUP NOTICE:
- Store SAHA_SECRET_KEY in a dedicated secure secret store or encrypted environment.
- CRITICAL: If you lose SAHA_SECRET_KEY, all encrypted credentials and encrypted database/vault
  backups will be permanently lost and unrecoverable.

Guarantees:
- Credentials are decrypted ONLY inside the tool executor immediately prior to dispatch.
- Credentials are NEVER returned by API endpoints.
- Credentials are NEVER logged, never in prompts, and never stored in args_json / result_json.
"""

import base64
import json
import os
import time
from typing import Any, Dict, List, Optional

from cryptography.fernet import Fernet

from backend.db import get_db, init_db


def is_personal_mode() -> bool:
    """Return True if Saha is running in personal mode."""
    return os.getenv("SAHA_MODE", "").strip().lower() == "personal"


def validate_fernet_key(key: Optional[str]) -> bytes:
    """Validate that key is a genuine 32-byte urlsafe base64-encoded Fernet key.
    
    Refuses short, weak, or non-base64 keys. Bare SHA-256 derivation is explicitly disallowed.
    """
    if not key or not key.strip():
        if is_personal_mode():
            raise RuntimeError(
                "SAHA_SECRET_KEY is required in personal mode to initialize the encrypted secrets store."
            )
        raise ValueError("SAHA_SECRET_KEY is required to perform secret store encryption/decryption.")

    raw_key = key.strip().encode("utf-8")
    try:
        decoded = base64.urlsafe_b64decode(raw_key)
        if len(decoded) != 32:
            raise ValueError(
                f"SAHA_SECRET_KEY must decode to exactly 32 bytes (got {len(decoded)} bytes). Weak or raw strings are rejected."
            )
        # Verify Fernet constructor accepts the key
        Fernet(raw_key)
        return raw_key
    except Exception as e:
        raise ValueError(
            f"SAHA_SECRET_KEY is not a valid Fernet key: {e}. Generate a valid key using 'python scripts/gen_secret_key.py'."
        ) from e


def get_cipher(secret_key: Optional[str] = None) -> Fernet:
    """Instantiate authenticated Fernet cipher using validated SAHA_SECRET_KEY."""
    key = secret_key or os.getenv("SAHA_SECRET_KEY")
    key_bytes = validate_fernet_key(key)
    return Fernet(key_bytes)


def store_connector_credentials(
    owner_id: str,
    connector_id: str,
    credentials: Dict[str, Any],
    secret_key: Optional[str] = None,
    db_path: Optional[str] = None,
) -> None:
    """Encrypt credentials and persist in connector_credentials table."""
    init_db(db_path)
    cipher = get_cipher(secret_key)
    payload_json = json.dumps(credentials)
    encrypted_blob = cipher.encrypt(payload_json.encode("utf-8"))
    now = time.time()

    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO connector_credentials (owner_id, connector_id, encrypted_data, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(owner_id, connector_id) DO UPDATE SET
                encrypted_data = excluded.encrypted_data,
                updated_at = excluded.updated_at
            """,
            (owner_id, connector_id, encrypted_blob, now, now),
        )


def get_connector_credentials(
    owner_id: str,
    connector_id: str,
    secret_key: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Retrieve and decrypt credentials for a specific connector."""
    init_db(db_path)
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT encrypted_data FROM connector_credentials
            WHERE owner_id = ? AND connector_id = ?
            """,
            (owner_id, connector_id),
        ).fetchone()

        if not row or not row["encrypted_data"]:
            return None

        cipher = get_cipher(secret_key)
        decrypted_bytes = cipher.decrypt(row["encrypted_data"])
        return json.loads(decrypted_bytes.decode("utf-8"))


def rotate_connector_credentials(
    owner_id: str,
    connector_id: str,
    new_credentials: Dict[str, Any],
    secret_key: Optional[str] = None,
    db_path: Optional[str] = None,
) -> None:
    """Rotate credentials for an existing connector."""
    store_connector_credentials(
        owner_id=owner_id,
        connector_id=connector_id,
        credentials=new_credentials,
        secret_key=secret_key,
        db_path=db_path,
    )


def revoke_connector_credentials(
    owner_id: str,
    connector_id: str,
    db_path: Optional[str] = None,
) -> bool:
    """Revoke and permanently delete credentials for a connector."""
    init_db(db_path)
    with get_db(db_path) as conn:
        cur = conn.execute(
            """
            DELETE FROM connector_credentials
            WHERE owner_id = ? AND connector_id = ?
            """,
            (owner_id, connector_id),
        )
        return cur.rowcount > 0


def is_connector_configured(
    owner_id: str,
    connector_id: str,
    db_path: Optional[str] = None,
) -> bool:
    """Check if credentials exist for a connector without decrypting them."""
    init_db(db_path)
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT 1 FROM connector_credentials
            WHERE owner_id = ? AND connector_id = ?
            """,
            (owner_id, connector_id),
        ).fetchone()
        return bool(row)


def get_configured_connectors(
    owner_id: str,
    db_path: Optional[str] = None,
) -> List[str]:
    """Return list of connector IDs configured for an owner."""
    init_db(db_path)
    with get_db(db_path) as conn:
        rows = conn.execute(
            """
            SELECT connector_id FROM connector_credentials
            WHERE owner_id = ?
            """,
            (owner_id,),
        ).fetchall()
        return [r["connector_id"] for r in rows]
