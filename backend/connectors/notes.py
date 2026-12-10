import json
"""Notes Vault Connector for Saha Personal Mode.

Backed by files in the owner's local vault directory.
Provides:
- read_note (read)
- search_notes (read)
- create_note (write_approve; probe: file exists with exact hash)
- append_note (write_approve; probe: appended text present)
- delete_note (write_approve plus explicit confirmation text in args; probe: file absent)
"""

import hashlib
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from backend.connectors.base import BaseConnector, ConnectorTool

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def get_owner_vault_dir(owner_id: str) -> Path:
    """Resolve and ensure the owner's vault directory securely."""
    base_vault = Path(os.getenv("SAHA_VAULT_ROOT", str(PROJECT_ROOT / "vault")))
    safe_owner = re.sub(r"[^A-Za-z0-9_-]", "_", owner_id or "default")
    vault_dir = (base_vault / safe_owner).resolve()
    vault_dir.mkdir(parents=True, exist_ok=True)
    return vault_dir


def sanitize_filename(title: str) -> str:
    """Sanitize note title into a safe local markdown filename."""
    clean = re.sub(r"[^A-Za-z0-9._ -]", "_", title.strip())
    if not clean.endswith(".md"):
        clean += ".md"
    return clean


# 1. read_note
class ReadNoteArgs(BaseModel):
    title: str = Field(..., description="Title of the note to read")


def execute_read_note(args: ReadNoteArgs, credentials: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    creds = credentials or {}
    owner_id = creds.get("owner_id", "default")
    vault = get_owner_vault_dir(owner_id)
    filename = sanitize_filename(args.title)
    filepath = vault / filename

    if not filepath.exists() or not filepath.is_file():
        raise FileNotFoundError(f"Note '{args.title}' not found in vault.")

    content = filepath.read_text(encoding="utf-8")
    content_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()

    # Check taint provenance (H12): reading a tainted note taints the task
    is_tainted_source = False
    meta_file = filepath.with_suffix(filepath.suffix + ".meta.json")
    if meta_file.exists():
        try:
            mdata = json.loads(meta_file.read_text(encoding="utf-8"))
            if mdata.get("tainted_source"):
                is_tainted_source = True
        except Exception:
            pass

    if is_tainted_source and creds.get("task_id"):
        from backend.db import mark_task_tainted
        mark_task_tainted(
            creds["task_id"],
            reason=f"Read note '{args.title}' originating from tainted source",
            db_path=creds.get("db_path"),
        )

    return {
        "title": args.title,
        "content": content,
        "sha256": content_sha,
        "owner_id": owner_id,
        "path": str(filepath),
        "tainted_source": is_tainted_source,
    }


def preview_read_note(args: ReadNoteArgs) -> str:
    return f"Read note '{args.title}' from owner vault"


def probe_read_note(args: ReadNoteArgs, result: Any) -> Tuple[bool, str]:
    path_str = (result or {}).get("path")
    if not path_str:
        return False, "Missing path in read_note result"
    p = Path(path_str)
    if p.exists() and p.is_file():
        return True, f"Note file '{p.name}' verified existing and readable on disk"
    return False, f"Note file '{path_str}' does not exist on disk"


# 2. search_notes
class SearchNotesArgs(BaseModel):
    query: str = Field(..., description="Query string to search across notes in vault")


def execute_search_notes(args: SearchNotesArgs, credentials: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    owner_id = (credentials or {}).get("owner_id", "default")
    vault = get_owner_vault_dir(owner_id)
    matches: List[Dict[str, Any]] = []
    q_lower = args.query.lower().strip()

    for note_file in vault.glob("*.md"):
        try:
            text = note_file.read_text(encoding="utf-8", errors="ignore")
            if q_lower in text.lower() or q_lower in note_file.stem.lower():
                matches.append({
                    "title": note_file.stem,
                    "filename": note_file.name,
                    "preview": text[:150].strip(),
                })
        except Exception:
            continue

    return {
        "query": args.query,
        "matches": matches,
        "count": len(matches),
        "owner_id": owner_id,
        "vault_path": str(vault),
    }


def preview_search_notes(args: SearchNotesArgs) -> str:
    return f"Search owner vault notes for query '{args.query}'"


def probe_search_notes(args: SearchNotesArgs, result: Any) -> Tuple[bool, str]:
    vault_str = (result or {}).get("vault_path")
    if not vault_str:
        return False, "Missing vault_path in search_notes result"
    v = Path(vault_str)
    if v.exists() and v.is_dir():
        return True, f"Vault directory verified accessible: {len(result.get('matches', []))} matching note(s)"
    return False, f"Vault directory '{vault_str}' not accessible on disk"


# 3. create_note
class CreateNoteArgs(BaseModel):
    title: str = Field(..., description="Title of the note to create")
    content: str = Field(..., description="Full text content of the note")


def execute_create_note(args: CreateNoteArgs, credentials: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    creds = credentials or {}
    owner_id = creds.get("owner_id", "default")
    vault = get_owner_vault_dir(owner_id)
    filename = sanitize_filename(args.title)
    filepath = vault / filename

    content_bytes = args.content.encode("utf-8")
    expected_sha = hashlib.sha256(content_bytes).hexdigest()
    filepath.write_bytes(content_bytes)

    # Taint provenance (H12): notes created by tainted tasks carry a tainted_source flag
    task_id = creds.get("task_id")
    is_tainted = creds.get("is_tainted", False)
    if not is_tainted and task_id:
        from backend.db import is_task_tainted
        is_tainted = is_task_tainted(task_id, db_path=creds.get("db_path"))

    if is_tainted:
        meta_file = filepath.with_suffix(filepath.suffix + ".meta.json")
        meta_file.write_text(
            json.dumps({"tainted_source": True, "created_by_task": task_id}),
            encoding="utf-8",
        )

    return {
        "title": args.title,
        "path": str(filepath),
        "bytes_written": len(content_bytes),
        "sha256": expected_sha,
        "owner_id": owner_id,
        "tainted_source": bool(is_tainted),
    }


def preview_create_note(args: CreateNoteArgs) -> str:
    return f"Create note '{args.title}' ({len(args.content)} characters) in vault"


def probe_create_note(args: CreateNoteArgs, result: Any) -> Tuple[bool, str]:
    path_str = (result or {}).get("path")
    expected_sha = (result or {}).get("sha256")
    if not path_str or not expected_sha:
        return False, "create_note result missing path or sha256"

    p = Path(path_str)
    if not p.exists():
        return False, f"Probe failed: Note file '{p.name}' does not exist on disk"
    if not p.is_file():
        return False, f"Probe failed: Note path '{p.name}' is not a regular file"

    actual_sha = hashlib.sha256(p.read_bytes()).hexdigest()
    if actual_sha == expected_sha:
        return True, f"Deterministic probe PASSED: Note file exists on disk with exact SHA-256 hash {actual_sha}"
    return False, f"Deterministic probe FAILED: Hash mismatch on disk. Expected {expected_sha}, got {actual_sha}"


# 4. append_note
class AppendNoteArgs(BaseModel):
    title: str = Field(..., description="Title of the note to append to")
    content: str = Field(..., description="Text content to append")


def execute_append_note(args: AppendNoteArgs, credentials: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    owner_id = (credentials or {}).get("owner_id", "default")
    vault = get_owner_vault_dir(owner_id)
    filename = sanitize_filename(args.title)
    filepath = vault / filename

    if not filepath.exists():
        raise FileNotFoundError(f"Cannot append: note '{args.title}' does not exist in vault.")

    with filepath.open("a", encoding="utf-8") as f:
        f.write("\n" + args.content)

    return {
        "title": args.title,
        "path": str(filepath),
        "appended_chars": len(args.content),
        "appended_text": args.content,
        "owner_id": owner_id,
    }


def preview_append_note(args: AppendNoteArgs) -> str:
    return f"Append {len(args.content)} characters to note '{args.title}' in vault"


def probe_append_note(args: AppendNoteArgs, result: Any) -> Tuple[bool, str]:
    path_str = (result or {}).get("path")
    if not path_str:
        return False, "Missing path in append_note result"

    p = Path(path_str)
    if not p.exists():
        return False, f"Note file '{p.name}' does not exist on disk"

    actual_content = p.read_text(encoding="utf-8")
    if args.content in actual_content:
        return True, f"Deterministic probe PASSED: Appended text verified present in note '{p.name}'"
    return False, f"Deterministic probe FAILED: Appended text not found in note '{p.name}'"


# 5. delete_note
class DeleteNoteArgs(BaseModel):
    title: str = Field(..., description="Title of the note to delete")
    confirmation: str = Field(..., description="Must explicitly be 'DELETE' to confirm destruction")


def execute_delete_note(args: DeleteNoteArgs, credentials: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if args.confirmation.strip().upper() != "DELETE":
        raise ValueError(f"Explicit confirmation 'DELETE' required to delete note. Received: '{args.confirmation}'")

    owner_id = (credentials or {}).get("owner_id", "default")
    vault = get_owner_vault_dir(owner_id)
    filename = sanitize_filename(args.title)
    filepath = vault / filename

    if filepath.exists():
        filepath.unlink()

    return {
        "title": args.title,
        "path": str(filepath),
        "deleted": True,
        "owner_id": owner_id,
    }


def preview_delete_note(args: DeleteNoteArgs) -> str:
    return f"Permanently DELETE note '{args.title}' from vault (confirmation: '{args.confirmation}')"


def probe_delete_note(args: DeleteNoteArgs, result: Any) -> Tuple[bool, str]:
    path_str = (result or {}).get("path")
    if not path_str:
        return False, "Missing path in delete_note result"

    p = Path(path_str)
    if not p.exists():
        return True, f"Deterministic probe PASSED: Note file '{p.name}' is confirmed absent from disk"
    return False, f"Deterministic probe FAILED: Note file '{p.name}' still exists on disk after delete"


class NotesConnector(BaseConnector):
    """Local Notes Vault connector for personal Saha."""

    def __init__(self):
        super().__init__(
            id="notes",
            name="Local Notes Vault",
            scopes=["vault:read", "vault:write"],
        )

    def _register_tools(self) -> None:
        self.register_tool(
            ConnectorTool(
                name="read_note",
                level="read",
                args_schema=ReadNoteArgs,
                execute=execute_read_note,
                preview=preview_read_note,
                probe=probe_read_note,
                description="Read a note from the owner's personal vault.",
            )
        )
        self.register_tool(
            ConnectorTool(
                name="search_notes",
                level="read",
                args_schema=SearchNotesArgs,
                execute=execute_search_notes,
                preview=preview_search_notes,
                probe=probe_search_notes,
                description="Search notes in the owner's personal vault by query.",
            )
        )
        self.register_tool(
            ConnectorTool(
                name="create_note",
                level="write_approve",
                args_schema=CreateNoteArgs,
                execute=execute_create_note,
                preview=preview_create_note,
                probe=probe_create_note,
                description="Create a new note in the owner's personal vault. Requires approval.",
            )
        )
        self.register_tool(
            ConnectorTool(
                name="append_note",
                level="write_approve",
                args_schema=AppendNoteArgs,
                execute=execute_append_note,
                preview=preview_append_note,
                probe=probe_append_note,
                description="Append content to an existing note in the vault. Requires approval.",
            )
        )
        self.register_tool(
            ConnectorTool(
                name="delete_note",
                level="write_approve",
                args_schema=DeleteNoteArgs,
                execute=execute_delete_note,
                preview=preview_delete_note,
                probe=probe_delete_note,
                description="Delete a note from the vault. Requires explicit 'DELETE' confirmation in args and approval.",
            )
        )
