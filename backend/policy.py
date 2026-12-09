"""Saha Policy & Approvals Engine.

Enforces per-owner security boundaries in pure deterministic code (never LLM):
- allowed_tools (list of permitted tool names)
- allowed_domains (list of permitted HTTP domains)
- allowed_paths (list of permitted paths relative to workspace/<owner>/<task>)
- auto_heal (boolean flag for automated drift remediation)
- max_steps (maximum steps allowed per task plan)

Any violation halts step execution, transitions step to `blocked`, and logs an approval request.
"""

import hashlib
import json
import os
import urllib.parse
import uuid
from enum import Enum
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
class PolicyDecision(str, Enum):
    ALLOW = "ALLOW"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"
    DENY = "DENY"

    @property
    def is_allowed(self) -> bool:
        return self == PolicyDecision.ALLOW

    def __bool__(self) -> bool:
        return self == PolicyDecision.ALLOW


from pydantic import BaseModel, Field

from backend.db import get_db, init_db, utc_now_iso


PUBLIC_ALLOWED_TOOLS = frozenset({"write_file", "read_file", "http_get", "http_request", "list_files"})


def is_public_mode() -> bool:
    return os.getenv("SAHA_PUBLIC_MODE", "false").lower() in ("true", "1", "yes")


def is_personal_mode() -> bool:
    return os.getenv("SAHA_MODE", "").strip().lower() == "personal"


def is_shell_enabled() -> bool:
    mode = os.getenv("SAHA_MODE", "").strip().lower()
    if mode in ("public", "personal"):
        return False
    if mode != "dev":
        return False
    if not (os.getenv("SAHA_ENABLE_SHELL", "false").lower() in ("true", "1", "yes")):
        return False
    return os.getenv("SAHA_UNSAFE_SHELL_ACKNOWLEDGED", "").strip().upper() == "YES"


def get_approval_expiry_seconds() -> float:
    hours_str = os.getenv("SAHA_APPROVAL_EXPIRY_HOURS", "24")
    try:
        hours = float(hours_str)
    except ValueError:
        hours = 24.0
    return max(0.001, hours) * 3600.0


def is_approval_expired(created_at_iso: str, expiry_seconds: Optional[float] = None) -> bool:
    if not created_at_iso:
        return False
    if expiry_seconds is None:
        expiry_seconds = get_approval_expiry_seconds()
    try:
        created_dt = datetime.fromisoformat(created_at_iso.replace("Z", "+00:00"))
        if created_dt.tzinfo is None:
            created_dt = created_dt.replace(tzinfo=timezone.utc)
        now_dt = datetime.now(timezone.utc)
        return (now_dt - created_dt).total_seconds() > expiry_seconds
    except Exception:
        return False


def compute_args_hash(args: Dict[str, Any]) -> str:
    """Deterministic SHA-256 hash of canonical sorted JSON args."""
    canonical = json.dumps(args or {}, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


class Policy(BaseModel):
    allowed_tools: List[str] = Field(
        default_factory=lambda: (
            ["write_file", "read_file", "http_get", "list_files"]
            if is_public_mode()
            else (
                ["write_file", "read_file", "run_shell", "http_get", "list_files"]
                if is_personal_mode() and is_shell_enabled()
                else (
                    ["write_file", "read_file", "http_get", "list_files"]
                    if is_personal_mode()
                    else ["write_file", "read_file", "run_shell", "http_get", "http_request", "list_files"]
                )
            )
        ),
        description="List of permitted tool names for execution.",
    )
    allowed_domains: List[str] = Field(
        default_factory=lambda: ["example.com", "wikipedia.org", "httpbin.org"],
        description="List of permitted external domains for http_get.",
    )
    allowed_paths: List[str] = Field(
        default_factory=lambda: ["*"],
        description="Permitted path prefixes/patterns relative to task workspace.",
    )
    auto_heal: bool = Field(
        default=True,
        description="Whether autonomous drift repair is permitted.",
    )
    max_steps: int = Field(
        default=8 if is_public_mode() else 10,
        description="Maximum number of steps permitted in a single task DAG.",
    )
    trusted_idempotency_domains: List[str] = Field(
        default_factory=list,
        description="External domains trusted by the owner to support safe idempotency key deduplication.",
    )
    idempotency_domains: Optional[List[str]] = Field(
        default=None,
        description="Optional alias for trusted_idempotency_domains.",
    )
    denied_tools: List[str] = Field(
        default_factory=list,
        description="Explicit list of denied tool names that can never be approved (DENY).",
    )
    denied_domains: List[str] = Field(
        default_factory=list,
        description="Explicit list of denied domains that can never be approved (DENY).",
    )
    denied_paths: List[str] = Field(
        default_factory=list,
        description="Explicit list of denied file paths that can never be approved (DENY).",
    )


def get_default_policy() -> Policy:
    """Return default policy with sensible public-mode defaults."""
    if is_public_mode():
        return Policy(
            allowed_tools=["write_file", "read_file", "http_get", "list_files"],
            allowed_domains=["example.com", "wikipedia.org", "httpbin.org"],
            allowed_paths=["*"],
            auto_heal=True,
            max_steps=8,
            trusted_idempotency_domains=[],
        )
    if is_personal_mode():
        tools = ["write_file", "read_file", "http_get", "list_files"]
        if is_shell_enabled():
            tools.append("run_shell")
        return Policy(
            allowed_tools=tools,
            allowed_domains=["example.com", "wikipedia.org", "httpbin.org"],
            allowed_paths=["*"],
            auto_heal=True,
            max_steps=10,
            trusted_idempotency_domains=[],
        )
    return Policy(
        allowed_tools=["write_file", "read_file", "run_shell", "http_get", "http_request", "list_files"],
        allowed_domains=["example.com", "wikipedia.org", "httpbin.org"],
        allowed_paths=["*"],
        auto_heal=True,
        max_steps=10,
        trusted_idempotency_domains=[],
    )


def get_owner_policy(owner_id: str, db_path: Optional[str] = None) -> Policy:
    """Retrieve owner policy from database, or initialize with defaults."""
    init_db(db_path)
    with get_db(db_path) as conn:
        row = conn.execute("SELECT policy_json FROM policies WHERE owner_id = ?", (owner_id,)).fetchone()
        if row and row["policy_json"]:
            try:
                data = json.loads(row["policy_json"])
                return Policy(**data)
            except Exception:
                pass

        default_policy = get_default_policy()
        conn.execute(
            """
            INSERT OR REPLACE INTO policies (owner_id, policy_json, updated_at)
            VALUES (?, ?, ?)
            """,
            (owner_id, default_policy.model_dump_json(), utc_now_iso()),
        )
        return default_policy


def set_owner_policy(owner_id: str, policy: Policy, db_path: Optional[str] = None) -> Policy:
    """Save or update an owner's policy in SQLite."""
    if is_public_mode():
        unpermitted = [t for t in policy.allowed_tools if t not in PUBLIC_ALLOWED_TOOLS]
        if unpermitted:
            raise ValueError(
                f"In public mode, tools outside {sorted(PUBLIC_ALLOWED_TOOLS)} cannot be permitted: {unpermitted}"
            )
    init_db(db_path)
    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO policies (owner_id, policy_json, updated_at)
            VALUES (?, ?, ?)
            """,
            (owner_id, policy.model_dump_json(), utc_now_iso()),
        )
    return policy


def evaluate_plan_size(step_count: int, policy: Policy) -> Tuple[bool, Optional[str]]:
    """Evaluate whether a newly proposed plan or replan size conforms to policy max_steps."""
    if step_count > policy.max_steps:
        return False, f"Proposed plan size ({step_count} steps) exceeds policy max_steps ({policy.max_steps})."
    return True, None


def evaluate_step_policy(
    tool: str,
    args: Dict[str, Any],
    policy: Policy,
    current_step_index: int = 1,
    task_id: Optional[str] = None,
    owner_id: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Tuple[PolicyDecision, Optional[str]]:
    """Evaluate a step candidate against policy.
    
    Returns (PolicyDecision.ALLOW, None) if permitted,
    (PolicyDecision.NEEDS_APPROVAL, reason) if human approval can satisfy it,
    or (PolicyDecision.DENY, reason) if strictly forbidden (cannot be overridden).
    """
    # 0a. Public mode hard limit: only PUBLIC_ALLOWED_TOOLS reachable (DENY)
    if is_public_mode() and tool not in PUBLIC_ALLOWED_TOOLS:
        return PolicyDecision.DENY, f"Tool '{tool}' is strictly forbidden in public mode. Allowed tools: {sorted(PUBLIC_ALLOWED_TOOLS)}."

    # 0b. Shell tool disabled checks (DENY)
    if tool == "run_shell" and not is_shell_enabled():
        return PolicyDecision.DENY, "Tool 'run_shell' is disabled."

    # 0c. Explicitly denied tools (DENY)
    if tool in getattr(policy, "denied_tools", []):
        return PolicyDecision.DENY, f"Tool '{tool}' is explicitly denied by policy."

    # 0d. Explicitly denied domains (DENY)
    if tool in ("http_get", "http_request", "http_post", "http_mutation"):
        url = args.get("url", "")
        if url:
            try:
                parsed = urllib.parse.urlparse(url)
                host = (parsed.hostname or "").lower()
                for d_denied in getattr(policy, "denied_domains", []):
                    d_clean = d_denied.lower().strip()
                    if host == d_clean or host.endswith("." + d_clean):
                        return PolicyDecision.DENY, f"Domain '{host}' is explicitly denied by policy."
            except Exception:
                pass

    # 0e. Explicitly denied paths (DENY)
    if tool in ("write_file", "read_file"):
        path = args.get("path", "")
        if path:
            path_clean = path.replace("\\", "/").strip("/")
            for p_denied in getattr(policy, "denied_paths", []):
                p_clean = p_denied.replace("\\", "/").strip("/")
                if path_clean == p_clean or path_clean.startswith(p_clean + "/"):
                    return PolicyDecision.DENY, f"Path '{path}' is explicitly denied by policy."

    # 0f. Connector Tool Policy Check
    if tool.startswith("connector:"):
        from backend.connectors.registry import GLOBAL_REGISTRY
        from backend.db import is_task_tainted
        parts = tool.split(":", 2)
        connector_id = parts[1]
        tool_name = parts[2] if len(parts) > 2 else args.get("tool_name", "")
        tainted = bool(task_id and is_task_tainted(task_id, db_path=db_path))
        allowed, reason = GLOBAL_REGISTRY.check_policy(
            connector_id=connector_id,
            tool_name=tool_name,
            args=args,
            owner_id=owner_id or "default",
            is_tainted=tainted,
        )
        if not allowed:
            if reason and ("approval" in reason.lower() or "write_approve" in reason.lower()):
                return PolicyDecision.NEEDS_APPROVAL, reason
            return PolicyDecision.DENY, reason
        return PolicyDecision.ALLOW, None

    # 0g. Taint check (C4 / H12): in personal mode, if task was tainted by external content, EVERY write tool requires approval
    if is_personal_mode() and task_id:
        from backend.db import is_task_tainted
        if is_task_tainted(task_id, db_path=db_path):
            is_write_tool = (
                tool in ("write_file", "run_shell", "http_post", "http_mutation")
                or (tool.startswith("connector:") and any(w in tool for w in ("create", "append", "delete", "write")))
            )
            if is_write_tool:
                return PolicyDecision.NEEDS_APPROVAL, "Action follows untrusted external content: approval required for tainted task."

    # 1. Allowed tools whitelist check
    if tool not in policy.allowed_tools:
        return PolicyDecision.NEEDS_APPROVAL, f"Tool '{tool}' is not permitted by owner policy. Allowed tools: {policy.allowed_tools}."

    # 2. HTTP domain permission check
    if tool in ("http_get", "http_request", "http_post", "http_mutation"):
        url = args.get("url", "")
        if not url:
            return PolicyDecision.DENY, f"Missing 'url' argument for {tool}."
        try:
            parsed = urllib.parse.urlparse(url)
            host = (parsed.hostname or "").lower()
            if not host:
                return PolicyDecision.DENY, f"Invalid URL hostname: {url}."

            domain_allowed = False
            for allowed in policy.allowed_domains:
                allowed_clean = allowed.lower().strip()
                if host == allowed_clean or host.endswith("." + allowed_clean):
                    domain_allowed = True
                    break

            if not domain_allowed:
                return PolicyDecision.NEEDS_APPROVAL, f"Domain '{host}' is not in policy allowed_domains: {policy.allowed_domains}."
        except Exception as e:
            return PolicyDecision.DENY, f"Failed to parse URL for policy check: {e}."

    # 3. File path permission check
    if tool in ("write_file", "read_file"):
        path = args.get("path", "")
        if not path:
            return PolicyDecision.DENY, f"Missing 'path' argument for {tool}."
        if "*" not in policy.allowed_paths:
            path_clean = path.replace("\\", "/").strip("/")
            if not any(path_clean == p.strip("/") or path_clean.startswith(p.strip("/") + "/") for p in policy.allowed_paths):
                return PolicyDecision.NEEDS_APPROVAL, f"Path '{path}' is not in policy allowed_paths: {policy.allowed_paths}."

    # 4. Personal mode default write approval requirement
    if is_personal_mode() and tool in ("write_file", "http_post", "http_mutation"):
        return PolicyDecision.NEEDS_APPROVAL, f"Tool '{tool}' requires owner approval in personal mode."

    return PolicyDecision.ALLOW, None

def create_approval(
    owner_id: str,
    task_id: str,
    step_id: str,
    tool: str,
    args: Dict[str, Any],
    reason: str,
    args_hash: Optional[str] = None,
    preview: Optional[str] = None,
    tainted: bool = False,
    db_path: Optional[str] = None,
) -> str:
    """Create a pending approval row in SQLite with preview, args_hash and taint flag."""
    init_db(db_path)
    approval_id = str(uuid.uuid4())
    now = utc_now_iso()
    args_json = json.dumps(args)
    effective_hash = args_hash or compute_args_hash(args)
    effective_preview = preview or f"Execute tool '{tool}' with parameters: {list(args.keys())}"
    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO approvals (id, owner_id, task_id, step_id, tool, args_json, reason, status, created_at, args_hash, preview, tainted)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)
            """,
            (approval_id, owner_id, task_id, step_id, tool, args_json, reason, now, effective_hash, effective_preview, 1 if tainted else 0),
        )
    return approval_id


def get_owner_approvals(owner_id: str, status: Optional[str] = None, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return approvals for an owner, optionally filtered by status."""
    init_db(db_path)
    with get_db(db_path) as conn:
        query = "SELECT * FROM approvals WHERE owner_id = ?"
        params: List[Any] = [owner_id]
        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY created_at DESC"
        rows = conn.execute(query, params).fetchall()
        return [
            {
                "id": r["id"],
                "owner_id": r["owner_id"],
                "task_id": r["task_id"],
                "step_id": r["step_id"],
                "tool": r["tool"],
                "args": json.loads(r["args_json"]) if r["args_json"] else {},
                "reason": r["reason"],
                "status": r["status"],
                "created_at": r["created_at"],
                "resolved_at": r["resolved_at"],
                "args_hash": r["args_hash"] if "args_hash" in r.keys() else None,
                "preview": r["preview"] if "preview" in r.keys() else None,
                "tainted": bool(r["tainted"]) if "tainted" in r.keys() and r["tainted"] else False,
            }
            for r in rows
        ]


def approve_request(
    approval_id: str,
    owner_id: str,
    always_allow: bool = False,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Approve a blocked step request, re-queue the step to 'pending', and optionally update policy."""
    init_db(db_path)
    now = utc_now_iso()
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM approvals WHERE id = ? AND owner_id = ?",
            (approval_id, owner_id),
        ).fetchone()
        if not row:
            raise ValueError("Approval not found")

        if row["status"] == "consumed":
            raise ValueError("Approval has already been consumed.")
        if row["status"] == "approved":
            raise ValueError("Approval has already been approved.")
        if row["status"] == "denied":
            raise ValueError("Approval was previously denied.")
        if row["status"] == "expired" or is_approval_expired(row["created_at"]):
            conn.execute("UPDATE approvals SET status = 'expired' WHERE id = ?", (approval_id,))
            raise ValueError("Approval has expired (24h limit).")

        step_id = row["step_id"]
        task_id = row["task_id"]
        tool = row["tool"]
        args = json.loads(row["args_json"]) if row["args_json"] else {}

        # Re-evaluate against policy: DENY can NEVER be approved (H6)
        owner_policy = get_owner_policy(owner_id, db_path=db_path)
        decision, reason = evaluate_step_policy(
            tool=tool,
            args=args,
            policy=owner_policy,
            task_id=task_id,
            owner_id=owner_id,
            db_path=db_path,
        )
        if decision == PolicyDecision.DENY:
            raise ValueError(f"Approval rejected: action is strictly DENIED by policy ({reason}) and cannot be overridden.")

        # Re-hash check before execution (C5 / H5): args must match approved args_hash
        stored_hash = row["args_hash"] if "args_hash" in row.keys() else None
        if stored_hash:
            current_hash = compute_args_hash(args)
            if current_hash != stored_hash:
                raise ValueError(
                    f"Approval rejected: args hash mismatch. Expected {stored_hash}, got {current_hash}."
                )

        # 1. Update approval status
        conn.execute(
            "UPDATE approvals SET status = 'approved', resolved_at = ? WHERE id = ?",
            (now, approval_id),
        )

        # 2. Re-queue step to pending and clear block reason
        conn.execute(
            "UPDATE steps SET status = 'pending', block_reason = NULL, error = NULL WHERE id = ?",
            (step_id,),
        )

    # 3. Always Allow: update owner's policy
    if always_allow and not is_public_mode():
        policy = get_owner_policy(owner_id, db_path=db_path)
        if tool not in policy.allowed_tools:
            policy.allowed_tools.append(tool)
        if tool in ("http_get", "http_request", "http_post", "http_mutation") and args.get("url"):
            try:
                host = urllib.parse.urlparse(args["url"]).hostname
                if host and host not in policy.allowed_domains:
                    policy.allowed_domains.append(host)
            except Exception:
                pass
        set_owner_policy(owner_id, policy, db_path=db_path)

    from backend.db import log_audit_event, is_task_tainted
    log_audit_event(
        owner_id=owner_id,
        connector=tool.split(":")[1] if tool.startswith("connector:") else "core",
        tool=tool.split(":")[2] if tool.startswith("connector:") else tool,
        level="write_approve",
        args_hash=compute_args_hash(args),
        approval_id=approval_id,
        probe_result="Approved by owner",
        tainted=is_task_tainted(task_id, db_path=db_path),
        status="approved",
        db_path=db_path,
    )

    return {
        "status": "approved",
        "approval_id": approval_id,
        "step_id": step_id,
        "task_id": task_id,
        "always_allow": always_allow,
        "resolved_at": now,
    }


def deny_request(
    approval_id: str,
    owner_id: str,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Deny a blocked step request and mark the step failed."""
    init_db(db_path)
    now = utc_now_iso()
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM approvals WHERE id = ? AND owner_id = ?",
            (approval_id, owner_id),
        ).fetchone()
        if not row:
            raise ValueError("Approval not found")

        step_id = row["step_id"]

        # 1. Update approval status
        conn.execute(
            "UPDATE approvals SET status = 'denied', resolved_at = ? WHERE id = ?",
            (now, approval_id),
        )

        # 2. Mark step and task failed
        conn.execute(
            "UPDATE steps SET status = 'failed', error = 'Denied by owner policy approval' WHERE id = ?",
            (step_id,),
        )
        conn.execute(
            "UPDATE tasks SET status = 'failed', updated_at = ? WHERE id = ?",
            (now, row["task_id"]),
        )

    return {
        "status": "denied",
        "approval_id": approval_id,
        "step_id": step_id,
        "task_id": row["task_id"],
    }
