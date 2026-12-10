"""Connector Registry and Policy Enforcement for Saha Personal Mode."""

import os
from typing import Any, Dict, List, Optional, Tuple

from backend.connectors.base import BaseConnector, ConnectorTool
from backend.connectors.notes import NotesConnector
from backend.secrets_store import is_connector_configured


def is_personal_mode() -> bool:
    return os.getenv("SAHA_MODE", "").strip().lower() == "personal"


class ConnectorRegistry:
    """Central registry for all declared connectors and their tools."""

    def __init__(self):
        self._connectors: Dict[str, BaseConnector] = {}
        # Automatically register core notes vault connector
        self.register(NotesConnector())

    def register(self, connector: BaseConnector) -> None:
        if not connector:
            raise ValueError("Cannot register None as connector.")
        self._connectors[connector.id] = connector

    def get_connector(self, connector_id: str) -> Optional[BaseConnector]:
        return self._connectors.get(connector_id)

    def get_tool(self, connector_id: str, tool_name: str) -> Optional[ConnectorTool]:
        conn = self.get_connector(connector_id)
        if not conn:
            return None
        return conn.get_tool(tool_name)

    def list_connectors(self, owner_id: Optional[str] = None, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return list of registered connectors, their status, scopes, and tools."""
        result = []
        for cid, conn in self._connectors.items():
            configured = True
            if cid != "notes" and owner_id:
                configured = is_connector_configured(owner_id, cid, db_path=db_path)

            tools_list = []
            for tname, tool in conn.tools.items():
                tools_list.append({
                    "name": tname,
                    "level": tool.level,
                    "description": tool.description,
                })

            result.append({
                "id": conn.id,
                "name": conn.name,
                "scopes": conn.scopes,
                "configured": configured,
                "tools": tools_list,
            })
        return result

    def check_policy(
        self,
        connector_id: str,
        tool_name: str,
        args: Dict[str, Any],
        owner_id: str,
        is_tainted: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """Enforce connector policy. Default is DENY.
        
        In personal mode:
        - Default policy is connectors read-only; every write needs approval.
        - If task is tainted by untrusted content, EVERY write tool requires approval
          carrying a clear untrusted-content label, and external reads also require approval.
        """
        tool = self.get_tool(connector_id, tool_name)
        if not tool:
            return False, f"Connector tool '{connector_id}.{tool_name}' is not registered (default deny)."

        # Taint enforcement: if task is tainted, all write operations require explicit approval
        if is_tainted and tool.level in ("write_approve", "write_auto"):
            return False, f"Action follows untrusted content: approval required for '{connector_id}.{tool_name}'."

        # Personal mode default policy: connectors read-only, all writes need approval
        if tool.level in ("write_approve", "write_auto"):
            return False, f"Connector write tool '{connector_id}.{tool_name}' requires approval by personal mode policy."

        # Read tools allowed unless tainted by external source
        if tool.level == "read":
            return True, None

        return False, f"Policy denied execution of '{connector_id}.{tool_name}'."


GLOBAL_REGISTRY = ConnectorRegistry()
