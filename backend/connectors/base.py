"""Base classes for Saha Personal Connectors."""

from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple, Type
from pydantic import BaseModel

ToolLevel = Literal["read", "write_approve", "write_auto"]


class ConnectorTool:
    """A declared tool provided by a connector.

    A tool without a deterministic reality probe CANNOT be registered.
    """

    def __init__(
        self,
        name: str,
        level: ToolLevel,
        args_schema: Type[BaseModel],
        execute: Callable[[BaseModel, Optional[Dict[str, Any]]], Any],
        preview: Callable[[BaseModel], str],
        probe: Callable[[BaseModel, Any], Tuple[bool, str]],
        description: str = "",
    ):
        if not name or not name.strip():
            raise ValueError("Tool name must not be empty.")
        if level not in ("read", "write_approve", "write_auto"):
            raise ValueError(f"Invalid level '{level}'. Must be 'read', 'write_approve', or 'write_auto'.")
        if not callable(probe):
            raise ValueError(f"Tool '{name}' cannot be registered without a deterministic probe function.")
        if not callable(execute):
            raise ValueError(f"Tool '{name}' must have an execute function.")
        if not callable(preview):
            raise ValueError(f"Tool '{name}' must have a preview function.")

        self.name = name.strip()
        self.level: ToolLevel = level
        self.args_schema = args_schema
        self.execute = execute
        self.preview = preview
        self.probe = probe
        self.description = description


class BaseConnector(ABC):
    """Abstract base class for all personal Saha connectors."""

    def __init__(self, id: str, name: str, scopes: Optional[List[str]] = None):
        if not id or not id.strip():
            raise ValueError("Connector ID must not be empty.")
        self.id = id.strip()
        self.name = name.strip()
        self.scopes: List[str] = scopes or []
        self._tools: Dict[str, ConnectorTool] = {}
        self._register_tools()

    @abstractmethod
    def _register_tools(self) -> None:
        """Subclasses declare and register their tools here."""
        pass

    def register_tool(self, tool: ConnectorTool) -> None:
        """Register a tool, strictly requiring a deterministic probe function."""
        if not tool:
            raise ValueError("Tool cannot be None.")
        if not hasattr(tool, "probe") or not callable(tool.probe):
            raise ValueError(
                f"Tool '{getattr(tool, 'name', 'unknown')}' cannot be registered without a deterministic probe function."
            )
        self._tools[tool.name] = tool

    def get_tool(self, tool_name: str) -> Optional[ConnectorTool]:
        return self._tools.get(tool_name)

    @property
    def tools(self) -> Dict[str, ConnectorTool]:
        return dict(self._tools)
