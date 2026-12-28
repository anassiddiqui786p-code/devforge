"""
DEVFORGE MCP-01 — Read-Only Model Context Protocol (MCP) Server Package

Exposes DevForge's existing Engineering Intelligence Core over local STDIO
without loading UI/ML dependencies (`tkinter`, `torch`, `transformers`,
`DesktopAppController`, `ProjectOrchestrator`) or modifying `ceicle_memory.db`.
"""

from .contracts import (
    PROMPT_DEFINITIONS,
    RESOURCE_DEFINITIONS,
    SESSION_TOOL_DEFINITIONS,
    TOOL_DEFINITIONS,
)
from .service import SERVER_VERSION

__version__ = SERVER_VERSION
from .security import (
    MAX_EVENT_PAYLOAD_BYTES,
    MAX_FILTER_CHARS,
    MAX_ITEMS_LIMIT,
    MAX_PAYLOAD_BYTES,
    MAX_QUERY_CHARS,
    MAX_QUEUE_DEPTH,
    MAX_STDIO_LINE_BYTES,
    McpInputSecurityError,
    sanitize_filter_token,
    sanitize_output_payload,
    sanitize_query_text,
    validate_no_path_traversal,
)
from .service import DevForgeReadOnlyMcpService
from .session_store import (
    MCP03_MIGRATION_ID,
    PROVENANCE_SOURCES,
    SESSION_EVENT_TYPES,
    SessionCaptureStore,
    apply_mcp03_migration,
    rollback_mcp03_migration,
)

__all__ = [
    "DevForgeReadOnlyMcpService",
    "MAX_EVENT_PAYLOAD_BYTES",
    "MAX_FILTER_CHARS",
    "MAX_ITEMS_LIMIT",
    "MAX_PAYLOAD_BYTES",
    "MAX_QUERY_CHARS",
    "MAX_QUEUE_DEPTH",
    "MAX_STDIO_LINE_BYTES",
    "MCP03_MIGRATION_ID",
    "McpInputSecurityError",
    "PROMPT_DEFINITIONS",
    "PROVENANCE_SOURCES",
    "RESOURCE_DEFINITIONS",
    "SESSION_EVENT_TYPES",
    "SESSION_TOOL_DEFINITIONS",
    "SessionCaptureStore",
    "TOOL_DEFINITIONS",
    "apply_mcp03_migration",
    "rollback_mcp03_migration",
    "sanitize_filter_token",
    "sanitize_output_payload",
    "sanitize_query_text",
    "validate_no_path_traversal",
]
