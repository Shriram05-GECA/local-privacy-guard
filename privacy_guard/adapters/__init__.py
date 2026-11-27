"""Thin protocol adapters for Local Privacy Guard."""

from privacy_guard.adapters.local_http import LocalHTTPProxy, create_http_proxy
from privacy_guard.adapters.mcp_stdio import MCPStdioProxy

__all__ = ["LocalHTTPProxy", "MCPStdioProxy", "create_http_proxy"]
