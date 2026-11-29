"""OAuth MCP Scope Attenuator: RFC 8707 resource-bound token downscoping for MCP servers."""
from .core import (
    AttenuatedTokenResult,
    McpServerPolicy,
    OAuthTokenContext,
    ScopeAttenuationError,
    ScopeAttenuator,
    validate_rfc8707_resource,
)
__version__ = "0.1.0"
