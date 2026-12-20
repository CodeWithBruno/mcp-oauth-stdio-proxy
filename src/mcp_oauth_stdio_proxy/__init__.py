"""Zero-dependency stdio proxy bridging MCP clients to OAuth 2.0/PKCE HTTP/SSE servers."""

from .config import ConfigError, ProxyConfig
from .oauth import LoopbackCallbackServer, OAuthClient, OAuthError
from .stdio_bridge import StdioMcpBridge
from .token_store import FileTokenStore, InMemoryTokenStore, TokenSet, TokenStore, TokenStoreError
from .transport import HttpMcpUpstream, UpstreamError, parse_sse_json_rpc

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ConfigError",
    "FileTokenStore",
    "HttpMcpUpstream",
    "InMemoryTokenStore",
    "LoopbackCallbackServer",
    "OAuthClient",
    "OAuthError",
    "ProxyConfig",
    "StdioMcpBridge",
    "TokenSet",
    "TokenStore",
    "TokenStoreError",
    "UpstreamError",
    "parse_sse_json_rpc",
]
