# mcp-oauth-stdio-proxy

Zero-dependency Python stdio proxy that bridges local MCP clients (which speak line-delimited JSON-RPC over `stdin`/`stdout`) to remote HTTP/SSE MCP servers protected by OAuth 2.0 Authorization Code + PKCE (RFC 7636).

## Architecture

```mermaid
flowchart LR
    Client["MCP Client (stdio)"] <-->|"JSON-RPC lines (stdout clean)"| Bridge["StdioMcpBridge"]
    Bridge --> Upstream["HttpMcpUpstream"]
    Upstream -->|"Bearer token / single-flight refresh"| OAuth["OAuthClient (PKCE S256)"]
    OAuth <-->|"Atomic JSON store (0600 POSIX)"| Store["FileTokenStore"]
    OAuth -.->|"One-shot loopback callback"| Browser["Authorization Server"]
    Upstream <-->|"POST JSON / SSE + Mcp-Session-Id"| Remote["Remote MCP Server (HTTP/SSE)"]
```

## Engineering Guarantees

- **Zero runtime dependencies:** built exclusively on the Python 3.10+ standard library.
- **RFC 7636 PKCE (S256):** cryptographically random verifier/state generation, constant-time `state` validation (`hmac.compare_digest`), and loopback-only callback binding (`127.0.0.1`, `localhost`, or `::1`).
- **Single-flight token refresh:** concurrent threads hitting expiry or HTTP `401` share one refresh call via lock + re-check; preserves the prior `refresh_token` if omitted by the server (RFC 6749 §6).
- **Atomic token persistence:** writes through a sibling temporary file with `fsync` and `os.replace`, setting `0600` permissions on POSIX systems.
- **Bounded retries:** refreshes and retries at most once on `401`; applies exponential backoff up to `max_retries` on `429`, `500`, `502`, `503`, `504`, and transient network errors.
- **Protocol-safe stdio:** diagnostics go strictly to `stderr`; notifications without `id` produce no `stdout` output; `stdout` carries compact single-line JSON-RPC messages only.
- **SSE & session support:** parses single- and multi-line `text/event-stream` responses matching request `id`, handles `202`/`204` responses, and propagates `Mcp-Session-Id`.

## Requirements

- Python `>= 3.10`
- Optional dev tools: `pytest>=8.0`, `ruff>=0.6`

## Installation

```bash
pip install -e .
# With dev tools:
pip install -e ".[dev]"
```

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `MCP_UPSTREAM_URL` | Yes | | Remote MCP HTTP/SSE endpoint (`http://` or `https://`). |
| `MCP_OAUTH_CLIENT_ID` | Yes | | OAuth 2.0 public client identifier. |
| `MCP_OAUTH_AUTHORIZE_URL` | Yes | | Authorization endpoint URL. |
| `MCP_OAUTH_TOKEN_URL` | Yes | | Token endpoint URL. |
| `MCP_OAUTH_SCOPES` | No | `""` | Space- or comma-separated scopes. |
| `MCP_OAUTH_REDIRECT_HOST` | No | `127.0.0.1` | Loopback callback host (`127.0.0.1`, `localhost`, `::1`). |
| `MCP_OAUTH_REDIRECT_PORT` | No | `8765` | Loopback callback port (`0` selects an ephemeral port). |
| `MCP_OAUTH_REDIRECT_PATH` | No | `/callback` | Callback path starting with `/`. |
| `MCP_OAUTH_TOKEN_FILE` | No | `~/.config/mcp-oauth-stdio-proxy/tokens.json` | Path to the persisted token file. |
| `MCP_TIMEOUT_SECONDS` | No | `30.0` | HTTP request timeout. |
| `MCP_REFRESH_LEEWAY_SECONDS` | No | `60` | Refresh window before token expiry. |
| `MCP_MAX_RETRIES` | No | `2` | Maximum retries on `429`/`5xx`/network errors. |
| `MCP_BACKOFF_BASE_SECONDS` | No | `0.25` | Base delay for exponential backoff. |

## CLI Usage

```bash
# Authenticate via browser + loopback PKCE flow
mcp-oauth-proxy login

# Print authorization URL without auto-opening browser
mcp-oauth-proxy login --no-browser

# Check token status (never prints raw tokens)
mcp-oauth-proxy status

# Start stdio JSON-RPC bridge
mcp-oauth-proxy serve

# Remove persisted tokens
mcp-oauth-proxy logout
```

You can also invoke the package directly with `python -m mcp_oauth_stdio_proxy --help`.

## Running Tests

Offline deterministic test suite using local loopback mock HTTP/SSE servers:

```bash
python -m unittest discover -s tests -v
# or with pytest:
pytest -v
```

## Security Notes

- Tokens are never printed by `status` or logged by the stdio bridge.
- On POSIX systems, the token file is created with mode `0600`. On Windows, store `MCP_OAUTH_TOKEN_FILE` inside a user-private directory protected by NTFS ACLs.
- Callback binding rejects non-loopback hosts at configuration time.

## License

MIT. See [LICENSE](LICENSE).
