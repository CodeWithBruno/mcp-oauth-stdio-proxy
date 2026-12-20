"""Command-line interface for mcp-oauth-stdio-proxy."""

from __future__ import annotations

import argparse
import json
import sys
import time
import webbrowser
from collections.abc import Sequence

from .config import ConfigError, ProxyConfig
from .oauth import LoopbackCallbackServer, OAuthClient, OAuthError
from .pkce import (
    build_authorization_url,
    derive_code_challenge,
    generate_code_verifier,
    generate_state,
)
from .stdio_bridge import StdioMcpBridge
from .token_store import FileTokenStore, TokenStoreError
from .transport import HttpMcpUpstream


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-oauth-proxy",
        description="Zero-dependency stdio proxy bridging MCP clients to OAuth 2.0/PKCE HTTP/SSE servers.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    login_parser = subparsers.add_parser("login", help="Run the OAuth 2.0 Authorization Code + PKCE flow.")
    login_parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Print the authorization URL without attempting to open a web browser.",
    )
    login_parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Seconds to wait for the loopback OAuth callback (default: 120).",
    )

    subparsers.add_parser("status", help="Display current token status as JSON without revealing secrets.")
    subparsers.add_parser("serve", help="Start the stdio JSON-RPC proxy bridge.")
    subparsers.add_parser("logout", help="Delete the locally persisted token file.")
    return parser


def _cmd_login(config: ProxyConfig, oauth_client: OAuthClient, *, no_browser: bool, timeout: float) -> int:
    code_verifier = generate_code_verifier()
    code_challenge = derive_code_challenge(code_verifier)
    state = generate_state()

    with LoopbackCallbackServer(
        expected_state=state,
        host=config.redirect_host,
        port=config.redirect_port,
        path=config.redirect_path,
    ) as server:
        redirect_uri = config.redirect_uri(port=server.port)
        auth_url = build_authorization_url(
            authorize_url=config.authorize_url,
            client_id=config.client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            state=state,
            scopes=config.scopes,
        )
        print(f"Open this URL to authorize:\n{auth_url}", file=sys.stderr)
        if not no_browser:
            webbrowser.open(auth_url)

        code = server.wait_for_code(timeout_seconds=timeout)
        tokens = oauth_client.exchange_code(
            code=code,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
        )

    print(
        json.dumps(
            {
                "authenticated": True,
                "expires_at": int(tokens.expires_at),
                "has_refresh_token": bool(tokens.refresh_token),
                "token_file": str(config.token_file),
            },
            indent=2,
        )
    )
    return 0


def _cmd_status(config: ProxyConfig, token_store: FileTokenStore) -> int:
    tokens = token_store.load()
    if tokens is None:
        print(
            json.dumps(
                {
                    "authenticated": False,
                    "token_file": str(config.token_file),
                },
                indent=2,
            )
        )
        return 0

    now = time.time()
    seconds_remaining = max(0, int(tokens.expires_at - now))
    print(
        json.dumps(
            {
                "authenticated": True,
                "expired": tokens.is_expired(leeway_seconds=config.refresh_leeway_seconds, now=now),
                "expires_at": int(tokens.expires_at),
                "seconds_remaining": seconds_remaining,
                "has_refresh_token": bool(tokens.refresh_token),
                "scope": tokens.scope,
                "token_file": str(config.token_file),
            },
            indent=2,
        )
    )
    return 0


def _cmd_serve(config: ProxyConfig, oauth_client: OAuthClient) -> int:
    upstream = HttpMcpUpstream(config=config, oauth_client=oauth_client)
    bridge = StdioMcpBridge(upstream=upstream)
    return bridge.run()


def _cmd_logout(config: ProxyConfig, token_store: FileTokenStore) -> int:
    token_store.clear()
    print(json.dumps({"cleared": True, "token_file": str(config.token_file)}, indent=2))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        config = ProxyConfig.from_env()
        token_store = FileTokenStore(config.token_file)
        oauth_client = OAuthClient(config=config, token_store=token_store)

        if args.command == "login":
            return _cmd_login(
                config,
                oauth_client,
                no_browser=args.no_browser,
                timeout=args.timeout,
            )
        if args.command == "status":
            return _cmd_status(config, token_store)
        if args.command == "serve":
            return _cmd_serve(config, oauth_client)
        if args.command == "logout":
            return _cmd_logout(config, token_store)
    except (ConfigError, OAuthError, TokenStoreError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
