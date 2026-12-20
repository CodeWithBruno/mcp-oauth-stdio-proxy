"""Tests for OAuthClient (PKCE exchange, single-flight refresh) and LoopbackCallbackServer."""

from __future__ import annotations

import json
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs
from urllib.request import urlopen

from mcp_oauth_stdio_proxy.config import ProxyConfig
from mcp_oauth_stdio_proxy.oauth import LoopbackCallbackServer, OAuthClient, OAuthError
from mcp_oauth_stdio_proxy.token_store import InMemoryTokenStore, TokenSet


class _MockOAuthState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.refresh_calls = 0
        self.exchange_calls = 0
        self.last_form: dict[str, list[str]] = {}
        self.return_new_refresh = False
        self.refresh_delay_seconds = 0.0


def _start_mock_token_server(state: _MockOAuthState) -> tuple[ThreadingHTTPServer, str]:
    class TokenHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            form = parse_qs(raw)
            grant_type = form.get("grant_type", [""])[0]

            with state.lock:
                state.last_form = form
                if grant_type == "authorization_code":
                    state.exchange_calls += 1
                    payload = {
                        "access_token": "exchanged-access",
                        "refresh_token": "exchanged-refresh",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": "mcp:read",
                    }
                elif grant_type == "refresh_token":
                    state.refresh_calls += 1
                    call_num = state.refresh_calls
                    delay = state.refresh_delay_seconds
                    new_refresh = state.return_new_refresh
                    payload = {
                        "access_token": f"refreshed-access-{call_num}",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    }
                    if new_refresh:
                        payload["refresh_token"] = f"refreshed-refresh-{call_num}"
                else:
                    self._send_json(400, {"error": "unsupported_grant_type"})
                    return

            if grant_type == "refresh_token" and delay > 0:
                time.sleep(delay)

            self._send_json(200, payload)

        def _send_json(self, status: int, body: dict[str, object]) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), TokenHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/token"


class TestOAuthClient(unittest.TestCase):
    def _make_config(self, token_url: str) -> ProxyConfig:
        return ProxyConfig(
            upstream_url="http://127.0.0.1:9999/mcp",
            client_id="test-client",
            authorize_url="http://127.0.0.1:9999/authorize",
            token_url=token_url,
            token_file=Path("tokens.json"),
            refresh_leeway_seconds=60,
        )

    def test_exchange_code_persists_tokens(self) -> None:
        state = _MockOAuthState()
        server, token_url = _start_mock_token_server(state)
        try:
            store = InMemoryTokenStore()
            now = 1_000_000.0
            client = OAuthClient(self._make_config(token_url), store, clock=lambda: now)

            tokens = client.exchange_code("abc", "v" * 43, "http://127.0.0.1:8765/callback")
            self.assertEqual(tokens.access_token, "exchanged-access")
            self.assertEqual(tokens.refresh_token, "exchanged-refresh")
            self.assertEqual(tokens.expires_at, now + 3600.0)
            self.assertEqual(store.load(), tokens)
            self.assertEqual(state.exchange_calls, 1)
            self.assertEqual(state.last_form["code_verifier"], ["v" * 43])
        finally:
            server.shutdown()
            server.server_close()

    def test_refresh_preserves_prior_refresh_token_when_omitted(self) -> None:
        state = _MockOAuthState()
        state.return_new_refresh = False
        server, token_url = _start_mock_token_server(state)
        try:
            store = InMemoryTokenStore(
                TokenSet(
                    access_token="old-access",
                    expires_at=100.0,
                    refresh_token="stable-refresh",
                    scope="mcp:read",
                )
            )
            client = OAuthClient(self._make_config(token_url), store, clock=lambda: 200.0)

            refreshed = client.get_valid_access_token()
            self.assertEqual(refreshed, "refreshed-access-1")
            stored = store.load()
            assert stored is not None
            self.assertEqual(stored.refresh_token, "stable-refresh")
            self.assertEqual(stored.scope, "mcp:read")
            self.assertEqual(state.refresh_calls, 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_single_flight_concurrent_refresh(self) -> None:
        state = _MockOAuthState()
        state.refresh_delay_seconds = 0.15
        server, token_url = _start_mock_token_server(state)
        try:
            store = InMemoryTokenStore(
                TokenSet(
                    access_token="stale-access",
                    expires_at=10.0,
                    refresh_token="shared-refresh",
                )
            )
            client = OAuthClient(self._make_config(token_url), store, clock=lambda: 100.0)

            barrier = threading.Barrier(6)

            def _worker() -> str:
                barrier.wait()
                return client.get_valid_access_token()

            with ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(lambda _: _worker(), range(6)))

            self.assertEqual(state.refresh_calls, 1)
            self.assertEqual(set(results), {"refreshed-access-1"})
        finally:
            server.shutdown()
            server.server_close()

    def test_loopback_callback_accepts_valid_state(self) -> None:
        with LoopbackCallbackServer(expected_state="valid-state", port=0) as server:
            callback_url = f"http://127.0.0.1:{server.port}/callback?code=auth-code-99&state=valid-state"

            def _trigger() -> None:
                with urlopen(callback_url, timeout=5) as resp:
                    self.assertEqual(resp.getcode(), 200)

            t = threading.Thread(target=_trigger, daemon=True)
            t.start()
            code = server.wait_for_code(timeout_seconds=5.0)
            t.join(timeout=2.0)
            self.assertEqual(code, "auth-code-99")

    def test_loopback_callback_rejects_invalid_state(self) -> None:
        with LoopbackCallbackServer(expected_state="expected", port=0) as server:
            callback_url = f"http://127.0.0.1:{server.port}/callback?code=auth-code-99&state=wrong"

            def _trigger() -> None:
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(callback_url, timeout=5)
                self.assertEqual(ctx.exception.code, 400)
                ctx.exception.close()

            t = threading.Thread(target=_trigger, daemon=True)
            t.start()
            with self.assertRaises(OAuthError) as err_ctx:
                server.wait_for_code(timeout_seconds=5.0)
            t.join(timeout=2.0)
            self.assertEqual(err_ctx.exception.error_code, "invalid_state")


if __name__ == "__main__":
    unittest.main()
