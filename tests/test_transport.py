"""Tests for HttpMcpUpstream and SSE JSON-RPC parsing."""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from mcp_oauth_stdio_proxy.config import ProxyConfig
from mcp_oauth_stdio_proxy.oauth import OAuthClient
from mcp_oauth_stdio_proxy.token_store import InMemoryTokenStore, TokenSet
from mcp_oauth_stdio_proxy.transport import HttpMcpUpstream, UpstreamError, parse_sse_json_rpc


class _MockMcpState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.auth_headers: list[str] = []
        self.session_headers: list[str | None] = []
        self.mode: str = "json"
        self.transient_failures_left: int = 0
        self.transient_status: int = 503
        self.refresh_calls: int = 0
        self.current_valid_token: str = "good-token"
        self.assign_session_id: str | None = "sess-42"
        self.mcp_calls: int = 0


def _start_mock_servers(state: _MockMcpState) -> tuple[ThreadingHTTPServer, str, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")

            if self.path == "/token":
                with state.lock:
                    state.refresh_calls += 1
                    token = state.current_valid_token
                self._send(
                    200,
                    "application/json",
                    json.dumps({"access_token": token, "expires_in": 3600, "token_type": "Bearer"}),
                )
                return

            if self.path == "/mcp":
                auth = self.headers.get("Authorization", "")
                sess = self.headers.get("Mcp-Session-Id")
                req = json.loads(raw)
                with state.lock:
                    state.mcp_calls += 1
                    state.auth_headers.append(auth)
                    state.session_headers.append(sess)
                    expected = f"Bearer {state.current_valid_token}"
                    mode = state.mode
                    fail_left = state.transient_failures_left
                    fail_status = state.transient_status
                    assign_sess = state.assign_session_id
                    if fail_left > 0:
                        state.transient_failures_left -= 1

                if fail_left > 0:
                    self._send(fail_status, "application/json", '{"error":"busy"}')
                    return

                if auth != expected:
                    self._send(401, "application/json", '{"error":"invalid_token"}')
                    return

                extra_headers = {"Mcp-Session-Id": assign_sess} if assign_sess else None

                if mode == "accepted" or "id" not in req:
                    self._send(202, "text/plain", "", extra_headers=extra_headers)
                    return

                if mode == "sse":
                    body = (
                        ": heartbeat\n\n"
                        'event: message\n'
                        'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"p":1}}\n\n'
                        'event: message\n'
                        'data: {\n'
                        f'data: "jsonrpc":"2.0","id":{json.dumps(req["id"])},\n'
                        'data: "result":{"ok":true,"via":"sse"}\n'
                        'data: }\n\n'
                    )
                    self._send(200, "text/event-stream", body, extra_headers=extra_headers)
                    return

                resp = {"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True, "via": "json"}}
                self._send(200, "application/json", json.dumps(resp), extra_headers=extra_headers)
                return

            self._send(404, "text/plain", "not found")

        def _send(
            self,
            status: int,
            content_type: str,
            body: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if extra_headers:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            if data:
                self.wfile.write(data)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    return server, f"{base}/mcp", f"{base}/token"


class TestTransport(unittest.TestCase):
    def _build_upstream(
        self,
        mcp_url: str,
        token_url: str,
        initial_token: str,
        max_retries: int = 2,
    ) -> tuple[HttpMcpUpstream, list[float]]:
        config = ProxyConfig(
            upstream_url=mcp_url,
            client_id="demo-client",
            authorize_url="http://127.0.0.1:9999/authorize",
            token_url=token_url,
            token_file=Path("tokens.json"),
            max_retries=max_retries,
            backoff_base_seconds=0.1,
        )
        store = InMemoryTokenStore(
            TokenSet(
                access_token=initial_token,
                expires_at=9_999_999_999.0,
                refresh_token="refresh-tok",
            )
        )
        oauth_client = OAuthClient(config, store)
        sleeps: list[float] = []
        upstream = HttpMcpUpstream(config, oauth_client, sleep=sleeps.append)
        return upstream, sleeps

    def test_parse_sse_multiline_matching_id(self) -> None:
        raw = (
            ": comment\n\n"
            'data: {"jsonrpc":"2.0","id":1,"result":{"n":1}}\n\n'
            "data: {\n"
            'data: "jsonrpc":"2.0","id":2,"result":{"n":2}\n'
            "data: }\n\n"
        )
        parsed = parse_sse_json_rpc(raw, expected_id=2)
        self.assertEqual(parsed, {"jsonrpc": "2.0", "id": 2, "result": {"n": 2}})
        self.assertIsNone(parse_sse_json_rpc(raw, expected_id=99))

    def test_json_response_and_session_propagation(self) -> None:
        state = _MockMcpState()
        server, mcp_url, token_url = _start_mock_servers(state)
        try:
            upstream, _ = self._build_upstream(mcp_url, token_url, "good-token")
            res1 = upstream.send({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            self.assertEqual(res1, {"jsonrpc": "2.0", "id": 1, "result": {"ok": True, "via": "json"}})
            self.assertEqual(upstream.session_id, "sess-42")

            res2 = upstream.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            self.assertEqual(res2, {"jsonrpc": "2.0", "id": 2, "result": {"ok": True, "via": "json"}})
            self.assertEqual(state.session_headers, [None, "sess-42"])
        finally:
            server.shutdown()
            server.server_close()

    def test_sse_response(self) -> None:
        state = _MockMcpState()
        state.mode = "sse"
        server, mcp_url, token_url = _start_mock_servers(state)
        try:
            upstream, _ = self._build_upstream(mcp_url, token_url, "good-token")
            res = upstream.send({"jsonrpc": "2.0", "id": 7, "method": "tools/call"})
            self.assertEqual(res, {"jsonrpc": "2.0", "id": 7, "result": {"ok": True, "via": "sse"}})
        finally:
            server.shutdown()
            server.server_close()

    def test_202_accepted_returns_none(self) -> None:
        state = _MockMcpState()
        server, mcp_url, token_url = _start_mock_servers(state)
        try:
            upstream, _ = self._build_upstream(mcp_url, token_url, "good-token")
            res = upstream.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            self.assertIsNone(res)
        finally:
            server.shutdown()
            server.server_close()

    def test_401_triggers_single_refresh_and_retry(self) -> None:
        state = _MockMcpState()
        server, mcp_url, token_url = _start_mock_servers(state)
        try:
            upstream, _ = self._build_upstream(mcp_url, token_url, "expired-token")
            res = upstream.send({"jsonrpc": "2.0", "id": 10, "method": "ping"})
            self.assertEqual(res, {"jsonrpc": "2.0", "id": 10, "result": {"ok": True, "via": "json"}})
            self.assertEqual(state.refresh_calls, 1)
            self.assertEqual(state.auth_headers, ["Bearer expired-token", "Bearer good-token"])
        finally:
            server.shutdown()
            server.server_close()

    def test_persistent_401_stops_after_one_retry(self) -> None:
        state = _MockMcpState()
        server, mcp_url, token_url = _start_mock_servers(state)
        try:
            # Override token endpoint to keep returning a bad token
            state.current_valid_token = "server-expects-this"
            upstream, _ = self._build_upstream(mcp_url, token_url, "still-bad")
            # Force server to return 401 by changing server's expected token after refresh setup
            original_token = state.current_valid_token

            class AlwaysBadOAuth(OAuthClient):
                def get_valid_access_token(
                    self, *, force_refresh: bool = False, failed_token: str | None = None
                ) -> str:
                    if force_refresh:
                        state.refresh_calls += 1
                    return "always-wrong"

            upstream.oauth_client = AlwaysBadOAuth(
                upstream.config,
                upstream.oauth_client.token_store,
            )
            with self.assertRaises(UpstreamError) as ctx:
                upstream.send({"jsonrpc": "2.0", "id": 11, "method": "ping"})
            self.assertEqual(ctx.exception.status_code, 401)
            self.assertEqual(state.refresh_calls, 1)
            self.assertEqual(state.mcp_calls, 2)
            self.assertEqual(state.current_valid_token, original_token)
        finally:
            server.shutdown()
            server.server_close()

    def test_retry_with_exponential_backoff_on_503_and_429(self) -> None:
        for status_code in (503, 429):
            with self.subTest(status_code=status_code):
                state = _MockMcpState()
                state.transient_status = status_code
                state.transient_failures_left = 2
                server, mcp_url, token_url = _start_mock_servers(state)
                try:
                    upstream, sleeps = self._build_upstream(mcp_url, token_url, "good-token", max_retries=2)
                    res = upstream.send({"jsonrpc": "2.0", "id": 3, "method": "ping"})
                    self.assertEqual(res, {"jsonrpc": "2.0", "id": 3, "result": {"ok": True, "via": "json"}})
                    self.assertEqual(sleeps, [0.1, 0.2])
                    self.assertEqual(state.mcp_calls, 3)
                finally:
                    server.shutdown()
                    server.server_close()


if __name__ == "__main__":
    unittest.main()
