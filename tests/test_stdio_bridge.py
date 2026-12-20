"""End-to-end tests for StdioMcpBridge over mock HTTP/SSE upstream."""

from __future__ import annotations

import io
import json
import logging
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from mcp_oauth_stdio_proxy.config import ProxyConfig
from mcp_oauth_stdio_proxy.oauth import OAuthClient, OAuthError
from mcp_oauth_stdio_proxy.stdio_bridge import StdioMcpBridge
from mcp_oauth_stdio_proxy.token_store import InMemoryTokenStore, TokenSet
from mcp_oauth_stdio_proxy.transport import HttpMcpUpstream


def _start_echo_mcp_server() -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            msg = json.loads(raw)
            if "id" not in msg:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            reply = json.dumps(
                {"jsonrpc": "2.0", "id": msg["id"], "result": {"echo": msg.get("method")}}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/mcp"


class _FailingAuthUpstream:
    def send(self, message: dict[str, Any]) -> dict[str, Any] | None:
        raise OAuthError("token missing")


class TestStdioBridge(unittest.TestCase):
    def _make_logger(self, stream: io.StringIO) -> logging.Logger:
        logger = logging.getLogger(f"test_bridge_{id(stream)}")
        logger.handlers.clear()
        logger.addHandler(logging.StreamHandler(stream))
        logger.propagate = False
        logger.setLevel(logging.INFO)
        return logger

    def test_end_to_end_request_notification_and_parse_error(self) -> None:
        server, mcp_url = _start_echo_mcp_server()
        try:
            config = ProxyConfig(
                upstream_url=mcp_url,
                client_id="demo-client",
                authorize_url="http://127.0.0.1:9999/authorize",
                token_url="http://127.0.0.1:9999/token",
                token_file=Path("tokens.json"),
            )
            store = InMemoryTokenStore(
                TokenSet(access_token="valid-token", expires_at=9_999_999_999.0)
            )
            upstream = HttpMcpUpstream(config, OAuthClient(config, store))

            stdin = io.StringIO(
                "\n".join(
                    [
                        "",
                        '{"jsonrpc":"2.0","id":1,"method":"initialize"}',
                        '{"jsonrpc":"2.0","method":"notifications/initialized"}',
                        "{bad json",
                        "[1,2,3]",
                        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
                    ]
                )
                + "\n"
            )
            stdout = io.StringIO()
            stderr = io.StringIO()
            bridge = StdioMcpBridge(
                upstream=upstream,
                stdin=stdin,
                stdout=stdout,
                logger=self._make_logger(stderr),
            )
            exit_code = bridge.run()
            self.assertEqual(exit_code, 0)

            lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
            self.assertEqual(len(lines), 4)
            self.assertEqual(lines[0], {"jsonrpc": "2.0", "id": 1, "result": {"echo": "initialize"}})
            self.assertEqual(lines[1]["error"]["code"], -32700)
            self.assertIsNone(lines[1]["id"])
            self.assertEqual(lines[2]["error"]["code"], -32600)
            self.assertIsNone(lines[2]["id"])
            self.assertEqual(lines[3], {"jsonrpc": "2.0", "id": 2, "result": {"echo": "tools/list"}})
        finally:
            server.shutdown()
            server.server_close()

    def test_oauth_error_writes_jsonrpc_error_and_logs_to_stderr_only(self) -> None:
        stdin = io.StringIO(
            '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
            '{"jsonrpc":"2.0","id":"req-9","method":"tools/call"}\n'
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        bridge = StdioMcpBridge(
            upstream=_FailingAuthUpstream(),
            stdin=stdin,
            stdout=stdout,
            logger=self._make_logger(stderr),
        )
        bridge.run()

        out_lines = stdout.getvalue().splitlines()
        self.assertEqual(len(out_lines), 1)
        payload = json.loads(out_lines[0])
        self.assertEqual(payload["id"], "req-9")
        self.assertEqual(payload["error"]["code"], -32001)
        self.assertIn("token missing", payload["error"]["message"])
        self.assertIn("OAuth error", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
