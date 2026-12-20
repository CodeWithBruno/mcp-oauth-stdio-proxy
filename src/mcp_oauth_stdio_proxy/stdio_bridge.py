"""Stdio line-delimited JSON-RPC bridge for MCP clients."""

from __future__ import annotations

import json
import logging
import sys
from typing import Any, Protocol, TextIO

from .oauth import OAuthError
from .transport import UpstreamError

_JSONRPC_PARSE_ERROR = -32700
_JSONRPC_INVALID_REQUEST = -32600
_JSONRPC_AUTH_ERROR = -32001
_JSONRPC_UPSTREAM_ERROR = -32002


class UpstreamTransport(Protocol):
    """Minimal protocol implemented by HTTP/SSE upstream transports."""

    def send(self, message: dict[str, Any]) -> dict[str, Any] | None: ...


def _default_logger() -> logging.Logger:
    logger = logging.getLogger("mcp_oauth_stdio_proxy")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    logger.propagate = False
    logger.setLevel(logging.INFO)
    return logger


def _json_rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": code,
            "message": message,
        },
    }


class StdioMcpBridge:
    """Reads JSON-RPC messages from stdin, forwards them upstream, and writes replies to stdout."""

    def __init__(
        self,
        upstream: UpstreamTransport,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.upstream = upstream
        self.stdin = sys.stdin if stdin is None else stdin
        self.stdout = sys.stdout if stdout is None else stdout
        self.logger = _default_logger() if logger is None else logger

    def _write_message(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        self.stdout.write(line + "\n")
        self.stdout.flush()

    def handle_line(self, raw_line: str) -> None:
        """Process a single line of JSON-RPC input from stdin."""
        line = raw_line.strip()
        if not line:
            return

        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            self._write_message(_json_rpc_error(None, _JSONRPC_PARSE_ERROR, "Parse error"))
            return

        if not isinstance(payload, dict):
            self._write_message(_json_rpc_error(None, _JSONRPC_INVALID_REQUEST, "Invalid Request"))
            return

        is_notification = "id" not in payload
        req_id = payload.get("id")

        try:
            response = self.upstream.send(payload)
        except OAuthError as exc:
            self.logger.error("OAuth error forwarding message: %s", exc)
            if not is_notification:
                self._write_message(_json_rpc_error(req_id, _JSONRPC_AUTH_ERROR, str(exc)))
            return
        except UpstreamError as exc:
            self.logger.error("Upstream error forwarding message: %s", exc)
            if not is_notification:
                self._write_message(_json_rpc_error(req_id, _JSONRPC_UPSTREAM_ERROR, str(exc)))
            return

        if not is_notification and response is not None:
            self._write_message(response)

    def run(self) -> int:
        """Run the bridge loop until stdin reaches EOF."""
        for raw_line in self.stdin:
            self.handle_line(raw_line)
        return 0
