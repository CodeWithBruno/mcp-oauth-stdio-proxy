"""HTTP/SSE upstream MCP transport with session tracking, 401 refresh, and retry backoff."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .config import ProxyConfig
from .oauth import OAuthClient

_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


class UpstreamError(RuntimeError):
    """Raised when an upstream MCP server request fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        detail: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.detail = detail


def parse_sse_json_rpc(body: str, expected_id: Any = None) -> dict[str, Any] | None:
    """Parse JSON-RPC payloads from an SSE response body.

    Supports single- and multi-line ``data:`` events. When ``expected_id`` is provided,
    returns the first parsed JSON-RPC object whose ``id`` matches; otherwise returns
    the last valid JSON-RPC object found.
    """
    events: list[str] = []
    current_data: list[str] = []

    for raw_line in body.splitlines():
        line = raw_line.rstrip("\r")
        if line == "":
            if current_data:
                events.append("\n".join(current_data))
                current_data = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            value = line[5:]
            if value.startswith(" "):
                value = value[1:]
            current_data.append(value)

    if current_data:
        events.append("\n".join(current_data))

    parsed_messages: list[dict[str, Any]] = []
    for event_data in events:
        stripped = event_data.strip()
        if not stripped or stripped == "[DONE]":
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            parsed_messages.append(obj)

    if not parsed_messages:
        return None

    if expected_id is not None:
        for msg in parsed_messages:
            if msg.get("id") == expected_id:
                return msg
        return None

    return parsed_messages[-1]


class HttpMcpUpstream:
    """Sends JSON-RPC messages to an OAuth-protected Streamable HTTP/SSE MCP server."""

    def __init__(
        self,
        config: ProxyConfig,
        oauth_client: OAuthClient,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self.oauth_client = oauth_client
        self._sleep = sleep
        self._session_lock = threading.Lock()
        self._session_id: str | None = None

    @property
    def session_id(self) -> str | None:
        with self._session_lock:
            return self._session_id

    def _update_session_id(self, headers: Any) -> None:
        header_val = headers.get("Mcp-Session-Id") if headers is not None else None
        if header_val and isinstance(header_val, str):
            with self._session_lock:
                self._session_id = header_val.strip()

    def _build_headers(self, access_token: str) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        session_id = self.session_id
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        return headers

    def _decode_response(
        self,
        status_code: int,
        content_type: str,
        raw_body: str,
        expected_id: Any,
    ) -> dict[str, Any] | None:
        if status_code in (202, 204) or not raw_body.strip():
            return None

        lower_ct = content_type.lower()
        if "text/event-stream" in lower_ct:
            parsed = parse_sse_json_rpc(raw_body, expected_id=expected_id)
            if parsed is None and expected_id is not None:
                raise UpstreamError(
                    "SSE response did not contain a matching JSON-RPC message.",
                    status_code=status_code,
                    detail=raw_body[:300],
                )
            return parsed

        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise UpstreamError(
                f"Upstream returned invalid JSON (HTTP {status_code}).",
                status_code=status_code,
                detail=raw_body[:300],
            ) from exc

        if not isinstance(payload, dict):
            raise UpstreamError(
                "Upstream JSON-RPC response must be an object.",
                status_code=status_code,
                detail=raw_body[:300],
            )
        return payload

    def send(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Send a JSON-RPC message to the upstream MCP server and return the parsed reply."""
        body_bytes = json.dumps(message, separators=(",", ":")).encode("utf-8")
        expected_id = message.get("id") if "id" in message else None

        access_token = self.oauth_client.get_valid_access_token()
        auth_retried = False
        transient_attempts = 0

        while True:
            request = Request(
                self.config.upstream_url,
                data=body_bytes,
                method="POST",
                headers=self._build_headers(access_token),
            )
            try:
                with urlopen(request, timeout=self.config.timeout_seconds) as response:
                    self._update_session_id(response.headers)
                    status_code = response.getcode() or 200
                    content_type = response.headers.get("Content-Type", "")
                    raw_body = response.read().decode("utf-8", errors="replace")
                    return self._decode_response(status_code, content_type, raw_body, expected_id)
            except HTTPError as exc:
                self._update_session_id(exc.headers)
                error_body = exc.read().decode("utf-8", errors="replace")

                if exc.code == 401 and not auth_retried:
                    auth_retried = True
                    access_token = self.oauth_client.get_valid_access_token(
                        force_refresh=True,
                        failed_token=access_token,
                    )
                    continue

                if exc.code in _RETRYABLE_STATUS_CODES and transient_attempts < self.config.max_retries:
                    delay = self.config.backoff_base_seconds * (2 ** transient_attempts)
                    transient_attempts += 1
                    self._sleep(delay)
                    continue

                raise UpstreamError(
                    f"Upstream MCP server returned HTTP {exc.code}.",
                    status_code=exc.code,
                    detail=error_body[:500],
                ) from exc
            except URLError as exc:
                if transient_attempts < self.config.max_retries:
                    delay = self.config.backoff_base_seconds * (2 ** transient_attempts)
                    transient_attempts += 1
                    self._sleep(delay)
                    continue
                raise UpstreamError(
                    f"Failed to reach upstream MCP server: {exc.reason}",
                    detail=str(exc.reason),
                ) from exc
