"""OAuth 2.0/PKCE client with single-flight refresh and loopback callback server."""

from __future__ import annotations

import hmac
import json
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen

from .config import ProxyConfig
from .token_store import TokenSet, TokenStore


class OAuthError(RuntimeError):
    """Raised when an OAuth authorization or token operation fails."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.status_code = status_code


def _extract_oauth_error(body: str) -> tuple[str | None, str]:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return None, body.strip() or "Unknown OAuth error"
    if isinstance(parsed, dict):
        code = parsed.get("error")
        desc = parsed.get("error_description") or code or "OAuth request failed"
        return (code if isinstance(code, str) else None), str(desc)
    return None, "OAuth request failed"


class OAuthClient:
    """Manages OAuth 2.0 authorization code exchange and thread-safe token refresh."""

    def __init__(
        self,
        config: ProxyConfig,
        token_store: TokenStore,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.token_store = token_store
        self._clock = clock
        self._refresh_lock = threading.Lock()

    def _post_token_form(self, form_data: dict[str, str]) -> dict[str, object]:
        encoded = urlencode(form_data).encode("utf-8")
        request = Request(
            self.config.token_url,
            data=encoded,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
        )
        try:
            with urlopen(request, timeout=self.config.timeout_seconds) as response:
                raw_body = response.read().decode("utf-8", errors="replace")
        except HTTPError as exc:
            raw_body = exc.read().decode("utf-8", errors="replace")
            error_code, detail = _extract_oauth_error(raw_body)
            raise OAuthError(
                f"Token endpoint returned HTTP {exc.code}: {detail}",
                error_code=error_code,
                status_code=exc.code,
            ) from exc
        except URLError as exc:
            raise OAuthError(f"Failed to reach token endpoint: {exc.reason}") from exc

        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise OAuthError("Token endpoint returned invalid JSON.") from exc

        if not isinstance(payload, dict):
            raise OAuthError("Token endpoint response must be a JSON object.")
        if "error" in payload:
            code = payload.get("error")
            detail = payload.get("error_description") or code or "OAuth error"
            raise OAuthError(
                f"OAuth token error: {detail}",
                error_code=code if isinstance(code, str) else None,
            )
        return payload

    def _build_token_set(
        self,
        payload: dict[str, object],
        *,
        fallback_refresh_token: str | None = None,
        fallback_scope: str | None = None,
    ) -> TokenSet:
        access_token = payload.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise OAuthError("Token endpoint response is missing 'access_token'.")

        expires_in_raw = payload.get("expires_in", 3600)
        if not isinstance(expires_in_raw, (int, float)) or isinstance(expires_in_raw, bool):
            raise OAuthError("Token endpoint response has invalid 'expires_in'.")
        expires_in = max(0.0, float(expires_in_raw))

        token_type = payload.get("token_type", "Bearer")
        if not isinstance(token_type, str) or not token_type:
            token_type = "Bearer"

        refresh_raw = payload.get("refresh_token")
        if refresh_raw is None:
            refresh_token = fallback_refresh_token
        elif isinstance(refresh_raw, str) and refresh_raw:
            refresh_token = refresh_raw
        else:
            raise OAuthError("Token endpoint response has invalid 'refresh_token'.")

        scope_raw = payload.get("scope")
        scope = scope_raw if isinstance(scope_raw, str) else fallback_scope

        return TokenSet(
            access_token=access_token,
            expires_at=self._clock() + expires_in,
            token_type=token_type,
            refresh_token=refresh_token,
            scope=scope,
        )

    def exchange_code(self, code: str, code_verifier: str, redirect_uri: str) -> TokenSet:
        """Exchange an authorization code and PKCE verifier for a TokenSet."""
        payload = self._post_token_form(
            {
                "grant_type": "authorization_code",
                "client_id": self.config.client_id,
                "code": code,
                "code_verifier": code_verifier,
                "redirect_uri": redirect_uri,
            }
        )
        tokens = self._build_token_set(payload)
        self.token_store.save(tokens)
        return tokens

    def refresh_tokens(
        self,
        refresh_token: str,
        *,
        fallback_scope: str | None = None,
    ) -> TokenSet:
        """Refresh an access token, preserving the prior refresh_token if omitted (RFC 6749 §6)."""
        payload = self._post_token_form(
            {
                "grant_type": "refresh_token",
                "client_id": self.config.client_id,
                "refresh_token": refresh_token,
            }
        )
        tokens = self._build_token_set(
            payload,
            fallback_refresh_token=refresh_token,
            fallback_scope=fallback_scope,
        )
        self.token_store.save(tokens)
        return tokens

    def get_valid_access_token(
        self,
        *,
        force_refresh: bool = False,
        failed_token: str | None = None,
    ) -> str:
        """Return a valid access token, performing single-flight refresh when required."""
        now = self._clock()
        current = self.token_store.load()
        if current is None:
            raise OAuthError("No OAuth tokens found. Run 'mcp-oauth-proxy login' first.")

        needs_refresh = current.is_expired(self.config.refresh_leeway_seconds, now=now) or (
            force_refresh and (failed_token is None or current.access_token == failed_token)
        )
        if not needs_refresh:
            return current.access_token

        with self._refresh_lock:
            now = self._clock()
            latest = self.token_store.load()
            if latest is None:
                raise OAuthError("No OAuth tokens found. Run 'mcp-oauth-proxy login' first.")

            still_needs_refresh = latest.is_expired(self.config.refresh_leeway_seconds, now=now) or (
                force_refresh and (failed_token is None or latest.access_token == failed_token)
            )
            if not still_needs_refresh:
                return latest.access_token

            if not latest.refresh_token:
                raise OAuthError(
                    "Access token expired or rejected and no refresh_token is available. "
                    "Run 'mcp-oauth-proxy login' to re-authenticate."
                )

            refreshed = self.refresh_tokens(latest.refresh_token, fallback_scope=latest.scope)
            return refreshed.access_token


class _CallbackState:
    def __init__(self, expected_state: str, expected_path: str) -> None:
        self.expected_state = expected_state
        self.expected_path = expected_path
        self.code: str | None = None
        self.error: OAuthError | None = None
        self.done = threading.Event()


class LoopbackCallbackServer:
    """One-shot loopback HTTP server capturing an OAuth authorization code safely."""

    def __init__(self, expected_state: str, host: str = "127.0.0.1", port: int = 8765, path: str = "/callback") -> None:
        self._state = _CallbackState(expected_state=expected_state, expected_path=path)
        self._host = host
        self._requested_port = port
        self._server: HTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("LoopbackCallbackServer is not started.")
        return int(self._server.server_address[1])

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        state = self._state

        class CallbackHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path != state.expected_path:
                    self._send_text(404, "Not found.")
                    return

                params = parse_qs(parsed.query)
                returned_state = params.get("state", [""])[0]
                if not hmac.compare_digest(returned_state, state.expected_state):
                    state.error = OAuthError(
                        "OAuth callback state mismatch (possible CSRF attempt).",
                        error_code="invalid_state",
                    )
                    self._send_text(400, "Invalid state parameter. You may close this tab.")
                    state.done.set()
                    return

                error_values = params.get("error")
                if error_values:
                    err_code = error_values[0]
                    err_desc = params.get("error_description", [err_code])[0]
                    state.error = OAuthError(f"Authorization failed: {err_desc}", error_code=err_code)
                    self._send_text(400, "Authorization failed. You may close this tab.")
                    state.done.set()
                    return

                code_values = params.get("code")
                if not code_values or not code_values[0]:
                    state.error = OAuthError("OAuth callback missing authorization code.", error_code="missing_code")
                    self._send_text(400, "Missing authorization code. You may close this tab.")
                    state.done.set()
                    return

                state.code = code_values[0]
                self._send_text(200, "Authorization complete. You may close this tab.")
                state.done.set()

            def _send_text(self, status: int, message: str) -> None:
                body = message.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        return CallbackHandler

    def __enter__(self) -> LoopbackCallbackServer:
        server = HTTPServer((self._host, self._requested_port), self._make_handler())
        server.timeout = 0.2
        self._server = server
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def _serve(self) -> None:
        assert self._server is not None
        while not self._state.done.is_set():
            self._server.handle_request()

    def wait_for_code(self, timeout_seconds: float = 120.0) -> str:
        """Block until the callback delivers a validated authorization code or times out."""
        if not self._state.done.wait(timeout=timeout_seconds):
            raise OAuthError("Timed out waiting for OAuth loopback callback.", error_code="timeout")
        if self._state.error is not None:
            raise self._state.error
        assert self._state.code is not None
        return self._state.code

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self._state.done.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._server is not None:
            self._server.server_close()
            self._server = None
