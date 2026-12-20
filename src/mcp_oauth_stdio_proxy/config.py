"""Configuration loading and strict validation for mcp-oauth-stdio-proxy."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class ConfigError(ValueError):
    """Raised when proxy configuration is missing or invalid."""


def _default_token_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "mcp-oauth-stdio-proxy" / "tokens.json"
    return Path.home() / ".config" / "mcp-oauth-stdio-proxy" / "tokens.json"


def _validate_http_url(name: str, value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ConfigError(f"{name} must not be empty.")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ConfigError(f"{name} must be a valid http:// or https:// URL, got {value!r}.")
    return cleaned


def _parse_int(name: str, raw: str | None, default: int) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}.") from exc


def _parse_float(name: str, raw: str | None, default: float) -> float:
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got {raw!r}.") from exc


def _parse_scopes(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(part for part in raw.replace(",", " ").split() if part)


@dataclass(frozen=True)
class ProxyConfig:
    """Validated runtime configuration for OAuth 2.0/PKCE and upstream HTTP transport."""

    upstream_url: str
    client_id: str
    authorize_url: str
    token_url: str
    scopes: tuple[str, ...] = ()
    redirect_host: str = "127.0.0.1"
    redirect_port: int = 8765
    redirect_path: str = "/callback"
    token_file: Path = Path.home() / ".config" / "mcp-oauth-stdio-proxy" / "tokens.json"
    timeout_seconds: float = 30.0
    refresh_leeway_seconds: int = 60
    max_retries: int = 2
    backoff_base_seconds: float = 0.25

    def __post_init__(self) -> None:
        object.__setattr__(self, "upstream_url", _validate_http_url("upstream_url", self.upstream_url))
        object.__setattr__(self, "authorize_url", _validate_http_url("authorize_url", self.authorize_url))
        object.__setattr__(self, "token_url", _validate_http_url("token_url", self.token_url))

        client_id = self.client_id.strip()
        if not client_id:
            raise ConfigError("client_id must not be empty.")
        object.__setattr__(self, "client_id", client_id)

        host = self.redirect_host.strip().lower()
        if host not in _ALLOWED_LOOPBACK_HOSTS:
            allowed = ", ".join(sorted(_ALLOWED_LOOPBACK_HOSTS))
            raise ConfigError(f"redirect_host must be a loopback address ({allowed}), got {self.redirect_host!r}.")
        object.__setattr__(self, "redirect_host", host)

        if not (0 <= self.redirect_port <= 65535):
            raise ConfigError(f"redirect_port must be between 0 and 65535, got {self.redirect_port}.")

        if not self.redirect_path.startswith("/"):
            raise ConfigError(f"redirect_path must start with '/', got {self.redirect_path!r}.")

        if not isinstance(self.token_file, Path):
            object.__setattr__(self, "token_file", Path(self.token_file))

        if self.timeout_seconds <= 0:
            raise ConfigError(f"timeout_seconds must be positive, got {self.timeout_seconds}.")

        if self.refresh_leeway_seconds < 0:
            raise ConfigError(
                f"refresh_leeway_seconds must be non-negative, got {self.refresh_leeway_seconds}."
            )

        if self.max_retries < 0:
            raise ConfigError(f"max_retries must be non-negative, got {self.max_retries}.")

        if self.backoff_base_seconds < 0:
            raise ConfigError(f"backoff_base_seconds must be non-negative, got {self.backoff_base_seconds}.")

    def redirect_uri(self, port: int | None = None) -> str:
        """Build the loopback redirect URI for the given (or configured) port."""
        effective_port = self.redirect_port if port is None else port
        host = f"[{self.redirect_host}]" if ":" in self.redirect_host else self.redirect_host
        return f"http://{host}:{effective_port}{self.redirect_path}"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ProxyConfig:
        """Construct and validate a ProxyConfig from environment variables."""
        source = os.environ if env is None else env

        def _require(name: str) -> str:
            val = source.get(name, "").strip()
            if not val:
                raise ConfigError(f"Missing required environment variable: {name}")
            return val

        token_file_raw = source.get("MCP_OAUTH_TOKEN_FILE", "").strip()
        token_file = Path(token_file_raw).expanduser() if token_file_raw else _default_token_path()

        return cls(
            upstream_url=_require("MCP_UPSTREAM_URL"),
            client_id=_require("MCP_OAUTH_CLIENT_ID"),
            authorize_url=_require("MCP_OAUTH_AUTHORIZE_URL"),
            token_url=_require("MCP_OAUTH_TOKEN_URL"),
            scopes=_parse_scopes(source.get("MCP_OAUTH_SCOPES")),
            redirect_host=source.get("MCP_OAUTH_REDIRECT_HOST", "127.0.0.1"),
            redirect_port=_parse_int("MCP_OAUTH_REDIRECT_PORT", source.get("MCP_OAUTH_REDIRECT_PORT"), 8765),
            redirect_path=source.get("MCP_OAUTH_REDIRECT_PATH", "/callback"),
            token_file=token_file,
            timeout_seconds=_parse_float("MCP_TIMEOUT_SECONDS", source.get("MCP_TIMEOUT_SECONDS"), 30.0),
            refresh_leeway_seconds=_parse_int(
                "MCP_REFRESH_LEEWAY_SECONDS", source.get("MCP_REFRESH_LEEWAY_SECONDS"), 60
            ),
            max_retries=_parse_int("MCP_MAX_RETRIES", source.get("MCP_MAX_RETRIES"), 2),
            backoff_base_seconds=_parse_float(
                "MCP_BACKOFF_BASE_SECONDS", source.get("MCP_BACKOFF_BASE_SECONDS"), 0.25
            ),
        )
