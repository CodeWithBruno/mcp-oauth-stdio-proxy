"""Token persistence abstractions with atomic file storage and thread-safe memory store."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class TokenStoreError(RuntimeError):
    """Raised when stored token data cannot be read or written safely."""


@dataclass(frozen=True)
class TokenSet:
    """OAuth 2.0 token bundle persisted between proxy invocations."""

    access_token: str
    expires_at: float
    token_type: str = "Bearer"
    refresh_token: str | None = None
    scope: str | None = None

    def is_expired(self, leeway_seconds: int = 60, now: float | None = None) -> bool:
        """Return True if the token is expired or within leeway_seconds of expiring."""
        current = time.time() if now is None else now
        return current >= (self.expires_at - leeway_seconds)

    def to_dict(self) -> dict[str, Any]:
        """Serialize token fields into a JSON-compatible dictionary."""
        return {
            "access_token": self.access_token,
            "expires_at": self.expires_at,
            "token_type": self.token_type,
            "refresh_token": self.refresh_token,
            "scope": self.scope,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TokenSet:
        """Deserialize and validate a TokenSet from a dictionary."""
        access_token = data.get("access_token")
        expires_at = data.get("expires_at")
        if not isinstance(access_token, str) or not access_token:
            raise TokenStoreError("Stored token is missing a valid 'access_token'.")
        if not isinstance(expires_at, (int, float)) or isinstance(expires_at, bool):
            raise TokenStoreError("Stored token is missing a numeric 'expires_at'.")

        token_type = data.get("token_type", "Bearer")
        if not isinstance(token_type, str) or not token_type:
            token_type = "Bearer"

        refresh_token = data.get("refresh_token")
        if refresh_token is not None and not isinstance(refresh_token, str):
            raise TokenStoreError("Stored token field 'refresh_token' must be a string or null.")

        scope = data.get("scope")
        if scope is not None and not isinstance(scope, str):
            raise TokenStoreError("Stored token field 'scope' must be a string or null.")

        return cls(
            access_token=access_token,
            expires_at=float(expires_at),
            token_type=token_type,
            refresh_token=refresh_token,
            scope=scope,
        )


class TokenStore(ABC):
    """Abstract persistence backend for OAuth tokens."""

    @abstractmethod
    def load(self) -> TokenSet | None:
        """Load the stored TokenSet, or return None if absent."""

    @abstractmethod
    def save(self, tokens: TokenSet) -> None:
        """Persist the provided TokenSet."""

    @abstractmethod
    def clear(self) -> None:
        """Remove any persisted TokenSet."""


class InMemoryTokenStore(TokenStore):
    """Thread-safe in-memory token store intended for tests and ephemeral sessions."""

    def __init__(self, initial: TokenSet | None = None) -> None:
        self._lock = threading.Lock()
        self._tokens = initial

    def load(self) -> TokenSet | None:
        with self._lock:
            return self._tokens

    def save(self, tokens: TokenSet) -> None:
        with self._lock:
            self._tokens = tokens

    def clear(self) -> None:
        with self._lock:
            self._tokens = None


class FileTokenStore(TokenStore):
    """Atomic JSON file token store with restrictive POSIX permissions."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> TokenSet | None:
        if not self.path.exists():
            return None
        try:
            raw = self.path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            raise TokenStoreError(f"Failed to read token file {self.path}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise TokenStoreError(f"Token file {self.path} must contain a JSON object.")
        return TokenSet.from_dict(parsed)

    def save(self, tokens: TokenSet) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(tokens.to_dict(), indent=2, sort_keys=True) + "\n"
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                dir=str(self.path.parent),
            )
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.path)
            if os.name != "nt":
                os.chmod(self.path, 0o600)
        except OSError as exc:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise TokenStoreError(f"Failed to write token file {self.path}: {exc}") from exc

    def clear(self) -> None:
        try:
            self.path.unlink(missing_ok=True)
        except OSError as exc:
            raise TokenStoreError(f"Failed to delete token file {self.path}: {exc}") from exc
