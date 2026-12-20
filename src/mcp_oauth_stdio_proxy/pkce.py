"""RFC 7636 PKCE helpers and OAuth 2.0 authorization URL construction."""

from __future__ import annotations

import base64
import hashlib
import secrets
import string
from collections.abc import Sequence
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

_UNRESERVED_CHARS = string.ascii_letters + string.digits + "-._~"
_MIN_VERIFIER_LEN = 43
_MAX_VERIFIER_LEN = 128


def generate_code_verifier(length: int = 64) -> str:
    """Generate a cryptographically random PKCE code_verifier (RFC 7636 §4.1)."""
    if not (_MIN_VERIFIER_LEN <= length <= _MAX_VERIFIER_LEN):
        raise ValueError(
            f"code_verifier length must be between {_MIN_VERIFIER_LEN} and {_MAX_VERIFIER_LEN}, got {length}."
        )
    return "".join(secrets.choice(_UNRESERVED_CHARS) for _ in range(length))


def derive_code_challenge(code_verifier: str) -> str:
    """Derive an S256 PKCE code_challenge from a code_verifier (RFC 7636 §4.2)."""
    if not (_MIN_VERIFIER_LEN <= len(code_verifier) <= _MAX_VERIFIER_LEN):
        raise ValueError(
            f"code_verifier length must be between {_MIN_VERIFIER_LEN} and {_MAX_VERIFIER_LEN}, "
            f"got {len(code_verifier)}."
        )
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_state(nbytes: int = 32) -> str:
    """Generate a URL-safe opaque CSRF state value."""
    if nbytes < 16:
        raise ValueError(f"state entropy must be at least 16 bytes, got {nbytes}.")
    return secrets.token_urlsafe(nbytes)


def build_authorization_url(
    authorize_url: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    state: str,
    scopes: Sequence[str] = (),
) -> str:
    """Construct an OAuth 2.0 authorization code + PKCE (S256) URL."""
    parsed = urlparse(authorize_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params.update(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
        }
    )
    scope_str = " ".join(s.strip() for s in scopes if s.strip())
    if scope_str:
        params["scope"] = scope_str
    return urlunparse(parsed._replace(query=urlencode(params)))
