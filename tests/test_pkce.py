"""Tests for RFC 7636 PKCE helpers and authorization URL generation."""

from __future__ import annotations

import string
import unittest
from urllib.parse import parse_qs, urlparse

from mcp_oauth_stdio_proxy.pkce import (
    build_authorization_url,
    derive_code_challenge,
    generate_code_verifier,
    generate_state,
)

_UNRESERVED = set(string.ascii_letters + string.digits + "-._~")


class TestPkce(unittest.TestCase):
    def test_rfc7636_appendix_b_vector(self) -> None:
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        self.assertEqual(derive_code_challenge(verifier), expected)

    def test_verifier_length_and_charset(self) -> None:
        verifier = generate_code_verifier(64)
        self.assertEqual(len(verifier), 64)
        self.assertTrue(set(verifier).issubset(_UNRESERVED))

        self.assertEqual(len(generate_code_verifier(43)), 43)
        self.assertEqual(len(generate_code_verifier(128)), 128)

        with self.assertRaises(ValueError):
            generate_code_verifier(42)
        with self.assertRaises(ValueError):
            generate_code_verifier(129)

    def test_derive_code_challenge_bounds(self) -> None:
        with self.assertRaises(ValueError):
            derive_code_challenge("short")
        with self.assertRaises(ValueError):
            derive_code_challenge("a" * 129)

    def test_generate_state_entropy(self) -> None:
        state_a = generate_state(32)
        state_b = generate_state(32)
        self.assertNotEqual(state_a, state_b)
        self.assertGreaterEqual(len(state_a), 32)
        with self.assertRaises(ValueError):
            generate_state(8)

    def test_build_authorization_url(self) -> None:
        url = build_authorization_url(
            authorize_url="https://auth.example.com/oauth/authorize?prompt=consent",
            client_id="demo-client",
            redirect_uri="http://127.0.0.1:8765/callback",
            code_challenge="challenge123",
            state="state456",
            scopes=("mcp:read", "mcp:write"),
        )
        parsed = urlparse(url)
        query = parse_qs(parsed.query)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "auth.example.com")
        self.assertEqual(query["prompt"], ["consent"])
        self.assertEqual(query["response_type"], ["code"])
        self.assertEqual(query["client_id"], ["demo-client"])
        self.assertEqual(query["redirect_uri"], ["http://127.0.0.1:8765/callback"])
        self.assertEqual(query["code_challenge"], ["challenge123"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["state"], ["state456"])
        self.assertEqual(query["scope"], ["mcp:read mcp:write"])


if __name__ == "__main__":
    unittest.main()
