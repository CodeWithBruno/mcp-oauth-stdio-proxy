"""Tests for TokenSet expiry semantics and FileTokenStore/InMemoryTokenStore."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from mcp_oauth_stdio_proxy.token_store import (
    FileTokenStore,
    InMemoryTokenStore,
    TokenSet,
    TokenStoreError,
)


class TestTokenStore(unittest.TestCase):
    def test_token_expiration_with_leeway(self) -> None:
        tokens = TokenSet(access_token="tok", expires_at=1000.0, refresh_token="ref")
        self.assertFalse(tokens.is_expired(leeway_seconds=60, now=939.0))
        self.assertTrue(tokens.is_expired(leeway_seconds=60, now=940.0))
        self.assertTrue(tokens.is_expired(leeway_seconds=0, now=1000.0))
        self.assertFalse(tokens.is_expired(leeway_seconds=0, now=999.9))

    def test_file_store_atomic_round_trip_and_clear(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "nested" / "tokens.json"
            store = FileTokenStore(path)
            self.assertIsNone(store.load())

            original = TokenSet(
                access_token="access-1",
                expires_at=2000.5,
                token_type="Bearer",
                refresh_token="refresh-1",
                scope="mcp:read",
            )
            store.save(original)
            loaded = store.load()
            self.assertEqual(loaded, original)

            updated = TokenSet(
                access_token="access-2",
                expires_at=3000.0,
                refresh_token="refresh-2",
            )
            store.save(updated)
            self.assertEqual(store.load(), updated)

            # No leftover temporary files
            siblings = [p.name for p in path.parent.iterdir()]
            self.assertEqual(siblings, ["tokens.json"])

            store.clear()
            self.assertFalse(path.exists())
            self.assertIsNone(store.load())
            # Clearing a missing file is idempotent
            store.clear()

    def test_file_store_corrupted_json_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "tokens.json"
            path.write_text("{not valid json", encoding="utf-8")
            store = FileTokenStore(path)
            with self.assertRaises(TokenStoreError):
                store.load()

    def test_file_store_missing_fields_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "tokens.json"
            path.write_text('{"access_token": ""}', encoding="utf-8")
            store = FileTokenStore(path)
            with self.assertRaises(TokenStoreError):
                store.load()

    def test_in_memory_store(self) -> None:
        store = InMemoryTokenStore()
        self.assertIsNone(store.load())
        tokens = TokenSet(access_token="mem-tok", expires_at=500.0)
        store.save(tokens)
        self.assertEqual(store.load(), tokens)
        store.clear()
        self.assertIsNone(store.load())


if __name__ == "__main__":
    unittest.main()
