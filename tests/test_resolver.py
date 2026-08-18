"""Tests for DNS resolver utilities."""

import unittest
from netscout.resolver import resolve, resolve_all, reverse_lookup


class TestResolver(unittest.TestCase):

    def test_resolve_known_host(self):
        ip = resolve("localhost")
        self.assertIn(ip, ("127.0.0.1", "::1"))

    def test_resolve_invalid_host(self):
        result = resolve("this.hostname.does.not.exist.invalid")
        self.assertIsNone(result)

    def test_resolve_all_returns_list(self):
        results = resolve_all("localhost")
        self.assertIsInstance(results, list)

    def test_resolve_timeout_validation(self):
        """Test resolve validates timeout is positive."""
        with self.assertRaises(ValueError):
            resolve("localhost", timeout=0)
        with self.assertRaises(ValueError):
            resolve("localhost", timeout=-1.0)

    def test_resolve_all_timeout_validation(self):
        """Test resolve_all validates timeout is positive."""
        with self.assertRaises(ValueError):
            resolve_all("localhost", timeout=0)
        with self.assertRaises(ValueError):
            resolve_all("localhost", timeout=-1.0)

    def test_reverse_lookup_timeout_validation(self):
        """Test reverse_lookup validates timeout is positive."""
        with self.assertRaises(ValueError):
            reverse_lookup("127.0.0.1", timeout=0)
        with self.assertRaises(ValueError):
            reverse_lookup("127.0.0.1", timeout=-1.0)


if __name__ == "__main__":
    unittest.main()
