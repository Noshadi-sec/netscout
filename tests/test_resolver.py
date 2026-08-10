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

    def test_resolve_with_invalid_dns_server(self):
        """Test resolve rejects invalid DNS server address."""
        with self.assertRaises(ValueError):
            resolve("localhost", dns_server="invalid.dns.server")

    def test_resolve_with_invalid_dns_server_type(self):
        """Test resolve rejects non-string DNS server."""
        with self.assertRaises(TypeError):
            resolve("localhost", dns_server=12345)

    def test_resolve_all_with_invalid_dns_server(self):
        """Test resolve_all rejects invalid DNS server address."""
        with self.assertRaises(ValueError):
            resolve_all("localhost", dns_server="256.256.256.256")

    def test_reverse_lookup_with_invalid_dns_server(self):
        """Test reverse_lookup rejects invalid DNS server address."""
        with self.assertRaises(ValueError):
            reverse_lookup("127.0.0.1", dns_server="invalid")

    def test_resolve_timeout_validation(self):
        """Test resolve validates timeout is positive."""
        with self.assertRaises(ValueError):
            resolve("localhost", timeout=0)
        with self.assertRaises(ValueError):
            resolve("localhost", timeout=-1.0)


if __name__ == "__main__":
    unittest.main()
