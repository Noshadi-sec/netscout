"""Tests for utility helper functions."""

import unittest
from netscout.utils import (
    port_to_service,
    validate_port_range,
    is_valid_cidr,
    expand_cidr,
    is_valid_ip,
)


class TestPortToService(unittest.TestCase):
    """Test port_to_service function."""

    def test_known_port_ssh(self):
        """Test lookup of known port SSH (22)."""
        self.assertEqual(port_to_service(22), "SSH")

    def test_known_port_http(self):
        """Test lookup of known port HTTP (80)."""
        self.assertEqual(port_to_service(80), "HTTP")

    def test_known_port_https(self):
        """Test lookup of known port HTTPS (443)."""
        self.assertEqual(port_to_service(443), "HTTPS")

    def test_unknown_port(self):
        """Test lookup of unknown port returns 'unknown'."""
        self.assertEqual(port_to_service(54321), "unknown")


class TestValidatePortRange(unittest.TestCase):
    """Test validate_port_range function."""

    def test_range_format(self):
        """Test parsing standard range format 'start-end'."""
        start, end = validate_port_range("1-1024")
        self.assertEqual(start, 1)
        self.assertEqual(end, 1024)

    def test_single_port(self):
        """Test parsing single port."""
        start, end = validate_port_range("22")
        self.assertEqual(start, 22)
        self.assertEqual(end, 22)

    def test_comma_separated_ports(self):
        """Test parsing comma-separated ports."""
        start, end = validate_port_range("22,80,443")
        self.assertEqual(start, 22)
        self.assertEqual(end, 443)

    def test_comma_separated_with_spaces(self):
        """Test parsing comma-separated ports with whitespace."""
        start, end = validate_port_range("22, 80, 443")
        self.assertEqual(start, 22)
        self.assertEqual(end, 443)

    def test_invalid_range_no_hyphen(self):
        """Test invalid format returns error."""
        with self.assertRaises(ValueError):
            validate_port_range("1-2-3")

    def test_invalid_port_not_integer(self):
        """Test non-integer port raises ValueError."""
        with self.assertRaises(ValueError):
            validate_port_range("abc-def")

    def test_port_out_of_range_low(self):
        """Test port below 1 raises ValueError."""
        with self.assertRaises(ValueError):
            validate_port_range("0-100")

    def test_port_out_of_range_high(self):
        """Test port above 65535 raises ValueError."""
        with self.assertRaises(ValueError):
            validate_port_range("1-65536")

    def test_start_greater_than_end(self):
        """Test start > end raises ValueError."""
        with self.assertRaises(ValueError):
            validate_port_range("100-50")


class TestIsValidCidr(unittest.TestCase):
    """Test is_valid_cidr function."""

    def test_valid_cidr_24(self):
        """Test valid /24 CIDR notation."""
        self.assertTrue(is_valid_cidr("192.168.1.0/24"))

    def test_valid_cidr_16(self):
        """Test valid /16 CIDR notation."""
        self.assertTrue(is_valid_cidr("10.0.0.0/16"))

    def test_valid_cidr_32(self):
        """Test valid /32 CIDR notation (single host)."""
        self.assertTrue(is_valid_cidr("192.168.1.1/32"))

    def test_invalid_cidr_no_slash(self):
        """Test CIDR without slash returns False."""
        self.assertFalse(is_valid_cidr("192.168.1.0"))

    def test_invalid_cidr_bad_ip(self):
        """Test invalid IP in CIDR returns False."""
        self.assertFalse(is_valid_cidr("256.256.256.0/24"))

    def test_invalid_cidr_bad_prefix(self):
        """Test invalid prefix length returns False."""
        self.assertFalse(is_valid_cidr("192.168.1.0/33"))

    def test_invalid_cidr_empty_string(self):
        """Test empty string returns False."""
        self.assertFalse(is_valid_cidr(""))


class TestExpandCidr(unittest.TestCase):
    """Test expand_cidr function."""

    def test_expand_cidr_single_host(self):
        """Test expanding /32 CIDR returns one IP."""
        ips = list(expand_cidr("192.168.1.1/32"))
        self.assertEqual(len(ips), 1)
        self.assertEqual(ips[0], "192.168.1.1")

    def test_expand_cidr_small_range(self):
        """Test expanding small CIDR range."""
        ips = list(expand_cidr("192.168.1.0/30"))
        # /30 has 4 IPs, but .0 and .3 are network/broadcast, so 2 usable
        self.assertEqual(len(ips), 2)
        self.assertIn("192.168.1.1", ips)
        self.assertIn("192.168.1.2", ips)

    def test_expand_cidr_invalid_cidr(self):
        """Test invalid CIDR raises ValueError."""
        with self.assertRaises(ValueError):
            list(expand_cidr("192.168.1.0/33"))

    def test_expand_cidr_invalid_type(self):
        """Test non-string CIDR raises TypeError."""
        with self.assertRaises(TypeError):
            list(expand_cidr(None))

    def test_expand_cidr_returns_iterator(self):
        """Test expand_cidr returns an iterator."""
        result = expand_cidr("192.168.1.0/30")
        # Should be an iterator/generator
        self.assertTrue(hasattr(result, '__iter__'))
        self.assertTrue(hasattr(result, '__next__'))


class TestIsValidIp(unittest.TestCase):
    """Test is_valid_ip function."""

    def test_valid_ipv4(self):
        """Test valid IPv4 address."""
        self.assertTrue(is_valid_ip("192.168.1.1"))

    def test_valid_ipv4_localhost(self):
        """Test localhost IPv4."""
        self.assertTrue(is_valid_ip("127.0.0.1"))

    def test_valid_ipv6(self):
        """Test valid IPv6 address."""
        self.assertTrue(is_valid_ip("::1"))

    def test_invalid_ip_too_high(self):
        """Test IP with octet > 255 returns False."""
        self.assertFalse(is_valid_ip("256.256.256.256"))

    def test_invalid_ip_hostname(self):
        """Test hostname returns False."""
        self.assertFalse(is_valid_ip("example.com"))

    def test_invalid_ip_empty_string(self):
        """Test empty string returns False."""
        self.assertFalse(is_valid_ip(""))


if __name__ == "__main__":
    unittest.main()
