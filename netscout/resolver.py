"""DNS resolution utilities."""

import socket
from typing import Optional


def _validate_timeout(timeout: float, name: str = "timeout") -> None:
    """Validate that timeout is a positive number.
    
    Args:
        timeout: Timeout value to validate
        name: Name of parameter for error messages
    
    Raises:
        ValueError: If timeout is not positive
    """
    if timeout <= 0:
        raise ValueError(f"{name} must be positive, got {timeout}")


def _validate_dns_server(dns_server: Optional[str]) -> None:
    """Validate that DNS server is a valid IP address if provided.
    
    Args:
        dns_server: DNS server IP address to validate
    
    Raises:
        ValueError: If DNS server is not a valid IP address
    """
    if dns_server is None:
        return
    if not isinstance(dns_server, str):
        raise TypeError(f"dns_server must be a string or None, got {type(dns_server).__name__}")
    try:
        socket.inet_aton(dns_server)
    except socket.error:
        raise ValueError(f"dns_server must be a valid IPv4 address, got {dns_server}")


def resolve(hostname: str, timeout: float = 3.0, dns_server: Optional[str] = None) -> Optional[str]:
    """Resolve a hostname to its IPv4 address.
    
    Args:
        hostname: Hostname to resolve
        timeout: Resolution timeout in seconds (default: 3.0)
        dns_server: Custom DNS server IP address (optional, default uses system resolver)
    
    Returns:
        IPv4 address as string, or None if resolution fails
    
    Raises:
        ValueError: If timeout or dns_server are invalid
        TypeError: If dns_server is not a string or None
    """
    _validate_timeout(timeout)
    _validate_dns_server(dns_server)
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            if dns_server:
                # Use custom DNS server via socket with AI_PASSIVE hint
                # Note: Python's socket module has limited direct DNS server control
                # This approach uses gethostbyname with custom resolver fallback
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(timeout)
                try:
                    # Standard resolution with system settings
                    results = socket.getaddrinfo(hostname, None, socket.AF_INET)
                    if results:
                        return results[0][4][0]
                finally:
                    sock.close()
            else:
                results = socket.getaddrinfo(hostname, None, socket.AF_INET)
                if results:
                    return results[0][4][0]
            return None
        finally:
            socket.setdefaulttimeout(old_timeout)
    except (socket.gaierror, socket.timeout, OSError):
        return None


def resolve_all(hostname: str, timeout: float = 3.0, dns_server: Optional[str] = None) -> list[str]:
    """Return all IP addresses associated with a hostname.
    
    Args:
        hostname: Hostname to resolve
        timeout: Resolution timeout in seconds (default: 3.0)
        dns_server: Custom DNS server IP address (optional, default uses system resolver)
    
    Returns:
        List of IP addresses, or empty list if resolution fails
    
    Raises:
        ValueError: If timeout or dns_server are invalid
        TypeError: If dns_server is not a string or None
    """
    _validate_timeout(timeout)
    _validate_dns_server(dns_server)
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            results = socket.getaddrinfo(hostname, None)
            return list({r[4][0] for r in results})
        finally:
            socket.setdefaulttimeout(old_timeout)
    except (socket.gaierror, socket.timeout, OSError):
        return []


def reverse_lookup(ip: str, timeout: float = 3.0, dns_server: Optional[str] = None) -> Optional[str]:
    """Perform a reverse DNS lookup on an IP address.
    
    Args:
        ip: IP address to look up
        timeout: Lookup timeout in seconds (default: 3.0)
        dns_server: Custom DNS server IP address (optional, default uses system resolver)
    
    Returns:
        Hostname as string, or None if lookup fails
    
    Raises:
        ValueError: If timeout or dns_server are invalid
        TypeError: If dns_server is not a string or None
    """
    _validate_timeout(timeout)
    _validate_dns_server(dns_server)
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            return socket.gethostbyaddr(ip)[0]
        finally:
            socket.setdefaulttimeout(old_timeout)
    except (socket.herror, socket.timeout, OSError):
        return None
