"""Utility helpers for netscout."""

import ipaddress
from typing import Iterator, Tuple


COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB",
    # Additional common services
    1433: "MSSQL", 3128: "Squid", 5900: "VNC", 5984: "CouchDB",
    6389: "Memcached", 7001: "Cassandra", 8000: "HTTP-Alt",
    8001: "HTTP-Alt", 8008: "HTTP", 8888: "HTTP-Alt",
    9000: "PHP-FPM", 9200: "Elasticsearch", 9300: "Elasticsearch",
    11211: "Memcached", 27015: "Steam", 50000: "SAP",
    # Uncommon but important
    135: "RPC", 139: "NetBIOS", 161: "SNMP", 162: "SNMP-Trap",
    389: "LDAP", 636: "LDAPS", 873: "Rsync", 993: "IMAPS",
    995: "POP3S", 1521: "Oracle", 2049: "NFS", 3690: "SVN",
    4369: "EPMD", 5060: "SIP", 5061: "SIP-TLS", 5432: "PostgreSQL",
}


def port_to_service(port: int) -> str:
    """Return the common service name for a well-known port.
    
    Args:
        port: Port number to look up
    
    Returns:
        Service name string, or 'unknown' if not recognized
    """
    return COMMON_PORTS.get(port, "unknown")


def _parse_port_list(port_spec: str) -> list[int]:
    """Parse comma-separated port specification into list of ports.
    
    Args:
        port_spec: Comma-separated port specification like '22,80,443'
    
    Returns:
        Sorted list of port numbers
    
    Raises:
        ValueError: If ports are not valid integers or out of range
    """
    try:
        ports = [int(p.strip()) for p in port_spec.split(",")]
    except ValueError:
        raise ValueError(f"Invalid port specification '{port_spec}' (ports must be integers)")
    
    if not ports:
        raise ValueError("Port list cannot be empty")
    
    # Validate each port
    for port in ports:
        if port < 1 or port > 65535:
            raise ValueError(f"Port {port} out of valid range (1-65535)")
    
    return sorted(list(set(ports)))  # Remove duplicates and sort


def validate_port_range(port_spec: str) -> Tuple[int, int]:
    """Parse and validate a port range specification.
    
    Supports three formats:
    - Range: '1-1024' (inclusive)
    - Single port: '22'
    - List: '22,80,443' (returns min-max range, see note below)
    
    Note: When using comma-separated ports, this function returns (min, max)
    which creates a continuous range scan. For scanning only specific ports,
    use parse_port_list() instead.
    
    Args:
        port_spec: Port range like '1-1024' or '22,80,443'
    
    Returns:
        Tuple of (start_port, end_port) where end_port is inclusive
    
    Raises:
        ValueError: If port specification is invalid or ports out of range
    """
    if "-" in port_spec:
        parts = port_spec.split("-")
        if len(parts) != 2:
            raise ValueError(f"Invalid port range '{port_spec}' (use format: start-end)")
        try:
            start, end = int(parts[0].strip()), int(parts[1].strip())
        except ValueError:
            raise ValueError(f"Invalid port range '{port_spec}' (ports must be integers)")
    else:
        # Single port or comma-separated list
        ports = _parse_port_list(port_spec)
        start, end = ports[0], ports[-1]
    
    # Validate port ranges
    if start < 1 or start > 65535:
        raise ValueError(f"Start port {start} out of valid range (1-65535)")
    if end < 1 or end > 65535:
        raise ValueError(f"End port {end} out of valid range (1-65535)")
    if start > end:
        raise ValueError(f"Start port {start} is greater than end port {end}")
    
    return start, end


def parse_port_list(port_spec: str) -> list[int]:
    """Parse port specification and return explicit list of ports.
    
    Supports three formats:
    - Range: '1-1024' (expands to all ports in range)
    - Single port: '22'
    - List: '22,80,443' (returns only specified ports)
    
    Args:
        port_spec: Port specification string
    
    Returns:
        Sorted list of unique port numbers
    
    Raises:
        ValueError: If port specification is invalid or ports out of range
    """
    if "-" in port_spec:
        parts = port_spec.split("-")
        if len(parts) != 2:
            raise ValueError(f"Invalid port range '{port_spec}' (use format: start-end)")
        try:
            start, end = int(parts[0].strip()), int(parts[1].strip())
        except ValueError:
            raise ValueError(f"Invalid port range '{port_spec}' (ports must be integers)")
        
        if start < 1 or start > 65535:
            raise ValueError(f"Start port {start} out of valid range (1-65535)")
        if end < 1 or end > 65535:
            raise ValueError(f"End port {end} out of valid range (1-65535)")
        if start > end:
            raise ValueError(f"Start port {start} is greater than end port {end}")
        
        return list(range(start, end + 1))
    else:
        # Single port or comma-separated list
        return _parse_port_list(port_spec)


def is_valid_cidr(cidr: str) -> bool:
    """Return True if cidr is a valid CIDR notation.
    
    Args:
        cidr: CIDR notation string to validate (e.g., '192.168.1.0/24')
    
    Returns:
        True if valid CIDR notation, False otherwise
    """
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except (ValueError, TypeError):
        return False


def expand_cidr(cidr: str) -> Iterator[str]:
    """Yield all host IP addresses in a CIDR block.
    
    Args:
        cidr: CIDR notation string (e.g., '192.168.1.0/24')
    
    Yields:
        IP address strings
    
    Raises:
        ValueError: If CIDR notation is invalid
    """
    if not isinstance(cidr, str):
        raise TypeError(f"cidr must be a string, got {type(cidr).__name__}")
    
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        raise ValueError(f"Invalid CIDR notation '{cidr}': {e}")
    except TypeError as e:
        raise ValueError(f"Invalid CIDR notation '{cidr}': {e}")
    
    for host in network.hosts():
        yield str(host)


def is_valid_ip(address: str) -> bool:
    """Return True if address is a valid IPv4 or IPv6 address.
    
    Args:
        address: IP address string to validate
    
    Returns:
        True if valid IP address, False otherwise
    """
    try:
        ipaddress.ip_address(address)
        return True
    except ValueError:
        return False
