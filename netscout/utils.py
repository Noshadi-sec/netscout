"""Utility helpers for netscout."""

import ipaddress
from typing import Iterator, Tuple


COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    135: "RPC", 139: "NetBIOS", 161: "SNMP", 162: "SNMP-Trap",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 636: "LDAPS",
    873: "Rsync", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 3128: "Squid",
    3306: "MySQL", 3389: "RDP", 3690: "SVN",
    4369: "EPMD", 5060: "SIP", 5061: "SIP-TLS",
    5432: "PostgreSQL", 5900: "VNC", 5984: "CouchDB",
    6379: "Redis", 6389: "Memcached", 7001: "Cassandra",
    8000: "HTTP-Alt", 8001: "HTTP-Alt", 8008: "HTTP", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt",
    9000: "PHP-FPM", 9200: "Elasticsearch", 9300: "Elasticsearch",
    11211: "Memcached", 27015: "Steam", 27017: "MongoDB", 50000: "SAP",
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
            raise ValueError(f"Invalid port range '{port_spec}'")
        try:
            start = int(parts[0].strip())
            end = int(parts[1].strip())
        except ValueError:
            raise ValueError(f"Invalid port range '{port_spec}' (ports must be integers)")
        
        if start < 1 or start > 65535:
            raise ValueError(f"Port {start} out of valid range (1-65535)")
        if end < 1 or end > 65535:
            raise ValueError(f"Port {end} out of valid range (1-65535)")
        if start > end:
            raise ValueError(f"Invalid port range '{port_spec}' (start > end)")
        
        return (start, end)
    elif "," in port_spec:
        ports = _parse_port_list(port_spec)
        return (ports[0], ports[-1])
    else:
        # Single port
        try:
            port = int(port_spec.strip())
        except ValueError:
            raise ValueError(f"Invalid port '{port_spec}' (must be an integer)")
        
        if port < 1 or port > 65535:
            raise ValueError(f"Port {port} out of valid range (1-65535)")
        
        return (port, port)
