"""Input validation and sanitization for scanner targets and parameters."""
import ipaddress
import re
from typing import Optional, Tuple
from urllib.parse import urlsplit


FORBIDDEN_METACHARS_REGEX = re.compile(r"[\s;&|`$<>()\\!\"'\r\n\t]")
HOSTNAME_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$"
)


def validate_scan_target(target: str) -> str:
    """
    Validates scan target string for safe subprocess execution.

    Requirements:
    - Rejects anything starting with '-' (flag injection prevention).
    - Rejects shell metacharacters and whitespace.
    - Resolves to a valid hostname, IP address, or URL host.

    Returns:
        The extracted hostname or IP string suitable for scanner argv.

    Raises:
        ValueError: If validation fails.
    """
    if not target or not isinstance(target, str):
        raise ValueError("Target must be a non-empty string")

    raw = target.strip()
    if not raw:
        raise ValueError("Target cannot be empty or whitespace only")

    # Reject leading '-' (prevents CLI argument injection)
    if raw.startswith("-"):
        raise ValueError(f"Scan target '{raw}' cannot start with '-' (flag injection rejected)")

    # Reject shell metacharacters and internal whitespace
    if FORBIDDEN_METACHARS_REGEX.search(raw):
        raise ValueError(
            f"Scan target '{raw}' contains forbidden shell metacharacters or whitespace"
        )

    # If it's a URL (http:// or https://), extract hostname
    extracted_host = raw
    if raw.startswith(("http://", "https://")):
        try:
            parsed = urlsplit(raw)
            if not parsed.hostname:
                raise ValueError(f"Could not extract hostname from URL '{raw}'")
            extracted_host = parsed.hostname
        except Exception as e:
            raise ValueError(f"Malformed URL target '{raw}': {e}")
    elif ":" in raw and not raw.startswith("["):
        # Could be host:port (e.g. localhost:3000, 192.168.1.1:8080) or IPv6
        # Check if it's a valid IPv6 address first
        try:
            ipaddress.ip_address(raw)
            extracted_host = raw
        except ValueError:
            # Check host:port
            parts = raw.split(":")
            if len(parts) == 2 and parts[1].isdigit():
                extracted_host = parts[0]
            else:
                pass

    # Verify extracted_host is valid IP or RFC-compliant hostname
    # Check IP
    try:
        ipaddress.ip_address(extracted_host)
        return extracted_host
    except ValueError:
        pass

    # Check hostname
    if HOSTNAME_REGEX.match(extracted_host):
        return extracted_host

    raise ValueError(
        f"Target '{raw}' does not resolve to a valid hostname or IP address"
    )


def validate_scan_url(target: str, default_scheme: str = "http") -> str:
    """
    Validate a scan target and normalize it to a safe http/https URL for web-facing tools.

    Rejects leading '-', shell metacharacters, whitespace, embedded credentials, and invalid hosts.
    """
    valid_host = validate_scan_target(target)
    raw = target.strip()

    if default_scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported default scheme '{default_scheme}'")

    if raw.startswith(("http://", "https://")):
        parsed = urlsplit(raw)
        if parsed.username or parsed.password:
            raise ValueError("Credentials in scan target URL are forbidden")
        if parsed.port is not None and not (1 <= parsed.port <= 65535):
            raise ValueError(f"Invalid port {parsed.port} in scan target URL")
        host_fmt = f"[{valid_host}]" if ":" in valid_host else valid_host
        netloc = f"{host_fmt}:{parsed.port}" if parsed.port else host_fmt
        path = parsed.path or ""
        query = f"?{parsed.query}" if parsed.query else ""
        return f"{parsed.scheme.lower()}://{netloc}{path}{query}"

    host_fmt = f"[{valid_host}]" if ":" in valid_host else valid_host
    if ":" in raw and not raw.startswith("["):
        parts = raw.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            port_num = int(parts[1])
            if not (1 <= port_num <= 65535):
                raise ValueError(f"Invalid port {port_num} in scan target")
            return f"{default_scheme}://{host_fmt}:{port_num}"

    return f"{default_scheme}://{host_fmt}"


def validate_scan_host_port(
    target: str,
    explicit_port: Optional[int] = None,
    default_port: int = 443,
) -> Tuple[str, int]:
    """
    Validate a scan target and extract (host, port) safely for TLS/socket scanners.
    """
    valid_host = validate_scan_target(target)
    raw = target.strip()

    if explicit_port is not None:
        try:
            port_num = int(explicit_port)
        except (TypeError, ValueError):
            raise ValueError(f"port must be an integer between 1 and 65535, got: {explicit_port}")
        if not (1 <= port_num <= 65535):
            raise ValueError(f"port must be an integer between 1 and 65535, got: {explicit_port}")
        return valid_host, port_num

    if raw.startswith(("http://", "https://")):
        parsed = urlsplit(raw)
        if parsed.port is not None:
            return valid_host, parsed.port
        return valid_host, 443 if parsed.scheme.lower() == "https" else 80

    if ":" in raw and not raw.startswith("["):
        parts = raw.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            port_num = int(parts[1])
            if not (1 <= port_num <= 65535):
                raise ValueError(f"Invalid port {port_num} in scan target")
            return valid_host, port_num

    return valid_host, default_port

