
import socket
import ssl
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
from fastmcp import FastMCP

mcp = FastMCP("Cybersecurity Assessment Server")


def validate_host(host: str) -> list[str]:
    """Resolve a hostname and reject private or non-public IP addresses."""
    host = host.strip().lower()

    if not host or "://" in host or "/" in host:
        raise ValueError("Enter a hostname only, such as example.com")

    try:
        results = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError("Hostname could not be resolved")

    addresses = sorted({item[4][0] for item in results})

    if not addresses:
        raise ValueError("No IP addresses found")

    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise ValueError("Private, local, or reserved IP addresses are not allowed")

    return addresses


@mcp.tool
def check_http_security_headers(url: str) -> dict:
    """
    Inspect common HTTP security headers on an authorized public website.
    Does not crawl, submit forms, or follow redirects.
    """
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"error": "Provide a valid HTTP or HTTPS URL"}

    try:
        validate_host(parsed.hostname)

        with httpx.Client(
            timeout=10,
            follow_redirects=False,
            verify=True
        ) as client:
            response = client.get(url)

        headers = {k.lower(): v for k, v in response.headers.items()}

        expected = [
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "permissions-policy",
        ]

        findings = {
            name: {
                "present": name in headers,
                "value": headers.get(name, "Missing")
            }
            for name in expected
        }

        missing = [
            name for name, item in findings.items()
            if not item["present"]
        ]

        return {
            "url": url,
            "http_status": response.status_code,
            "security_headers": findings,
            "missing_headers": missing,
            "note": "Missing headers are review items, not proof of a vulnerability."
        }

    except Exception as exc:
        return {"error": str(exc)}


@mcp.tool
def inspect_tls_certificate(hostname: str, port: int = 443) -> dict:
    """
    Inspect a public hostname's TLS certificate and validity dates.
    """
    try:
        if not 1 <= port <= 65535:
            return {"error": "Invalid port"}

        validate_host(hostname)

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, port), timeout=8
        ) as connection:
            with context.wrap_socket(
                connection, server_hostname=hostname
            ) as tls:
                cert = tls.getpeercert()
                cipher = tls.cipher()

        expiry_text = cert.get("notAfter")
        expiry = datetime.strptime(
            expiry_text, "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)

        return {
            "hostname": hostname,
            "port": port,
            "tls_version": tls.version(),
            "cipher": cipher[0] if cipher else None,
            "subject": cert.get("subject"),
            "issuer": cert.get("issuer"),
            "expires_at": expiry.isoformat(),
            "days_until_expiry": (expiry - now).days,
            "certificate_expired": expiry < now,
        }

    except Exception as exc:
        return {"error": str(exc)}


@mcp.tool
def lookup_dns_records(hostname: str) -> dict:
    """
    Resolve public IPv4 and IPv6 addresses for a hostname.
    """
    try:
        addresses = validate_host(hostname)

        ipv4 = []
        ipv6 = []

        for address in addresses:
            ip = ipaddress.ip_address(address)
            if ip.version == 4:
                ipv4.append(address)
            else:
                ipv6.append(address)

        return {
            "hostname": hostname,
            "A_records": ipv4,
            "AAAA_records": ipv6,
            "total_addresses": len(addresses),
        }

    except Exception as exc:
        return {"error": str(exc)}


if __name__ == "__main__":
    mcp.run()

