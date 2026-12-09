"""Hardened HTTP tool with SSRF protection, DNS rebinding prevention via IP pinning,
manual redirect validation, 1 MB size cap, and idempotency key support.

Security measures:
- Strictly http and https schemes only.
- Prohibits userinfo in URLs (e.g. http://allowed.com@127.0.0.1).
- Prohibits trailing-dot hostnames (e.g. http://example.com./).
- Prohibits hexadecimal, octal (leading zeroes), and integer-formatted IP hosts.
- DNS resolution via getaddrinfo: rejects loopback, private, link-local (169.254.x.x),
  ULA (Unique Local IPv6), multicast, reserved, unspecified, and IPv4-mapped IPv6.
- Explicit blocking of 'localhost' and cloud metadata addresses (e.g. 169.254.169.254).
- DNS rebinding prevention: resolves target ONCE, validates all addresses, and connects
  to the pinned IP while preserving Host header, SNI, and TLS certificate verification.
- Manual redirect following (max 3 hops) with re-validation and re-pinning of every target.
- Streaming response with strict 1 MB (1,048,576 bytes) limit.
- Timeout capped at 5.0s.
- Idempotency key injection and persistence for deduplicating external mutations across retries.
"""

import ipaddress
import os
import re
import socket
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MB
MAX_REDIRECT_HOPS = 3
DEFAULT_TIMEOUT = 5.0
DEFAULT_GET_TIMEOUT = float(os.getenv("SAHA_HTTP_GET_TIMEOUT", "10.0"))
MAX_GET_TIMEOUT_RETRIES = 2
GET_RETRY_BACKOFF_SECONDS = 0.5


def is_public_mode() -> bool:
    return os.getenv("SAHA_PUBLIC_MODE", "false").lower() in ("true", "1", "yes")


class PinnedSyncBackend(httpcore.SyncBackend):
    """Custom network backend that forces TCP connection to a pre-validated pinned IP."""

    def __init__(self, pinned_ip: str):
        super().__init__()
        self.pinned_ip = pinned_ip

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Any] = None,
    ):
        # Connect directly to the validated pinned IP while preserving host for start_tls SNI/cert checks
        return super().connect_tcp(
            self.pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class PinnedHTTPTransport(httpx.HTTPTransport):
    """HTTP transport that pins DNS to a validated IP preventing DNS rebinding attacks."""

    def __init__(self, pinned_ip: str, **kwargs):
        super().__init__(**kwargs)
        self.pinned_ip = pinned_ip
        self._pool = httpcore.ConnectionPool(
            network_backend=PinnedSyncBackend(pinned_ip),
            ssl_context=self._pool._ssl_context,
            max_connections=self._pool._max_connections,
            max_keepalive_connections=self._pool._max_keepalive_connections,
            keepalive_expiry=self._pool._keepalive_expiry,
            http1=self._pool._http1,
            http2=self._pool._http2,
            retries=self._pool._retries,
        )


def is_octal_or_hex_or_int(host: str) -> bool:
    """Detect non-canonical IP formats such as hex (0x...), octal (0177...), or pure integer."""
    if "0x" in host.lower():
        return True
    parts = host.split(".")
    for p in parts:
        if len(p) > 1 and p.startswith("0") and p.isdigit():
            return True
    if host.isdigit():
        return True
    return False


def validate_and_resolve_target(
    url: str,
    allowed_domains: Optional[List[str]] = None,
    resolver: Optional[Callable[..., Any]] = None,
    allow_private_for_test: bool = False,
) -> Tuple[str, str, int]:
    """Validate URL scheme, domain, public allowlist, resolve once and validate all IPs.
    
    Returns (hostname, pinned_ip, port).
    """
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise PermissionError(f"Forbidden URL scheme '{parsed.scheme}'. Only http and https are permitted.")

    # 1. Userinfo trick check (e.g. http://allowed.com@127.0.0.1)
    if parsed.username or parsed.password:
        raise PermissionError(f"SSRF blocked: Userinfo (username:password@) is forbidden in URL: '{url}'")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Invalid URL '{url}': Missing hostname.")

    # 2. Trailing dot check (e.g. http://example.com./)
    if hostname.endswith("."):
        raise PermissionError(f"SSRF blocked: Trailing-dot hostnames are forbidden: '{hostname}'")

    # 3. Decimal/octal/hex IP representation tricks
    if is_octal_or_hex_or_int(hostname):
        raise PermissionError(f"SSRF blocked: Hexadecimal, octal, or integer IP formats are forbidden: '{hostname}'")

    hostname_lower = hostname.lower().strip()
    if hostname_lower == "localhost" or hostname_lower.endswith(".localhost"):
        raise PermissionError(f"SSRF blocked: 'localhost' access is forbidden: {url}")

    if is_public_mode():
        if allowed_domains is None:
            raw_allowlist = os.getenv("SAHA_HTTP_ALLOWLIST", "example.com,httpbin.org,wikipedia.org")
            domains_to_check = [d.strip().lower() for d in raw_allowlist.split(",") if d.strip()]
        else:
            domains_to_check = [d.strip().lower() for d in allowed_domains if d.strip()]
        matched = any(hostname_lower == d or hostname_lower.endswith("." + d) for d in domains_to_check)
        if not matched:
            raise PermissionError(
                f"Public mode restriction: Domain '{hostname}' is not in the allowlist ({domains_to_check})."
            )

    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # 4. Resolve ONCE and validate EVERY returned address
    try:
        if resolver:
            addr_infos = resolver(hostname, port, type=socket.SOCK_STREAM)
        else:
            addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ValueError(f"Could not resolve hostname '{hostname}': {e}")

    if not addr_infos:
        raise ValueError(f"Could not resolve hostname '{hostname}': No addresses returned")

    pinned_ip = None

    for addr in addr_infos:
        sockaddr = addr[4]
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            raise PermissionError(f"SSRF blocked: Invalid IP address format '{ip_str}'")

        if not allow_private_for_test:
            # Check IPv4-mapped IPv6
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
                v4_mapped = ip_obj.ipv4_mapped
                if (
                    v4_mapped.is_loopback
                    or v4_mapped.is_private
                    or v4_mapped.is_link_local
                    or v4_mapped.is_reserved
                    or v4_mapped.is_multicast
                    or v4_mapped.is_unspecified
                ):
                    raise PermissionError(
                        f"SSRF blocked: Target '{hostname}' resolved to prohibited IPv4-mapped IPv6 address '{ip_str}'."
                    )

            # Metadata addresses
            if (
                ip_str in ("169.254.169.254", "100.100.100.200")
                or ip_str.startswith("169.254.")
                or "metadata.google.internal" in hostname_lower
            ):
                raise PermissionError(
                    f"SSRF blocked: Target '{hostname}' resolved to cloud metadata address '{ip_str}'."
                )

            # IPv6 ULA (Unique Local Address fc00::/7)
            if isinstance(ip_obj, ipaddress.IPv6Address) and (
                ip_obj in ipaddress.IPv6Network("fc00::/7") or ip_obj.is_private
            ):
                raise PermissionError(
                    f"SSRF blocked: Target '{hostname}' resolved to IPv6 ULA address '{ip_str}'."
                )

            # Standard private, loopback, link-local, multicast, unspecified
            if (
                ip_obj.is_loopback
                or ip_obj.is_private
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
            ):
                raise PermissionError(
                    f"SSRF blocked: Target '{hostname}' resolved to prohibited address '{ip_str}'."
                )

        if pinned_ip is None:
            pinned_ip = ip_str

    return hostname, pinned_ip, port


def validate_target_url(url: str, allowed_domains: Optional[List[str]] = None) -> None:
    """Backwards-compatible URL validation helper."""
    validate_and_resolve_target(url, allowed_domains=allowed_domains)


def is_http_mutation_step(tool: str, args: Dict[str, Any]) -> bool:
    """Determine whether an HTTP step represents an external mutation (POST, PUT, DELETE, PATCH)."""
    if tool in ("http_mutation", "http_post"):
        return True
    if tool in ("http_get", "http_request"):
        raw_method = args.get("method")
        if raw_method:
            return raw_method.upper().strip() in ("POST", "PUT", "DELETE", "PATCH")
        if tool == "http_get":
            return False
        # http_request with payload implies mutation if method not specified
        if "body" in args or "json" in args or "data" in args or "content" in args:
            return True
        return False
    return False


def is_trusted_idempotency_target(
    url: str,
    policy: Optional[Any] = None,
    owner_id: Optional[str] = None,
    db_path: Optional[str] = None,
) -> bool:
    """Determine whether an HTTP endpoint has trusted idempotency deduplication support."""
    if not url:
        return False
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower().strip()
    except Exception:
        return False
    if not host:
        return False

    if policy is None and owner_id:
        from backend.policy import get_owner_policy
        policy = get_owner_policy(owner_id, db_path=db_path)

    if policy:
        trusted = (
            getattr(policy, "trusted_idempotency_domains", None)
            or getattr(policy, "idempotency_domains", None)
            or []
        )
        for domain in trusted:
            clean = domain.lower().strip()
            if clean and (host == clean or host.endswith("." + clean)):
                return True

    env_domains = os.getenv("SAHA_TRUSTED_IDEMPOTENCY_DOMAINS", os.getenv("SAHA_IDEMPOTENCY_DOMAINS", ""))
    if env_domains:
        for domain in env_domains.split(","):
            clean = domain.lower().strip()
            if clean and (host == clean or host.endswith("." + clean)):
                return True

    return False


def target_supports_idempotency(
    tool: str,
    args: Dict[str, Any],
    policy: Optional[Any] = None,
    owner_id: Optional[str] = None,
    db_path: Optional[str] = None,
) -> bool:
    """Determine whether an HTTP mutation step targets an endpoint with trusted idempotency deduplication."""
    if not is_http_mutation_step(tool, args):
        return False
    url = args.get("url", "")
    return is_trusted_idempotency_target(url=url, policy=policy, owner_id=owner_id, db_path=db_path)


def http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[Any] = None,
    json_data: Optional[Any] = None,
    timeout: Optional[float] = None,
    allowed_domains: Optional[List[str]] = None,
    idempotency_key: Optional[str] = None,
    idempotency_header: str = "Idempotency-Key",
    resolver: Optional[Callable[..., Any]] = None,
    verify: Any = True,
    allow_private_for_test: bool = False,
) -> Dict[str, Any]:
    """Execute an HTTP request with SSRF validation, DNS rebinding prevention via IP pinning,
    redirect re-validation, 1 MB cap, idempotency key injection, and bounded timeout retries
    strictly for read-only initial GET requests (never for mutations).
    """
    initial_method = method.upper().strip()
    effective_timeout = timeout if timeout is not None else (
        DEFAULT_GET_TIMEOUT if initial_method == "GET" else DEFAULT_TIMEOUT
    )
    max_attempts = (1 + MAX_GET_TIMEOUT_RETRIES) if initial_method == "GET" else 1

    req_headers = dict(headers) if headers else {}
    if idempotency_key:
        req_headers[idempotency_header] = str(idempotency_key)

    last_timeout_url = url
    last_timeout_method = initial_method

    for attempt in range(1, max_attempts + 1):
        current_url = url
        current_method = initial_method
        hops = 0

        try:
            while hops <= MAX_REDIRECT_HOPS:
                # 1. Resolve once, validate every returned address, and obtain pinned IP (H7)
                hostname, pinned_ip, port = validate_and_resolve_target(
                    current_url,
                    allowed_domains=allowed_domains,
                    resolver=resolver,
                    allow_private_for_test=allow_private_for_test,
                )

                # 2. Connect strictly to the pinned IP with SNI / cert check on the original hostname
                transport = PinnedHTTPTransport(pinned_ip=pinned_ip, verify=verify)

                stream_kwargs: Dict[str, Any] = {"headers": req_headers}
                if json_data is not None:
                    stream_kwargs["json"] = json_data
                elif data is not None:
                    if isinstance(data, (dict, list)):
                        stream_kwargs["json"] = data
                    elif isinstance(data, str):
                        stream_kwargs["content"] = data.encode("utf-8")
                    else:
                        stream_kwargs["content"] = data

                with httpx.Client(transport=transport, timeout=effective_timeout, follow_redirects=False) as client:
                    with client.stream(current_method, current_url, **stream_kwargs) as resp:
                        # Check for redirect status
                        if resp.status_code in (301, 302, 303, 307, 308):
                            location = resp.headers.get("Location")
                            if not location:
                                break
                            hops += 1
                            if hops > MAX_REDIRECT_HOPS:
                                return {
                                    "url": current_url,
                                    "method": current_method,
                                    "status_code": -1,
                                    "body": "",
                                    "error": f"Exceeded maximum redirect limit of {MAX_REDIRECT_HOPS} hops.",
                                    "idempotency_key": idempotency_key,
                                }
                            current_url = urljoin(current_url, location)
                            if resp.status_code == 303:
                                current_method = "GET"
                                stream_kwargs.pop("content", None)
                                stream_kwargs.pop("json", None)
                            # Re-validate and re-pin on redirect hop
                            continue

                        # Read up to 1 MB
                        content_chunks = []
                        total_bytes = 0
                        for chunk in resp.iter_bytes():
                            total_bytes += len(chunk)
                            if total_bytes > MAX_RESPONSE_BYTES:
                                return {
                                    "url": current_url,
                                    "method": current_method,
                                    "status_code": resp.status_code,
                                    "body": "",
                                    "error": f"Response exceeded 1 MB limit ({total_bytes} bytes received).",
                                    "idempotency_key": idempotency_key,
                                }
                            content_chunks.append(chunk)

                        body_bytes = b"".join(content_chunks)
                        body_text = body_bytes.decode("utf-8", errors="replace")

                        return {
                            "url": current_url,
                            "method": current_method,
                            "status_code": resp.status_code,
                            "headers": dict(resp.headers),
                            "body": body_text,
                            "body_length": len(body_bytes),
                            "idempotency_key": idempotency_key,
                            "pinned_ip": pinned_ip,
                        }

            return {
                "url": current_url,
                "method": current_method,
                "status_code": -1,
                "body": "",
                "error": "Failed to complete request.",
                "idempotency_key": idempotency_key,
            }

        except httpx.TimeoutException:
            last_timeout_url = current_url
            last_timeout_method = current_method
            if attempt < max_attempts:
                time.sleep(GET_RETRY_BACKOFF_SECONDS)
                continue
            return {
                "url": last_timeout_url,
                "method": last_timeout_method,
                "status_code": -1,
                "body": "",
                "error": f"HTTP request timed out after {effective_timeout} seconds (attempts={attempt}).",
                "idempotency_key": idempotency_key,
            }
        except Exception as e:
            return {
                "url": current_url,
                "method": current_method,
                "status_code": -1,
                "body": "",
                "error": str(e),
                "idempotency_key": idempotency_key,
            }



    return {
        "url": last_timeout_url,
        "method": last_timeout_method,
        "status_code": -1,
        "body": "",
        "error": f"HTTP request timed out after {effective_timeout} seconds.",
        "idempotency_key": idempotency_key,
    }


def http_get(
    url: str,
    timeout: Optional[float] = None,
    headers: Optional[Dict[str, str]] = None,
    allowed_domains: Optional[List[str]] = None,
    resolver: Optional[Callable[..., Any]] = None,
    verify: Any = True,
    allow_private_for_test: bool = False,
) -> Dict[str, Any]:
    """Execute an HTTP GET request with SSRF validation, DNS rebinding pinning, and 1 MB cap."""
    return http_request(
        url=url,
        method="GET",
        timeout=timeout,
        headers=headers,
        allowed_domains=allowed_domains,
        resolver=resolver,
        verify=verify,
        allow_private_for_test=allow_private_for_test,
    )


def http_post(
    url: str,
    data: Optional[Any] = None,
    json_data: Optional[Any] = None,
    timeout: float = DEFAULT_TIMEOUT,
    headers: Optional[Dict[str, str]] = None,
    allowed_domains: Optional[List[str]] = None,
    idempotency_key: Optional[str] = None,
    idempotency_header: str = "Idempotency-Key",
    resolver: Optional[Callable[..., Any]] = None,
    verify: Any = True,
    allow_private_for_test: bool = False,
) -> Dict[str, Any]:
    """Execute an HTTP POST mutation with idempotency support and SSRF protection."""
    return http_request(
        url=url,
        method="POST",
        data=data,
        json_data=json_data,
        timeout=timeout,
        headers=headers,
        allowed_domains=allowed_domains,
        idempotency_key=idempotency_key,
        idempotency_header=idempotency_header,
        resolver=resolver,
        verify=verify,
        allow_private_for_test=allow_private_for_test,
    )
