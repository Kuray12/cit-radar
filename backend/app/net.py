"""Outbound HTTP with SSRF protection, size limits, retry and rate-limit handling."""

import ipaddress
import socket
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

from app.config import USER_AGENT, get_settings
from app.db import now

MAX_BYTES = 80 * 1024 * 1024
RETRY_STATUS = {429, 500, 502, 503, 504}


class FetchError(Exception):
    """A fetch failure with a message that is safe to show: it never contains credentials."""


class BlockedAddress(FetchError):
    pass


class ResolveError(FetchError):
    """DNS did not answer. Often temporary, so it is retried."""


def _addresses(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ResolveError(f"Cannot resolve {host}") from exc
    return list(dict.fromkeys(i[4][0] for i in infos))


def _is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip.split("%")[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


class GuardedBackend(httpcore.SyncBackend):
    """Resolves, checks and connects to the same address, so DNS rebinding cannot slip past the check."""

    def __init__(self, allow_private: bool, resolve=None):
        self.allow_private = allow_private
        self.resolve = resolve or _addresses

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        last: Exception | None = None
        for ip in self.resolve(host, port):
            if not _is_public(ip):
                addr = ipaddress.ip_address(ip.split("%")[0])
                # Link-local covers cloud metadata endpoints and is never a legitimate target.
                if not self.allow_private or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
                    raise BlockedAddress(f"{host} resolves to a private address. The server administrator must add it to "
                                         "CITRADAR_PRIVATE_SOURCE_HOSTS in .env and run docker compose up -d")
            try:
                return super().connect_tcp(ip, port, timeout, local_address, socket_options)
            except httpcore.ConnectError as exc:
                last = exc
        raise last or httpcore.ConnectError(f"no address for {host}")


def make_client(*, allow_private: bool = False, timeout: float = 60, verify: bool = True, resolve=None) -> httpx.Client:
    transport = httpx.HTTPTransport(verify=verify, trust_env=False)
    transport._pool._network_backend = GuardedBackend(allow_private, resolve)
    return httpx.Client(
        transport=transport,
        timeout=httpx.Timeout(timeout, connect=15),
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
        trust_env=False,
    )


def private_allowed(url: str) -> bool:
    return (urlsplit(url).hostname or "").lower() in get_settings().private_hosts


def check_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise FetchError("URL must start with http:// or https://")
    if parts.username or parts.password:
        raise FetchError("Credentials in the URL are not allowed; use the API key field")
    return url


def _retry_after(resp: httpx.Response, fallback: float) -> float:
    value = resp.headers.get("retry-after", "")
    if value.isdigit():
        return min(float(value), 60)
    try:
        return min(max((parsedate_to_datetime(value) - now()).total_seconds(), 1), 60)
    except (TypeError, ValueError):
        return fallback


def fetch(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    params: dict | None = None,
    json: object = None,
    data: dict | None = None,
    timeout: float = 60,
    retries: int = 3,
    verify: bool = True,
    max_bytes: int = MAX_BYTES,
) -> httpx.Response:
    """Fetch an external resource. Redirects are followed manually, and secrets are not sent cross-host."""
    check_url(url)
    origin = urlsplit(url).netloc
    host = urlsplit(url).hostname
    error = "request failed"
    for attempt in range(retries):
        if attempt:
            time.sleep(2**attempt)
        target, hdrs, query = url, dict(headers or {}), params
        try:
            with make_client(allow_private=private_allowed(url), timeout=timeout, verify=verify) as client:
                for _hop in range(5):
                    with client.stream(method, target, headers=hdrs, params=query, json=json, data=data) as resp:
                        if resp.is_redirect:
                            target = check_url(urljoin(str(resp.url), resp.headers["location"]))
                            query = None
                            if urlsplit(target).netloc != origin:
                                if method != "GET":
                                    raise FetchError(f"{host} redirected a {method} request to another host")
                                hdrs = {}
                            continue
                        body = bytearray()
                        for chunk in resp.iter_bytes():
                            body += chunk
                            if len(body) > max_bytes:
                                raise FetchError(f"{host} response exceeds {max_bytes // 1048576} MB")
                        clean = {k: v for k, v in resp.headers.items() if k != "content-encoding"}
                        out = httpx.Response(resp.status_code, headers=clean, content=bytes(body))
                        break
                else:
                    raise FetchError(f"Too many redirects from {host}")
        except ResolveError as exc:
            error = str(exc)
            continue
        except httpx.TimeoutException:
            error = f"{host} timed out after {timeout:.0f}s"
            continue
        except httpx.HTTPError as exc:
            error = f"Cannot connect to {host} ({type(exc).__name__})"
            continue
        if out.status_code in RETRY_STATUS and attempt < retries - 1:
            error = f"{host} returned HTTP {out.status_code}"
            time.sleep(_retry_after(out, 0))
            continue
        if out.status_code in (403, 429) and out.headers.get("x-ratelimit-remaining") == "0":
            raise FetchError(f"{host} rate limit reached; the next scheduled run tries again. An API key raises the limit")
        if out.status_code in (401, 403):
            raise FetchError(f"{host} rejected the credentials or access (HTTP {out.status_code})")
        if out.status_code >= 400:
            raise FetchError(f"{host} returned HTTP {out.status_code}")
        return out
    raise FetchError(error)


def probe(url: str, *, method: str = "GET", headers=None, params=None, json=None, data=None, verify=True,
          with_content: bool = False) -> dict:
    """Connectivity check: real request, but at most 64 KB of the response is read."""
    check_url(url)
    began = time.monotonic()
    host, origin, target, query = urlsplit(url).hostname, urlsplit(url).netloc, url, params
    hdrs = dict(headers or {})
    try:
        with make_client(allow_private=private_allowed(url), timeout=20, verify=verify) as client:
            for _hop in range(5):
                with client.stream(method, target, headers=hdrs, params=query, json=json, data=data) as resp:
                    if resp.is_redirect:
                        target, query = check_url(urljoin(str(resp.url), resp.headers["location"])), None
                        if urlsplit(target).netloc != origin:
                            hdrs = {}
                        continue
                    head = b""
                    for chunk in resp.iter_bytes():
                        head += chunk
                        if len(head) > (4 * 1024 * 1024 if with_content else 65536):
                            break
                    status = resp.status_code
                    break
            else:
                raise FetchError(f"Too many redirects from {host}")
    except httpx.TimeoutException as exc:
        raise FetchError(f"{host} timed out") from exc
    except httpx.HTTPError as exc:
        raise FetchError(f"Cannot connect to {host} ({type(exc).__name__})") from exc
    if status in (401, 403):
        raise FetchError(f"{host} rejected the credentials or access (HTTP {status})")
    if status >= 400:
        raise FetchError(f"{host} returned HTTP {status}")
    result = {"status_code": status, "latency_ms": int((time.monotonic() - began) * 1000), "bytes_read": len(head)}
    return result | {"content": head} if with_content else result
