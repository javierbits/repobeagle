"""Network transport with strict origin, redirect, destination and response bounds (T10).

Every hop validates scheme, host, DNS destination policy, TLS requirement and redirect
target. Credentials are scoped per host/scheme and never forwarded across redirects or
persisted in URLs. Response bodies are bounded and range validation rejects ignored,
short, changed or misaligned ranges.
"""

from __future__ import annotations

import inspect
import ipaddress
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .core import VERSION

MAX_REDIRECTS = 5
DEFAULT_MAX_BYTES = 32 * 1024 * 1024


class TransportError(RuntimeError):
    def __init__(self, code: str, message: str, *, status: int | None = None):
        self.code = code
        self.status = status
        super().__init__(message)


@dataclass
class FetchPolicy:
    allowed_schemes: tuple[str, ...] = ("https", "http")
    allowed_hosts: set[str] | None = None
    deny_private: bool = True
    allow_http: bool = False
    max_bytes: int = DEFAULT_MAX_BYTES
    max_redirects: int = MAX_REDIRECTS
    timeout: float = 30.0
    user_agent: str = f"repobeagle/{VERSION}"

    def host_allowed(self, host: str) -> bool:
        if self.allowed_hosts is None:
            return True
        h = (host or "").lower().rstrip(".")
        return any(h == d or h.endswith("." + d) for d in self.allowed_hosts)


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    bytes_received: int = 0
    range_ignored: bool = False
    content_range: tuple[int, int, int | None] | None = None

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    out = []
    for info in infos:
        addr = info[4][0]
        if addr not in out:
            out.append(addr)
    return out


def _ip_forbidden(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_url(
    url: str,
    policy: FetchPolicy,
    *,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> urllib.parse.SplitResult:
    if not isinstance(url, str) or not url:
        raise TransportError("invalid_url", "empty URL")
    parts = urllib.parse.urlsplit(url)
    if parts.username or parts.password:
        raise TransportError("credential_url", "URLs with embedded credentials are refused")
    scheme = parts.scheme.lower()
    if scheme not in policy.allowed_schemes:
        raise TransportError("scheme_denied", f"scheme {scheme!r} is not allowed")
    if scheme == "http" and not policy.allow_http:
        raise TransportError("tls_required", "plain http is not allowed for this request")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise TransportError("invalid_url", "URL has no host")
    if not policy.host_allowed(host):
        raise TransportError("host_denied", f"host {host!r} is not allowed by policy")
    if policy.deny_private:
        port = parts.port or (443 if scheme == "https" else 80)
        try:
            ips = (resolver or _default_resolver)(host, port)
        except OSError as ex:
            raise TransportError("dns_failed", f"cannot resolve {host!r}: {ex}") from ex
        if not ips:
            raise TransportError("dns_failed", f"no addresses for {host!r}")
        for ip in ips:
            if _ip_forbidden(ip):
                raise TransportError(
                    "private_network_denied", f"host {host!r} resolves to a non-public address"
                )
    return parts


def parse_content_range(value: str) -> tuple[int, int, int | None]:
    """Parse `bytes start-end/total` or `bytes start-end/*`."""
    if not isinstance(value, str) or not value.lower().startswith("bytes "):
        raise TransportError("bad_content_range", f"unsupported Content-Range {value!r}")
    spec = value[6:].strip()
    if "/" not in spec:
        raise TransportError("bad_content_range", f"missing total in {value!r}")
    span, _, total_s = spec.partition("/")
    if "-" not in span:
        raise TransportError("bad_content_range", f"missing range in {value!r}")
    start_s, _, end_s = span.partition("-")
    try:
        start, end = int(start_s), int(end_s)
    except ValueError as ex:
        raise TransportError("bad_content_range", f"invalid numbers in {value!r}") from ex
    if start < 0 or end < start:
        raise TransportError("bad_content_range", f"invalid bounds in {value!r}")
    total = None if total_s == "*" else int(total_s)
    if total is not None and end >= total:
        raise TransportError("bad_content_range", f"end past total in {value!r}")
    return start, end, total


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable urllib's automatic redirects so every hop is validated by Transport.fetch."""

    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):  # pragma: no cover - simple override
        return None


class Transport:
    """Bounded HTTP(S) transport with explicit redirect and credential scoping."""

    def __init__(
        self,
        policy: FetchPolicy | None = None,
        *,
        resolver: Callable[[str, int], list[str]] | None = None,
        opener: Callable[..., Any] | None = None,
        credential_for: Callable[[str, str], str | None] | None = None,
        clock: Callable[[], float] | None = None,
    ):
        self.policy = policy or FetchPolicy()
        self.resolver = resolver
        self.opener = opener or urllib.request.build_opener(_NoRedirectHandler()).open
        self.credential_for = credential_for
        self.clock = clock or time.time
        self.requests: list[dict[str, Any]] = []
        self._cred_arity = 2
        if credential_for is not None:
            try:
                sig = inspect.signature(credential_for)
                positional = [
                    p
                    for p in sig.parameters.values()
                    if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
                ]
                if (
                    any(p.kind == p.VAR_POSITIONAL for p in sig.parameters.values())
                    or len(positional) >= 3
                ):
                    self._cred_arity = 3
            except (TypeError, ValueError):
                self._cred_arity = 2

    def _credentials(
        self,
        host: str,
        scheme: str,
        port: int,
        *,
        initial_origin: tuple[str, str, int] | None = None,
        origin: tuple[str, str, int] | None = None,
    ) -> str | None:
        if self.credential_for is None:
            return None
        if self._cred_arity >= 3:
            tok = self.credential_for(host, scheme, port)
        else:
            if initial_origin is not None and origin is not None and origin != initial_origin:
                return None
            tok = self.credential_for(host, scheme)
        return tok if isinstance(tok, str) and tok else None

    def fetch(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        max_bytes: int | None = None,
        byte_range: tuple[int, int] | None = None,
        timeout: float | None = None,
        expected_total: int | None = None,
        validators: Mapping[str, str] | None = None,
        allow_authorization: bool = False,
        allow_statuses: tuple[int, ...] | None = None,
    ) -> Response:
        limit = self.policy.max_bytes if max_bytes is None else max_bytes
        if limit < 0:
            raise TransportError("invalid_limit", "max_bytes must be non-negative")
        cur_url = url
        raw_headers = dict(headers or {})
        allowed_statuses = set(allow_statuses or ())
        caller_auth = ""
        if allow_authorization:
            for k, v in raw_headers.items():
                if str(k).lower() == "authorization":
                    caller_auth = str(v)
                    break
        req_headers = {k: v for k, v in raw_headers.items() if str(k).lower() != "authorization"}
        auth_origin: tuple[str, str, int] | None = None
        initial_origin: tuple[str, str, int] | None = None
        hops = 0
        while True:
            parts = validate_url(cur_url, self.policy, resolver=self.resolver)
            host = (parts.hostname or "").lower().rstrip(".")
            scheme = parts.scheme.lower()
            effective_port = parts.port or (443 if scheme == "https" else 80)
            origin = (scheme, host, effective_port)
            if initial_origin is None:
                initial_origin = origin
            # Credentials stay scoped to the exact origin (scheme + host + effective port).
            # Caller-provided Authorization is preserved only on the originating origin; header
            # names are handled case-insensitively.
            for k in list(req_headers):
                if str(k).lower() == "authorization":
                    req_headers.pop(k, None)
            if (
                allow_authorization
                and caller_auth
                and (auth_origin is None or auth_origin == origin)
            ):
                auth_origin = origin
                req_headers["Authorization"] = caller_auth
            else:
                tok = self._credentials(
                    host,
                    scheme,
                    effective_port,
                    initial_origin=initial_origin,
                    origin=origin,
                )
                if tok:
                    req_headers["Authorization"] = f"Bearer {tok}"
            req_headers.setdefault("User-Agent", self.policy.user_agent)
            if byte_range is not None:
                start, end = byte_range
                if start < 0 or end < start:
                    raise TransportError("invalid_range", f"invalid range {byte_range}")
                req_headers["Range"] = f"bytes={start}-{end}"
            self.requests.append(
                {
                    "url": cur_url,
                    "host": host,
                    "range": list(byte_range) if byte_range else None,
                    "at": self.clock(),
                }
            )
            req = urllib.request.Request(cur_url, headers=req_headers, method="GET")
            try:
                resp = self.opener(req, timeout=timeout or self.policy.timeout)
            except urllib.error.HTTPError as ex:
                status = int(getattr(ex, "code", 0) or 0)
                if status in allowed_statuses:
                    err_headers = {}
                    if getattr(ex, "headers", None):
                        for k, v in ex.headers.items():
                            err_headers[k] = v
                    try:
                        ex.close()
                    except Exception:
                        pass
                    return Response(
                        status=status,
                        headers=err_headers,
                        body=b"",
                        url=cur_url,
                        bytes_received=0,
                    )
                if status in (301, 302, 303, 307, 308):
                    location = ex.headers.get("Location") if ex.headers else None
                    if not location:
                        raise TransportError(
                            "bad_redirect", "redirect without Location", status=status
                        ) from ex
                    hops += 1
                    if hops > self.policy.max_redirects:
                        raise TransportError(
                            "too_many_redirects", "redirect limit reached", status=status
                        ) from ex
                    cur_url = urllib.parse.urljoin(cur_url, location)
                    continue
                raise TransportError(
                    "http_error", f"HTTP {status} for {parts.hostname}", status=status
                ) from ex
            except Exception as ex:
                raise TransportError("network_error", f"{type(ex).__name__}: {ex}") from ex
            status = int(getattr(resp, "status", None) or getattr(resp, "code", 200) or 200)
            if status in allowed_statuses:
                resp_headers = {}
                if getattr(resp, "headers", None):
                    for k, v in resp.headers.items():
                        resp_headers[k] = v
                try:
                    resp.close()
                except Exception:
                    pass
                return Response(
                    status=status, headers=resp_headers, body=b"", url=cur_url, bytes_received=0
                )
            if status in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location") if getattr(resp, "headers", None) else None
                try:
                    resp.close()
                except Exception:
                    pass
                if not location:
                    raise TransportError("bad_redirect", "redirect without Location", status=status)
                hops += 1
                if hops > self.policy.max_redirects:
                    raise TransportError(
                        "too_many_redirects", "redirect limit reached", status=status
                    )
                cur_url = urllib.parse.urljoin(cur_url, location)
                continue
            resp_headers = {}
            if getattr(resp, "headers", None):
                for k, v in resp.headers.items():
                    resp_headers[k] = v
            encoding = next(
                (v for k, v in resp_headers.items() if k.lower() == "content-encoding"),
                "identity",
            ).lower()
            if encoding not in ("", "identity"):
                try:
                    resp.close()
                except Exception:
                    pass
                raise TransportError(
                    "unsupported_encoding",
                    f"Content-Encoding {encoding!r} is not allowed",
                    status=status,
                )
            cl = next((v for k, v in resp_headers.items() if k.lower() == "content-length"), None)
            if cl is not None:
                try:
                    cl_int = int(cl)
                except ValueError as ex:
                    raise TransportError(
                        "bad_content_length", "invalid Content-Length", status=status
                    ) from ex
                if cl_int > limit:
                    try:
                        resp.close()
                    except Exception:
                        pass
                    raise TransportError(
                        "response_too_large",
                        f"Content-Length {cl_int} exceeds {limit}",
                        status=status,
                    )
            if validators:
                for name in ("etag", "last-modified"):
                    want = next((v for k, v in validators.items() if k.lower() == name), None)
                    if want is not None:
                        got = next((v for k, v in resp_headers.items() if k.lower() == name), None)
                        if got is not None and got != want:
                            try:
                                resp.close()
                            except Exception:
                                pass
                            raise TransportError(
                                "object_changed", f"{name} changed during transfer", status=status
                            )
            body = b""
            try:
                chunks = []
                remaining = limit
                while True:
                    chunk = resp.read(min(65536, remaining + 1))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    body += chunk
                    if len(body) > limit:
                        raise TransportError(
                            "response_too_large", f"body exceeds {limit} bytes", status=status
                        )
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
            if len(body) > limit:
                raise TransportError(
                    "response_too_large", f"body exceeds {limit} bytes", status=status
                )
            cr = None
            range_ignored = False
            if byte_range is not None:
                start, end = byte_range
                cr_header = next(
                    (v for k, v in resp_headers.items() if k.lower() == "content-range"), None
                )
                if status == 206:
                    if not cr_header:
                        raise TransportError(
                            "bad_content_range", "206 response without Content-Range", status=status
                        )
                    cr = parse_content_range(cr_header)
                    if cr[0] != start or cr[1] > end:
                        raise TransportError(
                            "range_mismatch",
                            f"requested {start}-{end}, got {cr[0]}-{cr[1]}",
                            status=status,
                        )
                    if expected_total is not None and cr[2] is not None and cr[2] != expected_total:
                        raise TransportError(
                            "object_changed",
                            f"total size changed: expected {expected_total}, got {cr[2]}",
                            status=status,
                        )
                    expected_len = cr[1] - cr[0] + 1
                    if len(body) != expected_len:
                        raise TransportError(
                            "short_read",
                            f"range body {len(body)} bytes, expected {expected_len}",
                            status=status,
                        )
                elif status == 200:
                    # Server ignored the range: it supplies a bounded prefix from zero.
                    if start != 0:
                        raise TransportError(
                            "range_ignored",
                            "server ignored a non-zero range; restart or hold instead of appending",
                            status=status,
                        )
                    if len(body) > end + 1:
                        raise TransportError(
                            "response_too_large",
                            "server ignored range and returned more than the bounded prefix",
                            status=status,
                        )
                    range_ignored = True
                    cr = (0, max(0, len(body) - 1), len(body)) if body else (0, 0, 0)
                elif status == 416:
                    raise TransportError(
                        "range_not_satisfiable", "range not satisfiable", status=status
                    )
                else:
                    raise TransportError("http_error", f"unexpected HTTP {status}", status=status)
            elif status >= 400:
                raise TransportError("http_error", f"HTTP {status}", status=status)
            return Response(
                status=status,
                headers=resp_headers,
                body=body,
                url=cur_url,
                bytes_received=len(body),
                range_ignored=range_ignored,
                content_range=cr,
            )

    def fetch_json(self, url: str, *, max_bytes: int = 4 * 1024 * 1024, headers=None) -> Any:
        from .contracts import strict_loads

        resp = self.fetch(url, max_bytes=max_bytes, headers=headers)
        return strict_loads(resp.body)


def fetch_with_fake(fake: Any, url: str, **kwargs) -> Response:
    """Adapt the deterministic FakeTransport from tests to the Response interface."""
    spec = fake.request(url, kwargs.get("headers"), kwargs.get("timeout", 30))
    body = spec.read()
    status = int(getattr(spec, "status", 200))
    headers = dict(getattr(spec, "headers", {}) or {})
    return Response(status=status, headers=headers, body=body, url=url, bytes_received=len(body))
