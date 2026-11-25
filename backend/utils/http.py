"""
Hardened HTTP request utility for ChainRecon Stage 2 assessments.

Security Properties:
1. URL Validation:
   - Permits only configured schemes (HTTP and HTTPS).
   - Rejects embedded credentials (user:pass@host), whitespace/control characters,
     backslashes, malformed ports, and invalid DNS/IP hostnames.
   - Rejects octal, hexadecimal, integer, and shorthand IPv4 representations.
2. Explicit Scope Enforcement (Fail-Closed):
   - Every target hostname or IP must match an explicitly configured scope entry
     (explicit parameters, scoped_request_policy context, or config.AUTHORIZED_DOMAINS /
     config.AUTHORIZED_IPS), or config.LOCAL_LAB_ALLOWED_HOSTS when ALLOW_LOCAL_LAB is True.
   - Domain matching enforces strict DNS label boundaries ("evil-example.com"
     never matches "example.com").
   - IP literals are never automatically authorized from asset lists.
3. Destination IP Validation & SSRF Protection:
   - Resolves hostnames via socket.getaddrinfo() prior to connection and validates
     ALL returned IPv4/IPv6 addresses (including IPv4-mapped IPv6 addresses).
   - Unconditionally blocks link-local ranges (169.254.0.0/16, fe80::/10), cloud
     metadata endpoints (169.254.169.254, fd00:ec2::254, 100.100.100.200),
     unspecified, multicast, and reserved ranges even when local-lab mode is enabled.
   - Blocks loopback and RFC 1918 private addresses unless ALLOW_LOCAL_LAB is True
     AND the address falls within LOCAL_LAB_ALLOWED_NETWORKS.
   - Rejects the target if ANY resolved address violates the destination policy.
4. Verified HTTPS & DNS-Rebinding Mitigation:
   - Uses ssl.create_default_context() with certificate chain verification
     (CERT_REQUIRED) and hostname verification (check_hostname = True) enabled.
   - Custom HTTP/HTTPS handlers (_PinnedHTTPHandler / _PinnedHTTPSHandler) pin the
     underlying TCP socket connection to the first validated IP address returned by
     resolve_and_validate_host(), eliminating the single-request TOCTOU window
     between pre-validation DNS resolution and socket connect while preserving the
     original hostname for HTTP Host and TLS SNI / certificate hostname verification.
"""

from contextlib import contextmanager
import contextvars
import http.client
import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from backend import config
from backend.logger import get_logger

logger = get_logger("utils.http")

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX_LITERAL_RE = re.compile(r"^0x[0-9a-f]+$")
# RFC 9110 Section 5.6.2 HTTP token syntax (tchar)
_HTTP_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

# Scoped request policy context variable to avoid mutating module-global config during scans
_SCOPED_POLICY_CTX: contextvars.ContextVar[Optional[Dict[str, Any]]] = (
    contextvars.ContextVar("_SCOPED_POLICY_CTX", default=None)
)


@contextmanager
def scoped_request_policy(
    *,
    authorized_domains: Optional[Iterable[str]] = None,
    authorized_ips: Optional[Iterable[str]] = None,
    allow_local_lab: Optional[bool] = None,
    local_lab_hosts: Optional[Iterable[str]] = None,
    local_lab_networks: Optional[Iterable[str]] = None,
) -> Iterator[None]:
    """
    Context manager that binds per-run scope parameters for safe_request()
    without mutating module-global attributes in backend.config.
    """
    current = _SCOPED_POLICY_CTX.get() or {}
    updated = dict(current)
    if authorized_domains is not None:
        updated["authorized_domains"] = tuple(authorized_domains)
    if authorized_ips is not None:
        updated["authorized_ips"] = tuple(authorized_ips)
    if allow_local_lab is not None:
        updated["allow_local_lab"] = bool(allow_local_lab)
    if local_lab_hosts is not None:
        updated["local_lab_hosts"] = tuple(local_lab_hosts)
    if local_lab_networks is not None:
        updated["local_lab_networks"] = tuple(local_lab_networks)

    token = _SCOPED_POLICY_CTX.set(updated)
    try:
        yield
    finally:
        _SCOPED_POLICY_CTX.reset(token)


def _resolve_scope_param(key: str, explicit_val: Any, config_default: Any) -> Any:
    if explicit_val is not None:
        return explicit_val
    ctx_dict = _SCOPED_POLICY_CTX.get()
    if ctx_dict is not None and key in ctx_dict:
        return ctx_dict[key]
    return config_default


def _sanitize_url_for_log(url: Any) -> str:
    """
    Produces a safe URL representation for debug/warning logs by stripping
    any embedded credentials, query parameters, and fragments.
    """
    if not isinstance(url, str) or not url:
        return "<invalid-url>"
    try:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower() if parsed.scheme else "unknown"
        host = parsed.hostname or "<invalid-host>"
        try:
            port = parsed.port
        except ValueError:
            port = None
        port_part = f":{port}" if port is not None else ""
        path = parsed.path or "/"
        return f"{scheme}://{host}{port_part}{path}"
    except Exception:
        return "<malformed-url>"


def _try_parse_ip(host: str) -> Optional[ipaddress._BaseAddress]:
    """
    Attempts to parse a string strictly as an IPv4 or IPv6 address.
    Returns None if it is not a valid canonical IP literal.
    """
    if not host or "%" in host:
        return None
    cleaned = host
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def normalize_host(hostname: str) -> Optional[str]:
    """
    Validates and normalizes a hostname or IP literal.
    Returns the normalized lowercase hostname/IP string, or None if invalid.
    """
    if not isinstance(hostname, str) or not hostname:
        return None

    # Reject any whitespace, control characters, or path/authority delimiters
    for ch in hostname:
        if ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in ("\\", "/", "@", "?", "#"):
            return None

    host = hostname.lower()

    # Reject IPv6 zone indices (e.g., fe80::1%eth0)
    if "%" in host:
        return None

    # Handle bracketed IPv6 literals
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")):
            return None
        inner = host[1:-1]
        ip_obj = _try_parse_ip(inner)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            return str(ip_obj)
        return None

    # Check if host is a direct IPv4 or IPv6 literal
    ip_obj = _try_parse_ip(host)
    if ip_obj is not None:
        return str(ip_obj)

    # If it contains a colon and was not a valid IPv6 address, reject
    if ":" in host:
        return None

    # Allow at most one trailing dot (FQDN root dot), but reject leading or double dots
    if host.endswith("."):
        host = host[:-1]
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        return None

    # Convert internationalized domain names via IDNA ASCII encoding
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None

    if len(host) > 253:
        return None

    # Reject single-label hex literals (e.g., 0x7f000001)
    if _HEX_LITERAL_RE.match(host):
        return None

    labels = host.split(".")
    # Reject numeric TLDs / single-label numeric hosts (blocks integer, octal,
    # and shorthand IPv4 notations like 2130706433, 0177.0.0.1, 127.1, 999.999.999.999)
    if labels[-1].isdigit():
        return None

    for label in labels:
        if not (1 <= len(label) <= 63):
            return None
        if not _DNS_LABEL_RE.match(label):
            return None

    return host


def parse_and_validate_url(
    url: str,
    permitted_schemes: Optional[Iterable[str]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Parses and validates an HTTP/HTTPS URL.

    Returns a dictionary containing:
        - scheme: str ("http" or "https")
        - hostname: str (normalized hostname or IP literal)
        - port: int (explicit or default port 80/443)
        - explicit_port: Optional[int]
        - path_and_query: str
        - normalized_url: str
    or None if validation fails.
    """
    if not isinstance(url, str) or not url:
        return None

    # Reject control characters, whitespace, and backslashes anywhere in the URL
    for ch in url:
        if ord(ch) <= 0x20 or ord(ch) == 0x7F or ch == "\\":
            return None

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return None

    allowed_schemes = {
        s.lower()
        for s in (
            permitted_schemes
            if permitted_schemes is not None
            else config.PERMITTED_SCHEMES
        )
    }
    scheme = (parsed.scheme or "").lower()
    if not scheme or scheme not in allowed_schemes:
        return None

    if not parsed.netloc:
        return None

    # Reject embedded username/password credentials
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        return None

    # Reject malformed or empty port specifications (e.g., http://example.com:/)
    netloc = parsed.netloc
    if netloc.startswith("["):
        bracket_end = netloc.find("]")
        if bracket_end == -1:
            return None
        port_sep_part = netloc[bracket_end + 1 :]
        if port_sep_part:
            if not port_sep_part.startswith(":"):
                return None
            raw_port_str = port_sep_part[1:]
            if not raw_port_str or not raw_port_str.isdigit():
                return None
    else:
        if ":" in netloc:
            parts = netloc.split(":")
            if len(parts) != 2:
                return None
            raw_port_str = parts[1]
            if not raw_port_str or not raw_port_str.isdigit():
                return None

    try:
        explicit_port = parsed.port
    except ValueError:
        return None

    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        return None

    raw_hostname = parsed.hostname
    if not raw_hostname:
        return None

    normalized_hostname = normalize_host(raw_hostname)
    if not normalized_hostname:
        return None

    effective_port = (
        explicit_port
        if explicit_port is not None
        else (443 if scheme == "https" else 80)
    )

    path = parsed.path if parsed.path else "/"
    if not path.startswith("/"):
        path = "/" + path
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path

    # Format IPv6 literals with brackets in reconstructed URL
    ip_obj = _try_parse_ip(normalized_hostname)
    host_for_url = (
        f"[{normalized_hostname}]"
        if isinstance(ip_obj, ipaddress.IPv6Address)
        else normalized_hostname
    )
    if explicit_port is not None:
        netloc_for_url = f"{host_for_url}:{explicit_port}"
    else:
        netloc_for_url = host_for_url

    normalized_url = urllib.parse.urlunsplit(
        (scheme, netloc_for_url, path, parsed.query, "")
    )

    return {
        "scheme": scheme,
        "hostname": normalized_hostname,
        "port": effective_port,
        "explicit_port": explicit_port,
        "path_and_query": path_and_query,
        "normalized_url": normalized_url,
    }


def validate_request_headers(
    headers: Optional[Dict[str, str]],
    *,
    allow_custom_user_agent: Optional[bool] = None,
) -> Optional[Dict[str, str]]:
    """
    Validates caller-supplied HTTP request headers:
    - Enforces RFC 9110 token syntax on header names.
    - Rejects control characters (0x00-0x1F, 0x7F) in header values.
    - Rejects caller-supplied 'Host' headers to prevent destination identity spoofing.
    - Preserves config.USER_AGENT unless allow_custom_user_agent (or
      config.ALLOW_CUSTOM_USER_AGENT) is explicitly True.

    Returns a validated headers dict including 'User-Agent', or None if invalid.
    """
    validated: Dict[str, str] = {"User-Agent": config.USER_AGENT}
    if headers is None:
        return validated

    if not isinstance(headers, dict):
        return None

    eff_allow_ua = (
        config.ALLOW_CUSTOM_USER_AGENT
        if allow_custom_user_agent is None
        else allow_custom_user_agent
    )

    for hk, hv in headers.items():
        if not isinstance(hk, str) or not isinstance(hv, str):
            return None

        if not hk or not _HTTP_TOKEN_RE.match(hk):
            return None

        for ch in hv:
            if ord(ch) < 0x20 or ord(ch) == 0x7F:
                return None

        hk_lower = hk.lower()
        if hk_lower == "host":
            logger.debug("Rejected request with caller-supplied Host header.")
            return None

        if hk_lower == "user-agent":
            if eff_allow_ua is True and hv.strip():
                validated["User-Agent"] = hv
            else:
                logger.debug(
                    "Preserving default User-Agent (ALLOW_CUSTOM_USER_AGENT is False)."
                )
            continue

        validated[hk] = hv

    return validated


def _ip_matches_entry(ip_obj: ipaddress._BaseAddress, entry: str) -> bool:
    """
    Checks whether an ipaddress object matches an exact IP string or CIDR string.
    """
    if not isinstance(entry, str) or not entry.strip():
        return False
    cleaned = entry.strip()
    try:
        if "/" in cleaned:
            net = ipaddress.ip_network(cleaned, strict=False)
            return ip_obj in net
        target_ip = ipaddress.ip_address(cleaned)
        return ip_obj == target_ip
    except ValueError:
        return False


def is_host_in_scope(
    hostname: str,
    authorized_domains: Optional[Iterable[str]] = None,
    authorized_ips: Optional[Iterable[str]] = None,
    allow_local_lab: Optional[bool] = None,
    local_lab_hosts: Optional[Iterable[str]] = None,
    local_lab_networks: Optional[Iterable[str]] = None,
) -> bool:
    """
    Determines whether a normalized hostname or IP literal falls within the
    explicitly configured authorized scope.

    Fails closed (returns False) when no scope is configured.
    Respects DNS label boundaries so lookalike domains (e.g. "evil-example.com")
    are never matched by "example.com".
    """
    host = normalize_host(hostname)
    if not host:
        return False

    # 1. Unconditionally reject always-blocked hostnames (and their subdomains)
    for blocked in config.ALWAYS_BLOCKED_HOSTS:
        blocked_norm = normalize_host(blocked)
        if blocked_norm and (
            host == blocked_norm or host.endswith("." + blocked_norm)
        ):
            return False

    eff_domains = _resolve_scope_param(
        "authorized_domains", authorized_domains, config.AUTHORIZED_DOMAINS
    )
    eff_ips = _resolve_scope_param(
        "authorized_ips", authorized_ips, config.AUTHORIZED_IPS
    )
    eff_lab = _resolve_scope_param(
        "allow_local_lab", allow_local_lab, config.ALLOW_LOCAL_LAB
    )
    eff_lab_hosts = _resolve_scope_param(
        "local_lab_hosts", local_lab_hosts, config.LOCAL_LAB_ALLOWED_HOSTS
    )
    eff_lab_nets = _resolve_scope_param(
        "local_lab_networks",
        local_lab_networks,
        config.LOCAL_LAB_ALLOWED_NETWORKS,
    )

    ip_obj = _try_parse_ip(host)
    if ip_obj is not None:
        # Check against always-blocked IPs and networks first
        if not is_ip_permitted(
            str(ip_obj),
            allow_local_lab=eff_lab,
            local_lab_networks=eff_lab_nets,
        ):
            return False

        for ip_entry in eff_ips:
            if _ip_matches_entry(ip_obj, ip_entry):
                return True

        if eff_lab:
            for lab_entry in eff_lab_hosts:
                if _ip_matches_entry(ip_obj, lab_entry):
                    return True

        return False

    # Host is a domain name: match against authorized_domains with strict label boundaries
    for raw_domain in eff_domains:
        if not isinstance(raw_domain, str):
            continue
        cleaned_domain = raw_domain.strip().lower()
        if cleaned_domain.startswith("*."):
            cleaned_domain = cleaned_domain[2:]
        scope_domain = normalize_host(cleaned_domain)
        if not scope_domain or _try_parse_ip(scope_domain) is not None:
            continue

        if host == scope_domain or host.endswith("." + scope_domain):
            return True

    if eff_lab:
        for raw_lab_host in eff_lab_hosts:
            if not isinstance(raw_lab_host, str):
                continue
            lab_domain = normalize_host(raw_lab_host.strip())
            if not lab_domain or _try_parse_ip(lab_domain) is not None:
                continue
            if host == lab_domain or host.endswith("." + lab_domain):
                return True

    return False


def _extract_ip_candidates(
    ip_obj: ipaddress._BaseAddress,
) -> List[ipaddress._BaseAddress]:
    """
    Returns the IP address object along with any embedded/mapped IPv4 addresses
    (e.g., IPv4-mapped IPv6 ::ffff:169.254.169.254, 6to4, or Teredo) so transition
    mechanisms cannot bypass IPv4 blocklists.
    """
    candidates: List[ipaddress._BaseAddress] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            candidates.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            candidates.append(server_ip)
            candidates.append(client_ip)
    return candidates


def _is_unconditionally_blocked_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    """
    Returns True if ip_obj or any extracted/mapped IPv4 candidate (IPv4-mapped,
    6to4, Teredo) is link-local, unspecified, multicast, or matches
    ALWAYS_BLOCKED_IPS / ALWAYS_BLOCKED_NETWORKS.
    """
    for cand in _extract_ip_candidates(ip_obj):
        if cand.is_link_local or cand.is_unspecified or cand.is_multicast:
            return True

        for blocked_ip in config.ALWAYS_BLOCKED_IPS:
            if _ip_matches_entry(cand, blocked_ip):
                return True

        for blocked_net in config.ALWAYS_BLOCKED_NETWORKS:
            if _ip_matches_entry(cand, blocked_net):
                return True

    return False


def is_ip_permitted(
    ip_str: str,
    allow_local_lab: Optional[bool] = None,
    local_lab_networks: Optional[Iterable[str]] = None,
) -> bool:
    """
    Validates a resolved IPv4 or IPv6 address against destination security policy:
    1. Always rejects link-local, cloud metadata, unspecified, multicast, and
       configured ALWAYS_BLOCKED_IPS / ALWAYS_BLOCKED_NETWORKS regardless of lab mode.
    2. Rejects loopback, private, reserved, and non-global addresses unless
       allow_local_lab is True AND the address falls within local_lab_networks.
    """
    ip_obj = _try_parse_ip(ip_str)
    if ip_obj is None:
        return False

    eff_lab = _resolve_scope_param(
        "allow_local_lab", allow_local_lab, config.ALLOW_LOCAL_LAB
    )
    eff_lab_nets = list(
        _resolve_scope_param(
            "local_lab_networks",
            local_lab_networks,
            config.LOCAL_LAB_ALLOWED_NETWORKS,
        )
    )

    # Step 1: Unconditional block check on all candidate representations
    if _is_unconditionally_blocked_ip(ip_obj):
        return False

    candidates = _extract_ip_candidates(ip_obj)

    # Step 2: Check global vs. loopback/private/non-global policy
    effective_targets = (
        [ip_obj.ipv4_mapped]
        if (
            isinstance(ip_obj, ipaddress.IPv6Address)
            and ip_obj.ipv4_mapped is not None
        )
        else candidates
    )

    for target in effective_targets:
        is_public_global = (
            target.is_global
            and not target.is_loopback
            and not target.is_private
            and not target.is_reserved
            and not target.is_link_local
            and not target.is_multicast
            and not target.is_unspecified
        )
        if not is_public_global:
            if not eff_lab:
                return False
            matched_lab_net = False
            for net_str in eff_lab_nets:
                if _ip_matches_entry(target, net_str):
                    matched_lab_net = True
                    break
            if not matched_lab_net:
                return False

    return True


def resolve_and_validate_host(
    hostname: str,
    port: int,
    allow_local_lab: Optional[bool] = None,
    local_lab_networks: Optional[Iterable[str]] = None,
) -> Optional[List[str]]:
    """
    Resolves a hostname via socket.getaddrinfo() and verifies that EVERY resolved
    address complies with is_ip_permitted().

    Returns a non-empty list of validated IP strings if and only if resolution
    succeeds and all resolved addresses are permitted; otherwise returns None.
    """
    norm_host = normalize_host(hostname)
    if not norm_host:
        return None

    try:
        addr_info = socket.getaddrinfo(
            norm_host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
    except (socket.gaierror, OSError, ValueError) as e:
        logger.debug(f"DNS resolution failed for {norm_host}:{port}: {e}")
        return None

    if not addr_info:
        logger.debug(f"DNS resolution returned no addresses for {norm_host}:{port}")
        return None

    resolved_ips: List[str] = []
    for entry in addr_info:
        try:
            sockaddr = entry[4]
            ip_str = sockaddr[0]
        except (IndexError, TypeError):
            return None

        # Reject any address containing an IPv6 scope/zone ID
        if not isinstance(ip_str, str) or "%" in ip_str:
            logger.debug(f"Rejected scoped address for {norm_host}")
            return None

        if not is_ip_permitted(
            ip_str,
            allow_local_lab=allow_local_lab,
            local_lab_networks=local_lab_networks,
        ):
            logger.debug(
                f"Destination IP policy rejected address {ip_str} for host {norm_host}"
            )
            return None

        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    return resolved_ips if resolved_ips else None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    Prevents urllib from automatically following 3xx redirects so that redirect
    responses can either be returned directly or revalidated at each hop.
    """

    def http_error_302(self, req, fp, code, msg, headers):
        return urllib.error.HTTPError(req.full_url, code, msg, headers, fp)

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """
    HTTPConnection subclass that connects the TCP socket to a pre-validated,
    pinned IP address while preserving the original Host header.
    """

    def __init__(self, host: str, *args, pinned_ip: Optional[str] = None, **kwargs):
        super().__init__(host, *args, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        if self._pinned_ip:
            orig_host = self.host
            try:
                self.host = self._pinned_ip
                super().connect()
            finally:
                self.host = orig_host
        else:
            super().connect()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """
    HTTPSConnection subclass that connects the underlying TCP socket to a
    pre-validated, pinned IP address while preserving the original hostname
    for TLS SNI and X.509 certificate hostname verification (server_hostname).
    """

    def __init__(
        self,
        host: str,
        *args,
        pinned_ip: Optional[str] = None,
        server_hostname: Optional[str] = None,
        **kwargs,
    ):
        super().__init__(host, *args, **kwargs)
        self._pinned_ip = pinned_ip
        self._sni_hostname = server_hostname or host

    def connect(self) -> None:
        target_ip = self._pinned_ip or self.host
        sock = socket.create_connection(
            (target_ip, self.port),
            self.timeout,
            self.source_address,
        )
        try:
            if self._tunnel_host:
                self.sock = sock
                self._tunnel()
            self.sock = self._context.wrap_socket(
                sock, server_hostname=self._sni_hostname
            )
        except Exception:
            sock.close()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ip: str):
        super().__init__()
        self._pinned_ip = pinned_ip

    def http_open(self, req):
        return self.do_open(self._make_connection, req)

    def _make_connection(self, host, **kwargs):
        return _PinnedHTTPConnection(host, pinned_ip=self._pinned_ip, **kwargs)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ip: str, context: ssl.SSLContext, server_hostname: str):
        super().__init__(context=context)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname

    def https_open(self, req):
        return self.do_open(
            self._make_connection, req, context=self._context
        )

    def _make_connection(self, host, **kwargs):
        return _PinnedHTTPSConnection(
            host,
            pinned_ip=self._pinned_ip,
            server_hostname=self._server_hostname,
            **kwargs,
        )


def _extract_headers(
    raw_headers: Any,
) -> Tuple[Dict[str, str], Dict[str, List[str]]]:
    """
    Extracts HTTP response headers without losing repeated headers (such as
    multiple Set-Cookie headers).

    Returns:
        - headers (Dict[str, str]): Lowercase header name -> string value.
          Multiple Set-Cookie values are joined with "\\n" (since cookie dates
          may contain commas), and other repeated headers are joined with ", ".
        - multi_headers (Dict[str, List[str]]): Lowercase header name -> list
          of all values received in order.
    """
    multi_headers: Dict[str, List[str]] = {}
    if raw_headers is not None and hasattr(raw_headers, "items"):
        for k, v in raw_headers.items():
            if k is None or v is None:
                continue
            k_lower = str(k).lower()
            if isinstance(v, (list, tuple)):
                values = [str(item) for item in v if item is not None]
            else:
                values = [str(v)]
            if k_lower not in multi_headers:
                multi_headers[k_lower] = []
            multi_headers[k_lower].extend(values)

    headers: Dict[str, str] = {}
    for k_lower, values in multi_headers.items():
        if len(values) == 1:
            headers[k_lower] = values[0]
        elif k_lower == "set-cookie":
            headers[k_lower] = "\n".join(values)
        else:
            headers[k_lower] = ", ".join(values)

    return headers, multi_headers


def _read_bounded_body(stream: Any, max_body_size: int) -> Tuple[str, bool]:
    """
    Safely reads up to max_body_size bytes from an HTTP response or HTTPError
    stream (peeking 1 extra byte to detect truncation) and decodes as UTF-8.

    Returns (decoded_body, body_truncated).
    """
    if stream is None or max_body_size < 0:
        return "", False
    try:
        raw = stream.read(max_body_size + 1)
        if isinstance(raw, bytes):
            is_truncated = len(raw) > max_body_size
            bounded = raw[:max_body_size] if max_body_size > 0 else b""
            return bounded.decode("utf-8", errors="ignore"), is_truncated
        if isinstance(raw, str):
            is_truncated = len(raw) > max_body_size
            bounded_str = raw[:max_body_size] if max_body_size > 0 else ""
            return bounded_str, is_truncated
        return "", False
    except (OSError, ValueError, http.client.HTTPException):
        return "", False


def _close_stream_safely(stream: Any) -> None:
    """
    Ensures an HTTPResponse or HTTPError stream (and any underlying fp) is closed.
    """
    if stream is None:
        return
    try:
        close_fn = getattr(stream, "close", None)
        if callable(close_fn):
            close_fn()
    except Exception:
        pass
    try:
        fp = getattr(stream, "fp", None)
        if fp is not None and fp is not stream:
            fp_close = getattr(fp, "close", None)
            if callable(fp_close):
                fp_close()
    except Exception:
        pass


def safe_request(
    url: str,
    method: str = "GET",
    timeout: Optional[int] = None,
    max_body_size: Optional[int] = None,
    *,
    headers: Optional[Dict[str, str]] = None,
    app_config: Optional[Any] = None,
    authorized_domains: Optional[Iterable[str]] = None,
    authorized_ips: Optional[Iterable[str]] = None,
    allow_local_lab: Optional[bool] = None,
    local_lab_hosts: Optional[Iterable[str]] = None,
    local_lab_networks: Optional[Iterable[str]] = None,
    follow_redirects: Optional[bool] = None,
    max_redirects: Optional[int] = None,
    cafile: Optional[str] = None,
    **extra_kwargs: Any,
) -> Optional[Dict[str, Any]]:
    """
    Performs a scope-validated, SSRF-hardened, TLS-verified, non-destructive
    HTTP/HTTPS request.

    Response Dictionary Format (when a response is received):
        {
            "status_code": int,
            "headers": Dict[str, str],            # Lowercase keys; repeated Set-Cookie joined by '\\n'
            "multi_headers": Dict[str, List[str]],# Lowercase keys -> list of all values
            "body": str,                          # Bounded to max_body_size bytes
            "body_truncated": bool,               # True if response body exceeded max_body_size
            "truncated": bool                     # Alias for body_truncated
        }
    Returns None if validation fails or a network/TLS/timeout error occurs.
    """
    # Accept either app_config or config keyword argument
    effective_cfg = app_config if app_config is not None else extra_kwargs.pop("config", None)
    detailed_error = extra_kwargs.pop("detailed_error", False)

    def _fail(category: str, detail: str) -> Optional[Dict[str, Any]]:
        logger.debug(f"{category}: {detail}")
        if detailed_error:
            return {
                "status_code": None,
                "headers": {},
                "multi_headers": {},
                "body": "",
                "body_truncated": False,
                "truncated": False,
                "error": category,
                "error_detail": detail,
            }
        return None

    if effective_cfg is not None:
        if authorized_domains is None and hasattr(effective_cfg, "authorized_domains"):
            authorized_domains = effective_cfg.authorized_domains
        if authorized_ips is None and hasattr(effective_cfg, "authorized_ips"):
            authorized_ips = effective_cfg.authorized_ips
        if allow_local_lab is None and hasattr(effective_cfg, "allow_local_lab"):
            allow_local_lab = effective_cfg.allow_local_lab
        if local_lab_hosts is None and hasattr(effective_cfg, "local_lab_allowed_hosts"):
            local_lab_hosts = effective_cfg.local_lab_allowed_hosts
        if local_lab_networks is None and hasattr(effective_cfg, "local_lab_allowed_networks"):
            local_lab_networks = effective_cfg.local_lab_allowed_networks
        if timeout is None and hasattr(effective_cfg, "http_timeout"):
            timeout = effective_cfg.http_timeout
        if max_body_size is None and hasattr(effective_cfg, "max_response_body_bytes"):
            max_body_size = effective_cfg.max_response_body_bytes
        if follow_redirects is None and hasattr(effective_cfg, "follow_redirects"):
            follow_redirects = effective_cfg.follow_redirects
        if max_redirects is None and hasattr(effective_cfg, "max_redirects"):
            max_redirects = effective_cfg.max_redirects

    eff_timeout = config.HTTP_TIMEOUT if timeout is None else timeout
    eff_max_body = (
        config.MAX_RESPONSE_BODY_BYTES if max_body_size is None else max_body_size
    )
    eff_follow_redirects = (
        config.FOLLOW_REDIRECTS_DEFAULT
        if follow_redirects is None
        else follow_redirects
    )
    eff_max_redirects = (
        config.MAX_REDIRECTS if max_redirects is None else max_redirects
    )

    if (
        isinstance(eff_timeout, bool)
        or not isinstance(eff_timeout, (int, float))
        or eff_timeout <= 0
    ):
        return _fail("invalid_configuration", "Rejected request due to invalid timeout configuration.")

    if (
        isinstance(eff_max_body, bool)
        or not isinstance(eff_max_body, int)
        or eff_max_body < 0
    ):
        return _fail("invalid_configuration", "Rejected request due to invalid max_body_size configuration.")

    if not isinstance(eff_follow_redirects, bool):
        return _fail("invalid_configuration", "Rejected request due to non-boolean follow_redirects value.")

    if (
        isinstance(eff_max_redirects, bool)
        or not isinstance(eff_max_redirects, int)
        or eff_max_redirects < 0
        or eff_max_redirects > config.MAX_REDIRECTS_UPPER_BOUND
    ):
        return _fail("invalid_configuration", "Rejected request due to invalid max_redirects configuration.")

    if not isinstance(method, str) or not method.strip():
        return _fail("invalid_configuration", "HTTP method must be a non-empty string.")
    current_method = method.strip().upper()
    if current_method not in {m.upper() for m in config.PERMITTED_HTTP_METHODS}:
        return _fail("invalid_configuration", f"Rejected disallowed HTTP method: {current_method}")

    # Validate caller-supplied headers before making any network calls
    req_headers = validate_request_headers(headers)
    if req_headers is None:
        return _fail("invalid_configuration", "Rejected request due to invalid caller-supplied headers.")

    current_url = url
    redirects_followed = 0

    while True:
        safe_log_url = _sanitize_url_for_log(current_url)

        # 1. Validate URL syntax, scheme, credentials, port, and hostname
        parsed_target = parse_and_validate_url(current_url)
        if parsed_target is None:
            return _fail("invalid_url", f"Rejected invalid or disallowed URL: {safe_log_url}")

        scheme = parsed_target["scheme"]
        hostname = parsed_target["hostname"]
        port = parsed_target["port"]
        normalized_url = parsed_target["normalized_url"]

        # 2. Enforce authorized target scope
        if not is_host_in_scope(
            hostname,
            authorized_domains=authorized_domains,
            authorized_ips=authorized_ips,
            allow_local_lab=allow_local_lab,
            local_lab_hosts=local_lab_hosts,
            local_lab_networks=local_lab_networks,
        ):
            # Check if it was an unconditionally blocked destination (host or IP)
            is_blocked = False
            for blocked in config.ALWAYS_BLOCKED_HOSTS:
                blocked_norm = normalize_host(blocked)
                if blocked_norm and (
                    hostname == blocked_norm or hostname.endswith("." + blocked_norm)
                ):
                    is_blocked = True
                    break

            if not is_blocked:
                ip_obj = _try_parse_ip(hostname)
                if ip_obj is not None and _is_unconditionally_blocked_ip(ip_obj):
                    is_blocked = True

            if is_blocked:
                return _fail(
                    "blocked_destination",
                    f"Rejected unconditionally blocked destination: {hostname}",
                )
            return _fail(
                "scope_rejected", f"Rejected out-of-scope target host: {hostname}"
            )

        # 3. Resolve DNS and validate ALL resulting destination IP addresses
        validated_ips = resolve_and_validate_host(
            hostname,
            port,
            allow_local_lab=allow_local_lab,
            local_lab_networks=local_lab_networks,
        )
        if not validated_ips:
            try:
                addr_info = socket.getaddrinfo(
                    hostname, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
                )
                if not addr_info:
                    return _fail("dns_failure", f"DNS resolution returned no addresses for {hostname}:{port}")
                return _fail(
                    "blocked_destination",
                    f"Destination IP policy rejected resolved address for host {hostname}:{port}",
                )
            except Exception:
                return _fail("dns_failure", f"DNS resolution failed for {hostname}:{port}")

        pinned_ip = validated_ips[0]

        # 4. Prepare request and verified SSL context
        req = urllib.request.Request(
            normalized_url, method=current_method, headers=dict(req_headers)
        )

        try:
            ctx = ssl.create_default_context(cafile=cafile)
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED

            opener = urllib.request.build_opener(
                _NoRedirectHandler(),
                _PinnedHTTPHandler(pinned_ip),
                _PinnedHTTPSHandler(
                    pinned_ip, context=ctx, server_hostname=hostname
                ),
            )

            response = opener.open(req, timeout=eff_timeout)
            try:
                status_code = response.getcode()
                resp_headers, resp_multi_headers = _extract_headers(
                    response.headers
                )
                body, body_truncated = _read_bounded_body(response, eff_max_body)
                result = {
                    "status_code": status_code,
                    "headers": resp_headers,
                    "multi_headers": resp_multi_headers,
                    "body": body,
                    "body_truncated": body_truncated,
                    "truncated": body_truncated,
                }
                if detailed_error:
                    result["error"] = None
                    result["error_detail"] = None
            finally:
                _close_stream_safely(response)
        except urllib.error.HTTPError as e:
            try:
                resp_headers, resp_multi_headers = _extract_headers(e.headers)
                body, body_truncated = _read_bounded_body(e, eff_max_body)
                result = {
                    "status_code": e.code,
                    "headers": resp_headers,
                    "multi_headers": resp_multi_headers,
                    "body": body,
                    "body_truncated": body_truncated,
                    "truncated": body_truncated,
                }
                if detailed_error:
                    result["error"] = None
                    result["error_detail"] = None
            finally:
                _close_stream_safely(e)
        except (
            urllib.error.URLError,
            TimeoutError,
            socket.timeout,
            ConnectionError,
            ssl.SSLError,
            http.client.HTTPException,
            OSError,
            ValueError,
        ) as e:
            reason = getattr(e, "reason", e)
            reason_str = str(reason).lower()
            detail_str = f"{type(reason).__name__}: {reason}"

            if isinstance(reason, ssl.SSLCertVerificationError) or (
                isinstance(reason, ssl.SSLError)
                and (
                    "certificate_verify_failed" in reason_str
                    or "certificate verify failed" in reason_str
                )
            ):
                if "hostname" in reason_str or "match" in reason_str:
                    err_cat = "hostname_mismatch"
                elif "expired" in reason_str:
                    err_cat = "tls_expired_certificate"
                else:
                    err_cat = "tls_verification_failed"
            elif isinstance(reason, ssl.SSLError):
                err_cat = "tls_handshake_failed"
            elif (
                isinstance(reason, ConnectionRefusedError)
                or (isinstance(reason, OSError) and getattr(reason, "errno", None) in (111, 61))
                or "refused" in reason_str
            ):
                err_cat = "connection_refused"
            elif isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in reason_str:
                err_cat = "connection_timeout"
            elif isinstance(reason, (ConnectionResetError, http.client.RemoteDisconnected)):
                err_cat = "connection_refused"
            else:
                err_cat = "connection_failed"

            return _fail(err_cat, f"Connection failed for {safe_log_url}: {detail_str}")

        # 5. Handle 3xx redirects safely
        if result["status_code"] in _REDIRECT_STATUS_CODES:
            location_values = result["multi_headers"].get("location", [])
            if len(location_values) > 1:
                return _fail(
                    "redirect_rejected",
                    f"Rejected redirect response at {safe_log_url} with ambiguous multiple Location headers.",
                )

            if not eff_follow_redirects:
                return result

            if not location_values:
                return result

            raw_location = location_values[0]
            if not isinstance(raw_location, str) or not raw_location.strip():
                return result
            for ch in raw_location:
                if ord(ch) < 0x20 or ord(ch) == 0x7F:
                    return _fail(
                        "redirect_rejected",
                        f"Rejected redirect Location containing control characters at {safe_log_url}",
                    )

            if redirects_followed >= eff_max_redirects:
                return _fail(
                    "redirect_rejected",
                    f"Maximum redirects ({eff_max_redirects}) exceeded at {safe_log_url}",
                )

            # Resolve relative redirect Location against the current normalized URL
            next_url = urllib.parse.urljoin(normalized_url, raw_location.strip())
            next_parsed = parse_and_validate_url(next_url)
            if next_parsed is None:
                return _fail("redirect_rejected", f"Rejected invalid redirect target from {safe_log_url}")

            # Block HTTPS -> HTTP protocol downgrade on redirects
            if scheme == "https" and next_parsed["scheme"] == "http":
                return _fail(
                    "redirect_rejected",
                    f"Rejected HTTPS-to-HTTP downgrade redirect from {safe_log_url}",
                )

            redirects_followed += 1
            if result["status_code"] in (301, 302, 303) and current_method not in (
                "GET",
                "HEAD",
            ):
                current_method = "GET"
            current_url = next_url
            continue

        return result
