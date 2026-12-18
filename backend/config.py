"""
Central configuration constants for ChainRecon HTTP utility and scanner scope control.

Security Defaults:
- Fail-closed target scope: No domains or IP addresses are authorized by default.
  Assessment configurations must explicitly populate AUTHORIZED_DOMAINS or
  AUTHORIZED_IPS (or pass scope parameters to safe_request) before any outbound
  HTTP/HTTPS requests are permitted.
- Local-lab mode is disabled by default (ALLOW_LOCAL_LAB = False). Enabling
  ALLOW_LOCAL_LAB permits only explicitly configured local-lab hosts and networks
  (defaulting strictly to loopback 127.0.0.0/8 and ::1/128), NOT arbitrary RFC 1918
  private networks, and NEVER bypasses always-blocked metadata or link-local ranges.
"""

from dataclasses import dataclass, field
import ipaddress
import json
import os
import re
from typing import Any, Dict, Iterable, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# HTTP Request Limits & Defaults
# ---------------------------------------------------------------------------

# Default socket and HTTP request timeout in seconds
HTTP_TIMEOUT: int = 3

# Maximum number of response body bytes read per request (10 KiB)
MAX_RESPONSE_BODY_BYTES: int = 10240

# Whether safe_request follows HTTP 3xx redirects by default
FOLLOW_REDIRECTS_DEFAULT: bool = False

# Maximum number of redirect hops permitted when redirect following is enabled
MAX_REDIRECTS: int = 3

# Hard upper bound on max_redirects accepted by safe_request
MAX_REDIRECTS_UPPER_BOUND: int = 10

# Permitted URL schemes for outbound scanner requests (lowercase)
PERMITTED_SCHEMES: Tuple[str, ...] = ("http", "https")

# Permitted HTTP methods for non-destructive scanner checks
PERMITTED_HTTP_METHODS: Tuple[str, ...] = ("GET", "HEAD", "OPTIONS")

# Default User-Agent header sent by the scanner
USER_AGENT: str = "ChainRecon-Scanner/1.0"

# Whether caller-supplied headers are allowed to override the default USER_AGENT
ALLOW_CUSTOM_USER_AGENT: bool = False

# ---------------------------------------------------------------------------
# Target Scope Configuration (Fail-Closed Defaults)
# ---------------------------------------------------------------------------

# Explicitly authorized target root domains or hostnames.
# Each entry authorizes the exact hostname and its valid subdomains (respecting
# DNS label boundaries, so "example.com" permits "api.example.com" but rejects
# "evil-example.com"). Empty by default so unconfigured runs fail closed.
AUTHORIZED_DOMAINS: Tuple[str, ...] = ()

# Explicitly authorized target IP addresses or CIDR ranges.
# Note: Non-global (loopback/private) IPs listed here still require
# ALLOW_LOCAL_LAB = True and coverage in LOCAL_LAB_ALLOWED_NETWORKS.
AUTHORIZED_IPS: Tuple[str, ...] = ()

# ---------------------------------------------------------------------------
# Local-Lab Mode Configuration
# ---------------------------------------------------------------------------

# Whether loopback or explicitly listed local-lab private networks are permitted.
# Even when True:
#   1. The requested host/IP must still match AUTHORIZED_DOMAINS, AUTHORIZED_IPS,
#      or LOCAL_LAB_ALLOWED_HOSTS.
#   2. Any resolved non-global IP must fall within LOCAL_LAB_ALLOWED_NETWORKS.
#   3. ALWAYS_BLOCKED_* destinations (link-local, cloud metadata, multicast,
#      unspecified, reserved) remain unconditionally blocked.
ALLOW_LOCAL_LAB: bool = False

# Hostnames automatically considered in-scope when ALLOW_LOCAL_LAB is True
LOCAL_LAB_ALLOWED_HOSTS: Tuple[str, ...] = (
    "localhost",
    "127.0.0.1",
    "::1",
)

# Non-global CIDR networks permitted when ALLOW_LOCAL_LAB is True.
# Defaults strictly to IPv4/IPv6 loopback so enabling local-lab mode does NOT
# silently permit scanning arbitrary RFC 1918 private networks (10/8, 172.16/12,
# 192.168/16). To scan a dedicated local lab subnet, add only that subnet here.
LOCAL_LAB_ALLOWED_NETWORKS: Tuple[str, ...] = (
    "127.0.0.0/8",
    "::1/128",
)

# ---------------------------------------------------------------------------
# Always-Blocked Destinations (Never Bypassed)
# ---------------------------------------------------------------------------

# Hostnames that are unconditionally blocked regardless of scope or local-lab mode
ALWAYS_BLOCKED_HOSTS: Tuple[str, ...] = (
    "metadata.google.internal",
    "metadata",
    "instance-data",
)

# Specific cloud metadata and special IP addresses unconditionally blocked:
# - 169.254.169.254: AWS / GCP / Azure / OpenStack / DigitalOcean IMDS
# - 169.254.170.2: AWS ECS task metadata endpoint
# - fd00:ec2::254: AWS IPv6 IMDS endpoint
# - 100.100.100.200: Alibaba Cloud metadata endpoint
ALWAYS_BLOCKED_IPS: Tuple[str, ...] = (
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
    "100.100.100.200",
)

# IPv4 and IPv6 CIDR ranges that are unconditionally blocked regardless of config:
# - 169.254.0.0/16: IPv4 Link-Local (RFC 3927) & Cloud Metadata
# - fe80::/10: IPv6 Link-Local
# - 0.0.0.0/8: IPv4 "This" network / Unspecified (RFC 1122)
# - ::/128: IPv6 Unspecified
# - 224.0.0.0/4: IPv4 Multicast (RFC 5771)
# - ff00::/8: IPv6 Multicast
# - 255.255.255.255/32: IPv4 Limited Broadcast
# - 240.0.0.0/4: IPv4 Reserved (RFC 1112)
ALWAYS_BLOCKED_NETWORKS: Tuple[str, ...] = (
    "169.254.0.0/16",
    "fe80::/10",
    "0.0.0.0/8",
    "::/128",
    "224.0.0.0/4",
    "ff00::/8",
    "255.255.255.255/32",
    "240.0.0.0/4",
)

# ---------------------------------------------------------------------------
# Tool Paths & External OSINT Source Limits
# ---------------------------------------------------------------------------

SUBFINDER_PATH: Optional[str] = None
SUBFINDER_TIMEOUT: int = 60
NMAP_PATH: Optional[str] = None

# Third-party OSINT public APIs (crt.sh, Wayback Machine)
EXTERNAL_SOURCE_TIMEOUT: int = 15
EXTERNAL_SOURCE_MAX_RESPONSE_BYTES: int = 10 * 1024 * 1024  # 10 MiB limit

# Default output file paths
DEFAULT_ASSETS_OUTPUT: str = "data/assets/asset_list.json"
DEFAULT_FINDINGS_OUTPUT: str = "data/findings/findings.json"
DEFAULT_CORRELATIONS_OUTPUT: str = "data/correlations/correlations.json"
DEFAULT_REPORT_OUTPUT: str = "data/reports/report.json"
DEFAULT_HTML_REPORT_OUTPUT: str = "data/reports/report.html"

_DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
_DNS_LABEL_REGEX = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "WARN", "ERROR", "CRITICAL"})
_LOCAL_PRIVATE_NETWORK_STRS: Tuple[str, ...] = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
)
_LOCAL_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(net, strict=False) for net in _LOCAL_PRIVATE_NETWORK_STRS
)
_IPV4_MAPPED_PREFIX = ipaddress.ip_network("::ffff:0:0/96")
_SIXTOFOUR_PREFIX = ipaddress.ip_network("2002::/16")
_TEREDO_PREFIX = ipaddress.ip_network("2001:0000::/32")
_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_APP_CONFIG_FIELDS = frozenset({
    "target_domain",
    "authorized_domains",
    "authorized_ips",
    "authorized_provider_domains",
    "allow_local_lab",
    "local_lab_allowed_hosts",
    "local_lab_allowed_networks",
    "http_timeout",
    "max_response_body_bytes",
    "follow_redirects",
    "max_redirects",
    "permitted_schemes",
    "permitted_http_methods",
    "user_agent",
    "allow_custom_user_agent",
    "subfinder_path",
    "subfinder_timeout",
    "nmap_path",
    "external_source_timeout",
    "external_source_max_bytes",
    "assets_output",
    "findings_output",
    "correlations_output",
    "report_output",
    "html_report_output",
    "log_level",
    "enable_crtsh",
    "enable_wayback",
})
_NULLABLE_CONFIG_FIELDS = frozenset({"target_domain", "subfinder_path", "nmap_path"})


def _strip_single_trailing_dot(value: str) -> str:
    """Strips at most one trailing DNS root dot."""
    return value[:-1] if value.endswith(".") else value


def _try_parse_ip_or_network(value: str):
    """
    Parses a string into an IPv4/IPv6 address or network.
    Returns (ip_obj, net_obj).
    """
    cleaned = value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    elif "[" in cleaned or "]" in cleaned:
        return None, None
    try:
        if "/" in cleaned:
            return None, ipaddress.ip_network(cleaned, strict=False)
        return ipaddress.ip_address(cleaned), None
    except ValueError:
        return None, None


def _extract_ip_candidates(ip_obj) -> Tuple[Any, ...]:
    """
    Returns ip_obj along with embedded/mapped IPv4 transition addresses
    so transition formats cannot bypass IP checks.
    """
    candidates = [ip_obj]

    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        elif ip_obj in _NAT64_PREFIX:
            candidates.append(
                ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            )

        if ip_obj.sixtofour is not None:
            candidates.append(ip_obj.sixtofour)

        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            candidates.append(server_ip)
            candidates.append(client_ip)

    return tuple(candidates)

def _is_ip_in_blocked_ranges(ip_obj) -> bool:
    """Checks whether an ip_address (or embedded transition IP) falls into always-blocked ranges."""
    blocked_ips = []
    for blocked_str in ALWAYS_BLOCKED_IPS:
        try:
            blocked_ips.append(ipaddress.ip_address(blocked_str))
        except ValueError:
            continue

    blocked_nets = []
    for net_str in ALWAYS_BLOCKED_NETWORKS:
        try:
            blocked_nets.append(ipaddress.ip_network(net_str, strict=False))
        except ValueError:
            continue

    for cand in _extract_ip_candidates(ip_obj):
        if cand.is_link_local or cand.is_unspecified or cand.is_multicast:
            return True
        if any(cand == b_ip for b_ip in blocked_ips):
            return True
        if any(cand in b_net for b_net in blocked_nets if cand.version == b_net.version):
            return True

    return False


def _ipv4_network_blocked(v4_net: ipaddress.IPv4Network) -> Optional[str]:
    """
    Returns a blocked network/IP string if v4_net overlaps any IPv4 entry in
    ALWAYS_BLOCKED_NETWORKS or contains any IPv4 entry in ALWAYS_BLOCKED_IPS.
    """
    for blocked_net_str in ALWAYS_BLOCKED_NETWORKS:
        blocked_net = ipaddress.ip_network(blocked_net_str, strict=False)
        if isinstance(blocked_net, ipaddress.IPv4Network) and v4_net.overlaps(blocked_net):
            return blocked_net_str

    for blocked_ip_str in ALWAYS_BLOCKED_IPS:
        blocked_ip = ipaddress.ip_address(blocked_ip_str)
        if isinstance(blocked_ip, ipaddress.IPv4Address) and blocked_ip in v4_net:
            return blocked_ip_str

    return None


def _extract_embedded_ipv4_network(
    net_obj: ipaddress.IPv6Network,
    transition_prefix: ipaddress.IPv6Network,
    *,
    shift: int,
    prefix_offset: int,
    complemented: bool = False,
) -> Optional[ipaddress.IPv4Network]:
    """
    Computes the IPv4Network spanned by an embedded 32-bit IPv4 field when
    net_obj overlaps transition_prefix, accounting for fixed vs. variable
    prefix bits and optional bitwise-complement encoding (Teredo client).
    """
    if not net_obj.overlaps(transition_prefix):
        return None
    eff = net_obj if net_obj.prefixlen >= transition_prefix.prefixlen else transition_prefix
    v4_plen = min(max(eff.prefixlen - prefix_offset, 0), 32)
    v4_mask = (0xFFFFFFFF << (32 - v4_plen)) & 0xFFFFFFFF
    raw_bits = (int(eff.network_address) >> shift) & 0xFFFFFFFF
    if complemented:
        raw_bits = (~raw_bits) & 0xFFFFFFFF
    return ipaddress.IPv4Network((raw_bits & v4_mask, v4_plen))


def _is_network_blocked(net_obj) -> Optional[str]:
    """
    Returns a description of the overlapping blocked destination if net_obj
    intersects any blocked range across:
    - Direct IPv4/IPv6 ALWAYS_BLOCKED_NETWORKS and ALWAYS_BLOCKED_IPS containment.
    - IPv4-mapped IPv6 CIDRs (::ffff:0:0/96) embedding blocked IPv4 ranges/IPs.
    - 6to4 IPv6 CIDRs (2002::/16) embedding blocked IPv4 ranges/IPs.
    - Teredo IPv6 CIDRs (2001:0000::/32) whose fixed/variable embedded server IPv4
      or bitwise-complemented client IPv4 ranges overlap blocked IPv4 ranges/IPs.
    Returns None if no blocked overlap exists.
    """
    if not isinstance(net_obj, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        raise ValueError(f"Expected IPv4Network or IPv6Network, got {type(net_obj).__name__}.")

    if isinstance(net_obj, ipaddress.IPv4Network):
        return _ipv4_network_blocked(net_obj)

    for blocked_net_str in ALWAYS_BLOCKED_NETWORKS:
        blocked_net = ipaddress.ip_network(blocked_net_str, strict=False)
        if isinstance(blocked_net, ipaddress.IPv6Network) and net_obj.overlaps(blocked_net):
            return blocked_net_str

    for blocked_ip_str in ALWAYS_BLOCKED_IPS:
        blocked_ip = ipaddress.ip_address(blocked_ip_str)
        if isinstance(blocked_ip, ipaddress.IPv6Address) and blocked_ip in net_obj:
            return blocked_ip_str

    embedded_specs = (
        (_IPV4_MAPPED_PREFIX, 0, 96, False),
        (_NAT64_PREFIX, 0, 96, False),
        (_SIXTOFOUR_PREFIX, 80, 16, False),
        (_TEREDO_PREFIX, 64, 32, False),   # Teredo server IPv4 (uncomplemented)
        (_TEREDO_PREFIX, 0, 96, True),     # Teredo client IPv4 (complemented)
    )
    for prefix, shift, offset, complemented in embedded_specs:
        embedded_v4_net = _extract_embedded_ipv4_network(
            net_obj,
            prefix,
            shift=shift,
            prefix_offset=offset,
            complemented=complemented,
        )
        if embedded_v4_net is not None:
            blocked = _ipv4_network_blocked(embedded_v4_net)
            if blocked is not None:
                return blocked

    return None


def _is_local_or_private_ip(ip_obj) -> bool:
    """Returns True if ip_obj (or mapped candidate) lies within loopback/private networks."""
    for cand in _extract_ip_candidates(ip_obj):
        for priv_net in _LOCAL_PRIVATE_NETWORKS:
            if cand.version == priv_net.version and cand in priv_net:
                return True
    return False


def _is_ip_in_networks(ip_obj, network_strs: Iterable[str]) -> bool:
    """Checks whether an IP or its embedded IPv4 belongs to configured networks."""
    candidates = _extract_ip_candidates(ip_obj)

    for net_str in network_strs:
        try:
            net = ipaddress.ip_network(net_str, strict=False)
        except ValueError:
            continue

        for cand in candidates:
            if cand.version == net.version and cand in net:
                return True

    return False

def _is_blocked_hostname(cleaned_host: str) -> bool:
    """Checks whether a normalized hostname matches or is a subdomain of ALWAYS_BLOCKED_HOSTS."""
    for blocked in ALWAYS_BLOCKED_HOSTS:
        blocked_norm = _strip_single_trailing_dot(blocked.strip().lower())
        if cleaned_host == blocked_norm or cleaned_host.endswith("." + blocked_norm):
            return True
    return False


def _validate_hostname_labels(
    cleaned: str,
    *,
    require_multi_label: bool = True,
    original: Optional[str] = None,
) -> str:
    """Validates RFC 1035/1123 hostname label syntax."""
    display = original if original is not None else cleaned
    if not cleaned or len(cleaned) > 253:
        raise ValueError(f"Hostname {display!r} exceeds maximum length or is empty.")

    labels = cleaned.split(".")
    if require_multi_label and len(labels) < 2:
        raise ValueError(
            f"Domain {display!r} must have at least one subdomain/domain and TLD."
        )

    for label in labels:
        if not label or not _DNS_LABEL_REGEX.match(label):
            raise ValueError(
                f"Invalid domain label {label!r} in domain {display!r}."
            )

    if len(labels) >= 2 and labels[-1].isdigit():
        raise ValueError(f"TLD {labels[-1]!r} in domain {display!r} cannot be numeric.")

    return cleaned


def _ensure_string_tuple(value: Any, field_name: str) -> Tuple[str, ...]:
    """
    Validates that value is a list/tuple/set/frozenset of strings (rejecting str,
    bytes, dict, and unrelated types) and returns it as a tuple.
    """
    if not isinstance(value, (list, tuple, set, frozenset)):
        raise ValueError(
            f"{field_name} must be a list or tuple of strings, got {type(value).__name__}."
        )
    items = tuple(value)
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{field_name} must contain only non-empty strings.")
    return items


def _validate_int_field(
    value: Any,
    field_name: str,
    *,
    min_value: Optional[int] = None,
    max_value: Optional[int] = None,
) -> int:
    """Validates an integer configuration field, rejecting booleans and non-integers."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"{field_name} must be an integer, got {type(value).__name__} ({value!r})."
        )
    if min_value is not None and value < min_value:
        raise ValueError(
            f"{field_name} must be >= {min_value} (got {value!r})."
        )
    if max_value is not None and value > max_value:
        raise ValueError(
            f"{field_name} must be <= {max_value} (got {value!r})."
        )
    return value


@dataclass
class AppConfig:
    """
    Centralized configuration dataclass for ChainRecon assessment runs.
    Encapsulates target scope, authorization, HTTP security constraints,
    discovery tool parameters, and output paths.

    Post-initialization mutations are immediately validated and rolled back on
    failure so an instance cannot persist in an invalid state. Interdependent
    scope changes (such as updating target_domain together with authorized_domains
    or authorized_ips) should be performed by constructing a new validated AppConfig.
    """

    # Target Scope & Authorization
    target_domain: Optional[str] = None
    authorized_domains: Tuple[str, ...] = ()
    authorized_ips: Tuple[str, ...] = ()
    authorized_provider_domains: Tuple[str, ...] = ()

    # Local Lab Mode
    allow_local_lab: bool = False
    local_lab_allowed_hosts: Tuple[str, ...] = LOCAL_LAB_ALLOWED_HOSTS
    local_lab_allowed_networks: Tuple[str, ...] = LOCAL_LAB_ALLOWED_NETWORKS

    # HTTP Constraints
    http_timeout: int = HTTP_TIMEOUT
    max_response_body_bytes: int = MAX_RESPONSE_BODY_BYTES
    follow_redirects: bool = FOLLOW_REDIRECTS_DEFAULT
    max_redirects: int = MAX_REDIRECTS
    permitted_schemes: Tuple[str, ...] = PERMITTED_SCHEMES
    permitted_http_methods: Tuple[str, ...] = PERMITTED_HTTP_METHODS
    user_agent: str = USER_AGENT
    allow_custom_user_agent: bool = ALLOW_CUSTOM_USER_AGENT

    # External Tool Paths & OSINT Limits
    subfinder_path: Optional[str] = None
    subfinder_timeout: int = SUBFINDER_TIMEOUT
    nmap_path: Optional[str] = None
    external_source_timeout: int = EXTERNAL_SOURCE_TIMEOUT
    external_source_max_bytes: int = EXTERNAL_SOURCE_MAX_RESPONSE_BYTES
    enable_crtsh: bool = True
    enable_wayback: bool = True
    # Output Paths
    assets_output: str = DEFAULT_ASSETS_OUTPUT
    findings_output: str = DEFAULT_FINDINGS_OUTPUT
    correlations_output: str = DEFAULT_CORRELATIONS_OUTPUT
    report_output: str = DEFAULT_REPORT_OUTPUT
    html_report_output: str = DEFAULT_HTML_REPORT_OUTPUT
    # Logging
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        self.validate()
        super().__setattr__("_initialized", True)

    def __setattr__(self, name: str, value: Any) -> None:
        """
        Enforces fail-closed validation on post-initialization field mutations,
        rolling back to the previous value if validation fails. Interdependent
        scope changes should be made by constructing a new validated AppConfig.
        """
        if (
            not self.__dict__.get("_initialized", False)
            or self.__dict__.get("_validating", False)
            or name.startswith("_")
        ):
            super().__setattr__(name, value)
            return

        if name not in _APP_CONFIG_FIELDS:
            raise AttributeError(
                f"{type(self).__name__!r} object has no attribute {name!r}"
            )

        previous_value = self.__dict__[name]
        super().__setattr__(name, value)
        try:
            self.validate()
        except Exception:
            super().__setattr__(name, previous_value)
            raise

    @staticmethod
    def _validate_path_field(value: Any, field_name: str, *, allow_none: bool = False) -> Optional[str]:
        if value is None:
            if allow_none:
                return None
            raise ValueError(f"{field_name} must be a non-empty string path.")
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} must be a non-empty string path.")
        cleaned = value.strip()
        if "\x00" in cleaned or cleaned in (".", "..") or cleaned.endswith(("/", "\\")):
            raise ValueError(f"{field_name} {value!r} is not a valid file path.")
        return cleaned

    def validate(self) -> None:
        """
        Validates configuration settings and enforces fail-closed security invariants.
        Raises ValueError if configuration is invalid or attempts to weaken protections.
        """
        super().__setattr__("_validating", True)
        try:
            # Validate boolean fields strictly before using them in conditional checks
            if not isinstance(self.allow_local_lab, bool):
                raise ValueError(
                    f"allow_local_lab must be a boolean, got {type(self.allow_local_lab).__name__}."
                )
            if not isinstance(self.follow_redirects, bool):
                raise ValueError(
                    f"follow_redirects must be a boolean, got {type(self.follow_redirects).__name__}."
                )
            if not isinstance(self.allow_custom_user_agent, bool):
                raise ValueError(
                    f"allow_custom_user_agent must be a boolean, got {type(self.allow_custom_user_agent).__name__}."
                )
            if not isinstance(self.enable_crtsh, bool):
                raise ValueError("enable_crtsh must be a boolean.")
            if not isinstance(self.enable_wayback, bool):
                raise ValueError("enable_wayback must be a boolean.")
            # Enforce collection types strictly before element validation
            raw_domains = _ensure_string_tuple(self.authorized_domains, "authorized_domains")
            raw_ips = _ensure_string_tuple(self.authorized_ips, "authorized_ips")
            raw_lab_hosts = _ensure_string_tuple(
                self.local_lab_allowed_hosts, "local_lab_allowed_hosts"
            )
            raw_lab_nets = _ensure_string_tuple(
                self.local_lab_allowed_networks, "local_lab_allowed_networks"
            )
            raw_schemes = _ensure_string_tuple(self.permitted_schemes, "permitted_schemes")
            raw_methods = _ensure_string_tuple(
                self.permitted_http_methods, "permitted_http_methods"
            )

            # Validate authorized_domains
            cleaned_domains = []
            for domain in raw_domains:
                clean_dom = domain.strip().lower()
                if clean_dom.startswith("*."):
                    clean_dom = clean_dom[2:]
                cleaned_domains.append(ScopeManager.validate_domain_syntax(clean_dom))
            self.authorized_domains = tuple(cleaned_domains)

            # Validate authorized_ips
            cleaned_ips = []
            for entry in raw_ips:
                clean_entry = entry.strip()
                ip_obj, net_obj = _try_parse_ip_or_network(clean_entry)
                if ip_obj is None and net_obj is None:
                    raise ValueError(
                        f"Authorized IP entry {entry!r} is not a valid IPv4/IPv6 address or CIDR range."
                    )
                if ip_obj is not None:
                    if _is_ip_in_blocked_ranges(ip_obj):
                        raise ValueError(
                            f"Authorized IP {entry!r} belongs to an unconditionally blocked range."
                        )
                    cleaned_ips.append(ip_obj.compressed)
                else:
                    blocked_match = _is_network_blocked(net_obj)
                    if blocked_match is not None:
                        raise ValueError(
                            f"Authorized network {entry!r} overlaps with blocked destination {blocked_match!r}."
                        )
                    cleaned_ips.append(str(net_obj))
            self.authorized_ips = tuple(cleaned_ips)

            # Validate authorized_provider_domains
            raw_provider_domains = _ensure_string_tuple(
                self.authorized_provider_domains, "authorized_provider_domains"
            )
            cleaned_provider_domains = []
            for domain in raw_provider_domains:
                clean_dom = domain.strip().lower()
                if clean_dom.startswith("*."):
                    raise ValueError(
                        f"Wildcard provider domains are not permitted: {domain!r}. "
                        f"Specify exact hostnames (e.g., 'crt.sh') instead."
                    )
                cleaned_provider_domains.append(ScopeManager.validate_domain_syntax(clean_dom))
            self.authorized_provider_domains = tuple(cleaned_provider_domains)

            # Validate local_lab_allowed_hosts
            cleaned_lab_hosts = []
            for host_entry in raw_lab_hosts:
                raw_host = host_entry.strip()
                if (
                    "://" in raw_host
                    or "/" in raw_host
                    or "?" in raw_host
                    or "#" in raw_host
                    or "@" in raw_host
                    or any(c.isspace() for c in raw_host)
                ):
                    raise ValueError(
                        f"Local lab host {host_entry!r} must be a bare hostname or IP address."
                    )
                ip_obj, _ = _try_parse_ip_or_network(raw_host)
                if ip_obj is not None:
                    if _is_ip_in_blocked_ranges(ip_obj):
                        raise ValueError(
                            f"Local lab host {host_entry!r} belongs to an unconditionally blocked range."
                        )
                    cleaned_lab_hosts.append(ip_obj.compressed)
                else:
                    if ":" in raw_host or "[" in raw_host or "]" in raw_host:
                        raise ValueError(
                            f"Local lab host {host_entry!r} must not include ports or brackets."
                        )
                    clean_host = _strip_single_trailing_dot(raw_host.lower())
                    if not clean_host or _is_blocked_hostname(clean_host):
                        raise ValueError(
                            f"Local lab host {host_entry!r} matches an unconditionally blocked host."
                        )
                    _validate_hostname_labels(
                        clean_host, require_multi_label=False, original=host_entry
                    )
                    cleaned_lab_hosts.append(clean_host)
            self.local_lab_allowed_hosts = tuple(cleaned_lab_hosts)

            # Validate local_lab_allowed_networks
            cleaned_lab_nets = []
            for net_entry in raw_lab_nets:
                clean_net = net_entry.strip()
                try:
                    net = ipaddress.ip_network(clean_net, strict=False)
                except ValueError as e:
                    raise ValueError(
                        f"Invalid local lab network CIDR {net_entry!r}: {e}"
                    ) from e
                blocked_match = _is_network_blocked(net)
                if blocked_match is not None:
                    raise ValueError(
                        f"Local lab network {net_entry!r} overlaps with blocked destination {blocked_match!r}."
                    )
                cleaned_lab_nets.append(str(net))
            self.local_lab_allowed_networks = tuple(cleaned_lab_nets)

            # Validate permitted_schemes and permitted_http_methods
            if not raw_schemes:
                raise ValueError("permitted_schemes must not be empty.")
            allowed_scheme_set = {s.lower() for s in PERMITTED_SCHEMES}
            cleaned_schemes = []
            for scheme in raw_schemes:
                clean_scheme = scheme.strip().lower()
                if clean_scheme not in allowed_scheme_set:
                    raise ValueError(
                        f"Permitted scheme {scheme!r} is not allowed; supported schemes: {PERMITTED_SCHEMES}."
                    )
                cleaned_schemes.append(clean_scheme)
            self.permitted_schemes = tuple(cleaned_schemes)

            if not raw_methods:
                raise ValueError("permitted_http_methods must not be empty.")
            allowed_method_set = {m.upper() for m in PERMITTED_HTTP_METHODS}
            cleaned_methods = []
            for method in raw_methods:
                clean_method = method.strip().upper()
                if clean_method not in allowed_method_set:
                    raise ValueError(
                        f"Permitted HTTP method {method!r} is not allowed; supported methods: {PERMITTED_HTTP_METHODS}."
                    )
                cleaned_methods.append(clean_method)
            self.permitted_http_methods = tuple(cleaned_methods)

            # Validate numeric limits (booleans strictly rejected)
            self.http_timeout = _validate_int_field(
                self.http_timeout, "http_timeout", min_value=1, max_value=120
            )
            self.max_response_body_bytes = _validate_int_field(
                self.max_response_body_bytes, "max_response_body_bytes", min_value=1
            )
            self.max_redirects = _validate_int_field(
                self.max_redirects,
                "max_redirects",
                min_value=0,
                max_value=MAX_REDIRECTS_UPPER_BOUND,
            )
            self.subfinder_timeout = _validate_int_field(
                self.subfinder_timeout, "subfinder_timeout", min_value=1
            )
            self.external_source_timeout = _validate_int_field(
                self.external_source_timeout,
                "external_source_timeout",
                min_value=1,
                max_value=120,
            )
            self.external_source_max_bytes = _validate_int_field(
                self.external_source_max_bytes, "external_source_max_bytes", min_value=1
            )

            # Validate scalar string settings
            if not isinstance(self.user_agent, str) or not self.user_agent.strip():
                raise ValueError("user_agent must be a non-empty string.")
            if any(ch in self.user_agent for ch in ("\r", "\n", "\x00")):
                raise ValueError("user_agent must not contain CR, LF, or null bytes.")
            self.user_agent = self.user_agent.strip()

            self.subfinder_path = self._validate_path_field(
                self.subfinder_path, "subfinder_path", allow_none=True
            )
            self.nmap_path = self._validate_path_field(
                self.nmap_path, "nmap_path", allow_none=True
            )
            self.assets_output = self._validate_path_field(
                self.assets_output, "assets_output", allow_none=False
            )
            self.findings_output = self._validate_path_field(
                self.findings_output, "findings_output", allow_none=False
            )

            self.correlations_output = self._validate_path_field(
                self.correlations_output, "correlations_output", allow_none=False
            )
            self.report_output = self._validate_path_field(
                self.report_output, "report_output", allow_none=False
            )
            self.html_report_output = self._validate_path_field(
                self.html_report_output, "html_report_output", allow_none=False
            )


            if not isinstance(self.log_level, str) or not self.log_level.strip():
                raise ValueError("log_level must be a non-empty string.")
            clean_level = self.log_level.strip().upper()
            if clean_level not in _VALID_LOG_LEVELS:
                raise ValueError(
                    f"Invalid log_level {self.log_level!r}; expected one of {sorted(_VALID_LOG_LEVELS)}."
                )
            self.log_level = clean_level

            # Validate target_domain syntax and ensure it is authorized by configured scope
            if self.target_domain is not None:
                if not isinstance(self.target_domain, str) or not self.target_domain.strip():
                    raise ValueError("target_domain must be a non-empty string.")
                raw_target = self.target_domain.strip()
                if (
                    "://" in raw_target
                    or "/" in raw_target
                    or "?" in raw_target
                    or "#" in raw_target
                    or "@" in raw_target
                    or any(c.isspace() for c in raw_target)
                ):
                    raise ValueError(
                        f"target_domain {self.target_domain!r} must be a bare domain, hostname, or IP address, not a URL."
                    )

                ip_obj, _ = _try_parse_ip_or_network(raw_target)
                if ip_obj is not None:
                    if _is_ip_in_blocked_ranges(ip_obj):
                        raise ValueError(
                            f"target_domain {self.target_domain!r} is an unconditionally blocked destination."
                        )
                    normalized_target = ip_obj.compressed
                else:
                    if ":" in raw_target or "[" in raw_target or "]" in raw_target:
                        raise ValueError(
                            f"target_domain {self.target_domain!r} must be a bare domain, hostname, or IP address without port."
                        )
                    normalized_target = _strip_single_trailing_dot(raw_target.lower())
                    if not normalized_target or _is_blocked_hostname(normalized_target):
                        raise ValueError(
                            f"target_domain {self.target_domain!r} is an unconditionally blocked destination."
                        )
                    allow_single_lab_label = self.allow_local_lab and normalized_target in {
                        h.lower() for h in self.local_lab_allowed_hosts
                    }
                    _validate_hostname_labels(
                        normalized_target,
                        require_multi_label=not allow_single_lab_label,
                        original=self.target_domain,
                    )

                self.target_domain = normalized_target
                if not self._is_authorized_validated(self.target_domain):
                    raise ValueError(
                        f"target_domain {self.target_domain!r} is not authorized by the configured scope."
                    )
        finally:
            super().__setattr__("_validating", False)

    def _is_authorized_validated(self, hostname_or_ip: str) -> bool:
        """Internal authorization check assuming self.validate() has just succeeded."""
        if not hostname_or_ip or not isinstance(hostname_or_ip, str):
            return False

        cleaned = _strip_single_trailing_dot(hostname_or_ip.strip().lower())
        if not cleaned:
            return False

        # Reject unconditionally blocked hostnames
        if _is_blocked_hostname(cleaned):
            return False

        # Fail closed: must have authorized_domains, authorized_ips, or allow_local_lab
        if not self.authorized_domains and not self.authorized_ips and not self.allow_local_lab:
            return False

        ip_obj, _ = _try_parse_ip_or_network(cleaned)
        if ip_obj is not None:
            # Recheck against blocked IP ranges
            if _is_ip_in_blocked_ranges(ip_obj):
                return False

            # Loopback and private IPs ALWAYS require allow_local_lab=True AND matching local_lab_allowed_networks
            if _is_local_or_private_ip(ip_obj):
                if not self.allow_local_lab:
                    return False
                if not _is_ip_in_networks(ip_obj, self.local_lab_allowed_networks):
                    return False

            # Check authorized IPs / CIDRs
            for auth_ip_str in self.authorized_ips:
                auth_ip_obj, auth_net_obj = _try_parse_ip_or_network(auth_ip_str)
                if auth_net_obj is not None:
                    if ip_obj.version == auth_net_obj.version and ip_obj in auth_net_obj:
                        return True
                elif auth_ip_obj is not None:
                    if ip_obj == auth_ip_obj:
                        return True

            # Check local lab mode for IP
            if self.allow_local_lab:
                for lab_host in self.local_lab_allowed_hosts:
                    try:
                        if ip_obj == ipaddress.ip_address(lab_host):
                            return True
                    except ValueError:
                        continue
                if _is_ip_in_networks(ip_obj, self.local_lab_allowed_networks):
                    return True

            return False

        # Target is a domain name: check authorized domains with strict label boundaries
        for auth_domain in self.authorized_domains:
            if cleaned == auth_domain or cleaned.endswith("." + auth_domain):
                return True

        # Check local lab hosts
        if self.allow_local_lab:
            for lab_host in self.local_lab_allowed_hosts:
                if cleaned == lab_host.lower():
                    return True

        return False

    def is_authorized(self, hostname_or_ip: str) -> bool:
        """
        Validates whether a hostname or IP address is explicitly authorized by this configuration.
        Revalidates configuration state before evaluating scope.
        Fails closed by default if no scope is configured.
        Respects DNS label boundaries to reject lookalike domains.
        Unconditionally rejects always-blocked hosts and cloud metadata.
        """
        self.validate()
        return self._is_authorized_validated(hostname_or_ip)

    def to_dict(self) -> Dict[str, Any]:
        """Serializes configuration to a dictionary after validating current state."""
        self.validate()
        return {
            "target_domain": self.target_domain,
            "authorized_domains": list(self.authorized_domains),
            "authorized_ips": list(self.authorized_ips),
            "authorized_provider_domains": list(self.authorized_provider_domains),
            "allow_local_lab": self.allow_local_lab,
            "local_lab_allowed_hosts": list(self.local_lab_allowed_hosts),
            "local_lab_allowed_networks": list(self.local_lab_allowed_networks),
            "http_timeout": self.http_timeout,
            "max_response_body_bytes": self.max_response_body_bytes,
            "follow_redirects": self.follow_redirects,
            "max_redirects": self.max_redirects,
            "permitted_schemes": list(self.permitted_schemes),
            "permitted_http_methods": list(self.permitted_http_methods),
            "user_agent": self.user_agent,
            "allow_custom_user_agent": self.allow_custom_user_agent,
            "subfinder_path": self.subfinder_path,
            "subfinder_timeout": self.subfinder_timeout,
            "nmap_path": self.nmap_path,
            "external_source_timeout": self.external_source_timeout,
            "external_source_max_bytes": self.external_source_max_bytes,
            "assets_output": self.assets_output,
            "findings_output": self.findings_output,
            "correlations_output": self.correlations_output,
            "report_output": self.report_output,
            "html_report_output": self.html_report_output,
            "log_level": self.log_level,
            "enable_crtsh": self.enable_crtsh,
            "enable_wayback": self.enable_wayback,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AppConfig":
        """Instantiates and strictly validates an AppConfig from a dictionary."""
        if not isinstance(data, dict):
            raise ValueError(f"Configuration data must be a dictionary, got {type(data).__name__}.")

        field_mapping = {
            "target_domain": str,
            "authorized_domains": tuple,
            "authorized_ips": tuple,
            "authorized_provider_domains": tuple,
            "allow_local_lab": bool,
            "local_lab_allowed_hosts": tuple,
            "local_lab_allowed_networks": tuple,
            "http_timeout": int,
            "max_response_body_bytes": int,
            "follow_redirects": bool,
            "max_redirects": int,
            "permitted_schemes": tuple,
            "permitted_http_methods": tuple,
            "user_agent": str,
            "allow_custom_user_agent": bool,
            "subfinder_path": str,
            "subfinder_timeout": int,
            "nmap_path": str,
            "external_source_timeout": int,
            "external_source_max_bytes": int,
            "assets_output": str,
            "findings_output": str,
            "correlations_output": str,
            "report_output": str,
            "html_report_output": str,
            "log_level": str,
            "enable_crtsh": bool,
            "enable_wayback": bool,
        }

        unknown_keys = [k for k in data.keys() if k not in field_mapping]
        if unknown_keys:
            unknown_display = ", ".join(repr(k) for k in sorted(unknown_keys, key=repr))
            raise ValueError(f"Unknown configuration key(s): {unknown_display}.")

        kwargs: Dict[str, Any] = {}
        for key, expected_type in field_mapping.items():
            if key not in data:
                continue
            val = data[key]
            if val is None:
                if key in _NULLABLE_CONFIG_FIELDS:
                    kwargs[key] = None
                    continue
                raise ValueError(f"Configuration key {key!r} cannot be null.")

            if expected_type is tuple:
                kwargs[key] = _ensure_string_tuple(val, key)
            elif expected_type is bool:
                if not isinstance(val, bool):
                    raise ValueError(
                        f"Configuration key {key!r} must be a boolean, got {type(val).__name__}."
                    )
                kwargs[key] = val
            elif expected_type is int:
                if isinstance(val, bool) or not isinstance(val, int):
                    raise ValueError(
                        f"Configuration key {key!r} must be an integer, got {type(val).__name__}."
                    )
                kwargs[key] = val
            elif expected_type is str:
                if not isinstance(val, str):
                    raise ValueError(
                        f"Configuration key {key!r} must be a string, got {type(val).__name__}."
                    )
                kwargs[key] = val

        cfg = cls(**kwargs)
        cfg.validate()
        return cfg

    @classmethod
    def from_file(cls, filepath: str) -> "AppConfig":
        """Loads and validates configuration from a JSON file."""
        if not isinstance(filepath, str) or not filepath.strip():
            raise ValueError("Configuration filepath must be a non-empty string.")

        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Configuration file not found: {filepath}")

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f"Malformed JSON in configuration file {filepath}: {e}") from e

        return cls.from_dict(data)


Config = AppConfig


class ScopeManager:
    """
    Unified scope management and authorization component for ChainRecon.
    Enforces authorization policy across discovery, network probing, and scanning.
    """

    def __init__(self, config: Optional[AppConfig] = None):
        if config is not None and not isinstance(config, AppConfig):
            raise ValueError(
                f"ScopeManager config must be an AppConfig instance or None, got {type(config).__name__}."
            )
        self.config = config if config is not None else AppConfig()

    @staticmethod
    def validate_domain_syntax(domain: str) -> str:
        """
        Validates domain name syntax (RFC 1035 / RFC 1123).
        Rejects schemes, ports, paths, IP addresses, and invalid characters.
        Returns the normalized domain string.
        """
        if not domain or not isinstance(domain, str):
            raise ValueError("Domain must be a non-empty string.")

        cleaned = _strip_single_trailing_dot(domain.strip().lower())
        if not cleaned:
            raise ValueError("Domain cannot be empty.")

        if "://" in cleaned or "/" in cleaned or ":" in cleaned:
            raise ValueError(
                f"Domain {domain!r} must be a hostname without scheme, port, or path."
            )

        # Check if it's an IP literal
        ip_obj, _ = _try_parse_ip_or_network(cleaned)
        if ip_obj is not None:
            raise ValueError(f"{domain!r} is an IP address, not a domain name.")

        if _is_blocked_hostname(cleaned):
            raise ValueError(
                f"Domain {domain!r} matches an unconditionally blocked host."
            )

        return _validate_hostname_labels(cleaned, require_multi_label=True, original=domain)

    def is_in_scope(self, target: str) -> bool:
        """
        Validates whether a target hostname or IP literal is within the authorized scope.
        Fails closed if no scope is configured.
        Respects DNS label boundaries to reject lookalikes.
        """
        return self.config.is_authorized(target)

    def is_subdomain_in_scope(self, hostname: str, root_domain: str) -> bool:
        """
        Validates that hostname is a valid subdomain of root_domain AND
        that both the hostname and root_domain are within authorized scope.
        """
        self.config.validate()
        if not hostname or not root_domain:
            return False
        if not isinstance(hostname, str) or not isinstance(root_domain, str):
            return False

        h_clean = _strip_single_trailing_dot(hostname.strip().lower())
        r_clean = _strip_single_trailing_dot(root_domain.strip().lower())

        # Check DNS label boundary: must be exact match or end with .root_domain
        if h_clean != r_clean and not h_clean.endswith("." + r_clean):
            return False

        # Check overall scope authorization
        return self.is_in_scope(h_clean)

    def is_ip_permitted(self, ip_str: str) -> bool:
        """
        Validates destination safety for an IP address (anti-SSRF check).
        Distinct from AppConfig.is_authorized(): an IP such as a documentation/TEST-NET
        address may be explicitly authorized in scope while still being rejected here as
        not globally routable for live network connections.
        Rejects cloud metadata, link-local, and non-global ranges unconditionally
        unless permitted by local-lab configuration.
        """
        self.config.validate()
        if not ip_str or not isinstance(ip_str, str):
            return False

        ip_obj, _ = _try_parse_ip_or_network(ip_str)
        if ip_obj is None:
            return False

        if _is_ip_in_blocked_ranges(ip_obj):
            return False

        # Evaluate NAT64 destinations using their embedded IPv4 address.
        # The NAT64 carrier itself is reserved, but a public embedded IPv4
        # address should still follow the normal public-IP authorization policy.
        candidates = _extract_ip_candidates(ip_obj)

        effective_targets = (
            candidates[1:]
            if isinstance(ip_obj, ipaddress.IPv6Address)
            and ip_obj in _NAT64_PREFIX
            else candidates
        )

        if _is_local_or_private_ip(ip_obj) or any(
            not cand.is_global
            or cand.is_loopback
            or cand.is_private
            or cand.is_reserved
            for cand in effective_targets
        ):
            if not self.config.allow_local_lab:
                return False

            return _is_ip_in_networks(
                ip_obj,
                self.config.local_lab_allowed_networks,
            )

        return True
