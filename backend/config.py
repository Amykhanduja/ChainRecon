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

_DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def _try_parse_ip_or_network(value: str):
    """
    Parses a string into an IPv4/IPv6 address or network.
    Returns (ip_obj, net_obj).
    """
    cleaned = value.strip().strip("[]")
    try:
        if "/" in cleaned:
            return None, ipaddress.ip_network(cleaned, strict=False)
        return ipaddress.ip_address(cleaned), None
    except ValueError:
        return None, None


def _is_ip_in_blocked_ranges(ip_obj) -> bool:
    """Checks whether an ip_address object falls into ALWAYS_BLOCKED_IPS or ALWAYS_BLOCKED_NETWORKS."""
    for blocked_str in ALWAYS_BLOCKED_IPS:
        try:
            if ip_obj == ipaddress.ip_address(blocked_str):
                return True
        except ValueError:
            continue

    for net_str in ALWAYS_BLOCKED_NETWORKS:
        try:
            net = ipaddress.ip_network(net_str, strict=False)
            # Handle IPv4-mapped IPv6 addresses if needed
            test_ip = ip_obj
            if isinstance(test_ip, ipaddress.IPv6Address) and test_ip.ipv4_mapped:
                if isinstance(net, ipaddress.IPv4Network):
                    test_ip = test_ip.ipv4_mapped
            if test_ip in net:
                return True
        except ValueError:
            continue

    return False


@dataclass
class AppConfig:
    """
    Centralized configuration dataclass for ChainRecon assessment runs.
    Encapsulates target scope, authorization, HTTP security constraints,
    discovery tool parameters, and output paths.
    """

    # Target Scope & Authorization
    target_domain: Optional[str] = None
    authorized_domains: Tuple[str, ...] = ()
    authorized_ips: Tuple[str, ...] = ()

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

    # Output Paths
    assets_output: str = DEFAULT_ASSETS_OUTPUT
    findings_output: str = DEFAULT_FINDINGS_OUTPUT

    # Logging
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """
        Validates configuration settings and enforces fail-closed security invariants.
        Raises ValueError if configuration is invalid or attempts to weaken protections.
        """
        # Ensure tuples for collection fields
        if not isinstance(self.authorized_domains, tuple):
            self.authorized_domains = tuple(self.authorized_domains)
        if not isinstance(self.authorized_ips, tuple):
            self.authorized_ips = tuple(self.authorized_ips)
        if not isinstance(self.local_lab_allowed_hosts, tuple):
            self.local_lab_allowed_hosts = tuple(self.local_lab_allowed_hosts)
        if not isinstance(self.local_lab_allowed_networks, tuple):
            self.local_lab_allowed_networks = tuple(self.local_lab_allowed_networks)

        # Validate target_domain if set
        if self.target_domain is not None:
            if not isinstance(self.target_domain, str) or not self.target_domain.strip():
                raise ValueError("target_domain must be a non-empty string.")
            normalized_target = self.target_domain.strip().lower()
            if "://" in normalized_target or "/" in normalized_target or ":" in normalized_target:
                raise ValueError(
                    f"target_domain {self.target_domain!r} must be a bare domain or hostname, not a URL."
                )
            for blocked in ALWAYS_BLOCKED_HOSTS:
                if normalized_target == blocked or normalized_target.endswith("." + blocked):
                    raise ValueError(
                        f"target_domain {self.target_domain!r} is an unconditionally blocked destination."
                    )
            self.target_domain = normalized_target

        # Validate authorized_domains
        cleaned_domains = []
        for domain in self.authorized_domains:
            if not isinstance(domain, str) or not domain.strip():
                raise ValueError("Authorized domains must contain non-empty strings.")
            clean_dom = domain.strip().lower()
            if clean_dom.startswith("*."):
                clean_dom = clean_dom[2:]
            if "://" in clean_dom or "/" in clean_dom or ":" in clean_dom:
                raise ValueError(
                    f"Authorized domain {domain!r} must be a domain name without scheme, port, or path."
                )
            for blocked in ALWAYS_BLOCKED_HOSTS:
                if clean_dom == blocked or clean_dom.endswith("." + blocked):
                    raise ValueError(
                        f"Authorized domain {domain!r} matches unconditionally blocked host {blocked!r}."
                    )
            cleaned_domains.append(clean_dom)
        self.authorized_domains = tuple(cleaned_domains)

        # Validate authorized_ips
        cleaned_ips = []
        for entry in self.authorized_ips:
            if not isinstance(entry, str) or not entry.strip():
                raise ValueError("Authorized IPs must contain non-empty strings.")
            clean_entry = entry.strip()
            ip_obj, net_obj = _try_parse_ip_or_network(clean_entry)
            if ip_obj is None and net_obj is None:
                raise ValueError(
                    f"Authorized IP entry {entry!r} is not a valid IPv4/IPv6 address or CIDR range."
                )
            # Never allow always-blocked IPs/ranges even if explicitly configured
            if ip_obj is not None and _is_ip_in_blocked_ranges(ip_obj):
                raise ValueError(
                    f"Authorized IP {entry!r} belongs to an unconditionally blocked range."
                )
            if net_obj is not None:
                for blocked_net_str in ALWAYS_BLOCKED_NETWORKS:
                    blocked_net = ipaddress.ip_network(blocked_net_str, strict=False)
                    if net_obj.overlaps(blocked_net):
                        raise ValueError(
                            f"Authorized network {entry!r} overlaps with blocked network {blocked_net_str!r}."
                        )
            cleaned_ips.append(clean_entry)
        self.authorized_ips = tuple(cleaned_ips)

        # Validate local_lab_allowed_networks
        cleaned_lab_nets = []
        for net_entry in self.local_lab_allowed_networks:
            try:
                net = ipaddress.ip_network(net_entry, strict=False)
            except ValueError as e:
                raise ValueError(f"Invalid local lab network CIDR {net_entry!r}: {e}") from e
            for blocked_net_str in ALWAYS_BLOCKED_NETWORKS:
                blocked_net = ipaddress.ip_network(blocked_net_str, strict=False)
                if net.overlaps(blocked_net):
                    raise ValueError(
                        f"Local lab network {net_entry!r} overlaps with blocked network {blocked_net_str!r}."
                    )
            cleaned_lab_nets.append(str(net))
        self.local_lab_allowed_networks = tuple(cleaned_lab_nets)

        # Validate numeric limits
        if not isinstance(self.http_timeout, int) or isinstance(self.http_timeout, bool) or self.http_timeout <= 0 or self.http_timeout > 120:
            raise ValueError(f"http_timeout must be a positive integer <= 120 (got {self.http_timeout!r}).")

        if not isinstance(self.max_response_body_bytes, int) or isinstance(self.max_response_body_bytes, bool) or self.max_response_body_bytes <= 0:
            raise ValueError(
                f"max_response_body_bytes must be a positive integer (got {self.max_response_body_bytes!r})."
            )

        if not isinstance(self.max_redirects, int) or isinstance(self.max_redirects, bool) or self.max_redirects < 0 or self.max_redirects > MAX_REDIRECTS_UPPER_BOUND:
            raise ValueError(
                f"max_redirects must be an integer between 0 and {MAX_REDIRECTS_UPPER_BOUND} (got {self.max_redirects!r})."
            )

        if not isinstance(self.external_source_timeout, int) or isinstance(self.external_source_timeout, bool) or self.external_source_timeout <= 0 or self.external_source_timeout > 120:
            raise ValueError(
                f"external_source_timeout must be a positive integer <= 120 (got {self.external_source_timeout!r})."
            )

        if not isinstance(self.external_source_max_bytes, int) or isinstance(self.external_source_max_bytes, bool) or self.external_source_max_bytes <= 0:
            raise ValueError(
                f"external_source_max_bytes must be a positive integer (got {self.external_source_max_bytes!r})."
            )

        # Validate output paths
        if not isinstance(self.assets_output, str) or not self.assets_output.strip():
            raise ValueError("assets_output must be a non-empty string path.")
        if not isinstance(self.findings_output, str) or not self.findings_output.strip():
            raise ValueError("findings_output must be a non-empty string path.")

    def is_authorized(self, hostname_or_ip: str) -> bool:
        """
        Validates whether a hostname or IP address is explicitly authorized by this configuration.
        Fails closed by default if no scope is configured.
        Respects DNS label boundaries to reject lookalike domains.
        Unconditionally rejects always-blocked hosts and cloud metadata.
        """
        if not hostname_or_ip or not isinstance(hostname_or_ip, str):
            return False

        cleaned = hostname_or_ip.strip().lower().rstrip(".")
        if not cleaned:
            return False

        # Reject unconditionally blocked hostnames
        for blocked in ALWAYS_BLOCKED_HOSTS:
            if cleaned == blocked or cleaned.endswith("." + blocked):
                return False

        # Fail closed: must have authorized_domains, authorized_ips, or allow_local_lab
        if not self.authorized_domains and not self.authorized_ips and not self.allow_local_lab:
            return False

        ip_obj, _ = _try_parse_ip_or_network(cleaned)
        if ip_obj is not None:
            # Recheck against blocked IP ranges
            if _is_ip_in_blocked_ranges(ip_obj):
                return False

            # Check authorized IPs / CIDRs
            for auth_ip_str in self.authorized_ips:
                try:
                    if "/" in auth_ip_str:
                        if ip_obj in ipaddress.ip_network(auth_ip_str, strict=False):
                            return True
                    else:
                        if ip_obj == ipaddress.ip_address(auth_ip_str):
                            return True
                except ValueError:
                    continue

            # Check local lab mode for IP
            if self.allow_local_lab:
                for lab_host in self.local_lab_allowed_hosts:
                    try:
                        if ip_obj == ipaddress.ip_address(lab_host):
                            return True
                    except ValueError:
                        continue
                for lab_net_str in self.local_lab_allowed_networks:
                    try:
                        if ip_obj in ipaddress.ip_network(lab_net_str, strict=False):
                            return True
                    except ValueError:
                        continue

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

    def to_dict(self) -> Dict[str, Any]:
        """Serializes configuration to a dictionary."""
        return {
            "target_domain": self.target_domain,
            "authorized_domains": list(self.authorized_domains),
            "authorized_ips": list(self.authorized_ips),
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
            "log_level": self.log_level,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AppConfig":
        """Instantiates and validates an AppConfig from a dictionary."""
        if not isinstance(data, dict):
            raise ValueError(f"Configuration data must be a dictionary, got {type(data).__name__}.")

        kwargs: Dict[str, Any] = {}
        field_mapping = {
            "target_domain": str,
            "authorized_domains": tuple,
            "authorized_ips": tuple,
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
            "log_level": str,
        }

        for key, expected_type in field_mapping.items():
            if key in data and data[key] is not None:
                val = data[key]
                if expected_type is tuple and isinstance(val, (list, tuple, set)):
                    kwargs[key] = tuple(val)
                else:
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

        cleaned = domain.strip().lower().rstrip(".")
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

        for blocked in ALWAYS_BLOCKED_HOSTS:
            if cleaned == blocked or cleaned.endswith("." + blocked):
                raise ValueError(
                    f"Domain {domain!r} matches unconditionally blocked host {blocked!r}."
                )

        # Check label structure
        labels = cleaned.split(".")
        if len(labels) < 2:
            raise ValueError(
                f"Domain {domain!r} must have at least one subdomain/domain and TLD."
            )

        label_regex = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        for label in labels:
            if not label or not label_regex.match(label):
                raise ValueError(
                    f"Invalid domain label {label!r} in domain {domain!r}."
                )

        # TLD must not be all-numeric
        if labels[-1].isdigit():
            raise ValueError(f"TLD {labels[-1]!r} in domain {domain!r} cannot be numeric.")

        return cleaned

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
        if not hostname or not root_domain:
            return False

        h_clean = hostname.strip().lower().rstrip(".")
        r_clean = root_domain.strip().lower().rstrip(".")

        # Check DNS label boundary: must be exact match or end with .root_domain
        if h_clean != r_clean and not h_clean.endswith("." + r_clean):
            return False

        # Check overall scope authorization
        return self.is_in_scope(h_clean)

    def is_ip_permitted(self, ip_str: str) -> bool:
        """
        Validates if an IP address is permitted to connect (anti-SSRF check).
        Rejects cloud metadata and link-local ranges unconditionally.
        """
        if not ip_str or not isinstance(ip_str, str):
            return False

        ip_obj, _ = _try_parse_ip_or_network(ip_str)
        if ip_obj is None:
            return False

        if _is_ip_in_blocked_ranges(ip_obj):
            return False

        # If it's a loopback or private IP, requires allow_local_lab and matching network
        if ip_obj.is_loopback or ip_obj.is_private:
            if not self.config.allow_local_lab:
                return False
            for net_str in self.config.local_lab_allowed_networks:
                try:
                    if ip_obj in ipaddress.ip_network(net_str, strict=False):
                        return True
                except ValueError:
                    continue
            return False

        return True
