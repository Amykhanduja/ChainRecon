import copy
import inspect
import json
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from backend import config
from backend.config import AppConfig
from backend.logger import get_logger
from backend.scanner.checks.backup_database_exposure import check_backup_database_exposure
from backend.scanner.checks.cicd_exposure import check_cicd_exposure
from backend.scanner.checks.cloud_storage_exposure import check_cloud_storage_exposure
from backend.scanner.checks.cookie_attributes import check_cookie_attributes
from backend.scanner.checks.cors import check_cors
from backend.scanner.checks.debug_interfaces import check_debug_interfaces
from backend.scanner.checks.default_pages import check_default_pages
from backend.scanner.checks.dangerous_http_methods import check_dangerous_http_methods
from backend.scanner.checks.exposed_api_docs import check_exposed_api_docs
from backend.scanner.checks.directory_listing import check_directory_listing
from backend.scanner.checks.exposed_env import check_exposed_env
from backend.scanner.checks.exposed_git import check_exposed_git
from backend.scanner.checks.security_headers import check_security_headers
from backend.scanner.checks.verbose_error import check_verbose_error
from backend.scanner.checks.https_enforcement import check_https_enforcement
from backend.scanner.models import Finding
from backend.utils.http import (
    is_host_in_scope,
    normalize_host,
    parse_and_validate_url,
    scoped_request_policy,
)

logger = get_logger("scanner.core")


class MisconfigurationScanner:
    def __init__(
        self,
        asset_list_path: str,
        config: Optional[AppConfig] = None,
    ):
        self.asset_list_path = asset_list_path
        self.findings: List[Finding] = []
        self.finding_counter: int = 1
        self.loaded_assets: List[Dict[str, Any]] = []
        self.web_assets: List[Dict[str, Any]] = []
        self.config = config if config is not None else AppConfig()

        self.checks = [
            check_security_headers,
            check_directory_listing,
            check_exposed_git,
            check_exposed_env,
            check_verbose_error,
            check_cookie_attributes,
            check_cors,
            check_default_pages,
            check_https_enforcement,
            check_dangerous_http_methods,
            check_exposed_api_docs,
            check_debug_interfaces,
            check_backup_database_exposure,
            check_cicd_exposure,
            check_cloud_storage_exposure,
        ]

    def _extract_web_endpoint(
        self, normalized_domain: str, raw_web: Dict[str, Any], idx: int
    ) -> Optional[Tuple[str, int, str]]:
        """
        Extracts and validates (protocol, port, base_url) from a web-available
        asset's web dictionary. Respects Stage 1's web["url"] (including custom
        ports) when present, or falls back to web["protocol"] and web["port"].
        Returns None if the web endpoint metadata is invalid or unsafe.
        """
        allowed_schemes = {s.lower() for s in config.PERMITTED_SCHEMES}
        raw_url = raw_web.get("url")

        if raw_url is not None:
            if not isinstance(raw_url, str) or not raw_url.strip():
                logger.warning(
                    f"Skipping asset at index {idx} ({normalized_domain}): empty or non-string 'web.url'."
                )
                return None

            parsed = parse_and_validate_url(raw_url.strip())
            if parsed is None:
                logger.warning(
                    f"Skipping asset at index {idx} ({normalized_domain}): malformed or disallowed 'web.url'."
                )
                return None

            if parsed["hostname"] != normalized_domain:
                logger.warning(
                    f"Skipping asset at index {idx} ({normalized_domain}): 'web.url' host "
                    f"({parsed['hostname']}) does not match asset domain."
                )
                return None

            protocol = parsed["scheme"]
            port = parsed["port"]
        else:
            raw_proto = raw_web.get("protocol", "http")
            if not isinstance(raw_proto, str) or not raw_proto.strip():
                logger.warning(
                    f"Skipping asset at index {idx} ({normalized_domain}): invalid 'web.protocol'."
                )
                return None
            protocol = raw_proto.strip().lower()
            if protocol not in allowed_schemes:
                logger.warning(
                    f"Skipping asset at index {idx} ({normalized_domain}): unsupported protocol '{protocol}'."
                )
                return None

            raw_port = raw_web.get("port")
            if raw_port is not None:
                if (
                    not isinstance(raw_port, int)
                    or isinstance(raw_port, bool)
                    or not (1 <= raw_port <= 65535)
                ):
                    logger.warning(
                        f"Skipping asset at index {idx} ({normalized_domain}): invalid 'web.port'."
                    )
                    return None
                port = raw_port
            else:
                port = 443 if protocol == "https" else 80

        default_port = 443 if protocol == "https" else 80
        host_for_url = (
            f"[{normalized_domain}]"
            if ":" in normalized_domain
            else normalized_domain
        )
        # Preserve path from parsed URL if it was provided, otherwise use root
        if raw_url is not None:
            # Use the full normalized URL from parsing (includes path)
            base_url = parsed["normalized_url"]
        else:
            if port != default_port:
                base_url = f"{protocol}://{host_for_url}:{port}"
            else:
                base_url = f"{protocol}://{host_for_url}"

        if parse_and_validate_url(base_url) is None:
            logger.warning(
                f"Skipping asset at index {idx} ({normalized_domain}): constructed base URL is invalid."
            )
            return None

        return protocol, port, base_url

    def _sanitize_and_deduplicate_assets(
        self, raw_assets: Any
    ) -> List[Dict[str, Any]]:
        """
        Validates individual asset records, normalizes domain and web metadata,
        preserves Stage 1 enrichment fields, and deduplicates entries by
        (normalized_domain, protocol, port).
        """
        if not isinstance(raw_assets, list):
            logger.error(
                f"Invalid assets collection: expected list, got {type(raw_assets).__name__}."
            )
            return []

        valid_assets: List[Dict[str, Any]] = []
        seen_identities: Set[Tuple[str, Optional[str], Optional[int]]] = set()

        for idx, entry in enumerate(raw_assets):
            if not isinstance(entry, dict):
                logger.warning(
                    f"Skipping asset at index {idx}: entry is not a JSON object (got {type(entry).__name__})."
                )
                continue

            raw_domain = entry.get("domain")
            if not isinstance(raw_domain, str) or not raw_domain.strip():
                logger.warning(
                    f"Skipping asset at index {idx}: missing or empty 'domain' field."
                )
                continue

            normalized_domain = normalize_host(raw_domain.strip())
            if not normalized_domain:
                logger.warning(
                    f"Skipping asset at index {idx}: invalid domain value."
                )
                continue

            raw_web = entry.get("web")
            if raw_web is None:
                if "web" in entry:
                    logger.warning(
                        f"Asset '{normalized_domain}' at index {idx} has null 'web' metadata; treating as web-unavailable."
                    )
                web_dict: Dict[str, Any] = {"available": False}
            elif not isinstance(raw_web, dict):
                logger.warning(
                    f"Asset '{normalized_domain}' at index {idx} has non-object 'web' metadata "
                    f"(got {type(raw_web).__name__}); treating as web-unavailable."
                )
                web_dict = {"available": False}
            else:
                web_dict = copy.deepcopy(raw_web)

            is_available = web_dict.get("available") is True
            if is_available:
                endpoint = self._extract_web_endpoint(
                    normalized_domain, web_dict, idx
                )
                if endpoint is None:
                    continue
                protocol, port, base_url = endpoint
                web_dict["available"] = True
                web_dict["protocol"] = protocol
                web_dict["port"] = port
                web_dict["url"] = base_url
                identity: Tuple[str, Optional[str], Optional[int]] = (
                    normalized_domain,
                    protocol,
                    port,
                )
            else:
                web_dict["available"] = False
                identity = (normalized_domain, None, None)

            if identity in seen_identities:
                logger.debug(
                    f"Skipping duplicate asset entry at index {idx} for identity {identity}."
                )
                continue
            seen_identities.add(identity)

            normalized_asset: Dict[str, Any] = copy.deepcopy(entry)
            normalized_asset["domain"] = normalized_domain
            normalized_asset["web"] = web_dict

            # Ensure optional Stage 1 enrichment fields have safe types if present
            if not isinstance(normalized_asset.get("ports"), list):
                normalized_asset["ports"] = []
            if not isinstance(normalized_asset.get("services"), dict):
                normalized_asset["services"] = {}
            if not isinstance(normalized_asset.get("web_technologies"), list):
                normalized_asset["web_technologies"] = []
            if not isinstance(normalized_asset.get("tls_info"), dict):
                normalized_asset["tls_info"] = {}
            if not isinstance(normalized_asset.get("cloud_storage"), dict):
                normalized_asset["cloud_storage"] = {}

            valid_assets.append(normalized_asset)

        return valid_assets

    def load_assets(self) -> List[Dict[str, Any]]:
        """
        Loads, validates, and deduplicates Stage 1 assets from self.asset_list_path.
        Fails safely and logs the specific reason if the file is missing, unreadable,
        malformed JSON, or has an invalid root/assets structure.
        """
        if not isinstance(self.asset_list_path, str) or not self.asset_list_path.strip():
            logger.error("Failed to load assets: asset_list_path must be a non-empty string.")
            return []

        try:
            with open(self.asset_list_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            logger.error(f"Asset list file not found: {self.asset_list_path}")
            return []
        except json.JSONDecodeError as e:
            logger.error(
                f"Malformed JSON in asset list {self.asset_list_path} "
                f"(line {e.lineno}, column {e.colno}): {e.msg}"
            )
            return []
        except OSError as e:
            logger.error(
                f"Failed to read asset list {self.asset_list_path}: {type(e).__name__}"
            )
            return []

        if not isinstance(data, dict):
            logger.error(
                f"Invalid asset list schema in {self.asset_list_path}: "
                f"expected JSON object at root, got {type(data).__name__}."
            )
            return []

        if "assets" not in data:
            logger.error(
                f"Invalid asset list schema in {self.asset_list_path}: "
                f"missing required 'assets' field."
            )
            return []

        raw_assets = data["assets"]
        if not isinstance(raw_assets, list):
            logger.error(
                f"Invalid asset list schema in {self.asset_list_path}: "
                f"'assets' field must be a list, got {type(raw_assets).__name__}."
            )
            return []

        return self._sanitize_and_deduplicate_assets(raw_assets)

    def _assign_finding_id(self, finding: Finding) -> None:
        finding.finding_id = f"F-{self.finding_counter:04d}"
        self.finding_counter += 1

    def _invoke_check(
        self,
        check_func: Any,
        target_host_arg: str,
        check_web_info: Dict[str, Any],
        full_asset: Dict[str, Any],
    ) -> List[Finding]:
        """
        Calls a registered check function while maintaining backward compatibility
        with 2-argument checks (domain, web_info) and supporting 3-argument checks
        (domain, web_info, asset) if defined.
        """
        try:
            sig = inspect.signature(check_func)
            positional_params = [
                p
                for p in sig.parameters.values()
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            has_varargs = any(
                p.kind == inspect.Parameter.VAR_POSITIONAL
                for p in sig.parameters.values()
            )
            if not has_varargs and len(positional_params) >= 3:
                return check_func(target_host_arg, check_web_info, full_asset)
        except (ValueError, TypeError):
            pass

        return check_func(target_host_arg, check_web_info)

    def run_scan(self) -> List[Finding]:
        """
        Executes all registered misconfiguration checks against validated,
        deduplicated, explicitly authorized web-accessible assets.

        Does NOT treat presence in asset_list.json as authorization. If no
        authorized scope (authorized_domains, authorized_ips, or allow_local_lab)
        is configured, logs a warning and skips scanning.
        """
        logger.info("Starting Misconfiguration Scanner (Stage 2)...")

        # Reset per-run state so reusing the same scanner instance never duplicates findings
        self.findings = []
        self.finding_counter = 1
        self.loaded_assets = []
        self.web_assets = []

        raw_loaded = self.load_assets()
        # Re-run sanitization/deduplication in case load_assets() was mocked in tests
        assets = self._sanitize_and_deduplicate_assets(raw_loaded)
        self.loaded_assets = assets

        web_assets = [
            a for a in assets if a.get("web", {}).get("available") is True
        ]
        self.web_assets = web_assets

        # Extract scope configuration from AppConfig
        eff_domains = self.config.authorized_domains
        eff_ips = self.config.authorized_ips
        eff_lab = self.config.allow_local_lab
        eff_lab_hosts = self.config.local_lab_allowed_hosts
        eff_lab_nets = self.config.local_lab_allowed_networks

        # Require explicit authorization scope; presence in asset_list.json is never authorization
        if not eff_domains and not eff_ips and not eff_lab:
            logger.warning(
                "No authorized scope configured (authorized_domains, authorized_ips, "
                "and allow_local_lab are all unset). Skipping scan."
            )
            return self.findings

        logger.info(
            f"Loaded {len(assets)} valid deduplicated assets. "
            f"Evaluating {len(web_assets)} web-available assets against authorized scope."
        )

        with scoped_request_policy(
            authorized_domains=eff_domains,
            authorized_ips=eff_ips,
            allow_local_lab=eff_lab,
            local_lab_hosts=eff_lab_hosts,
            local_lab_networks=eff_lab_nets,
        ):
            for asset in web_assets:
                domain = asset["domain"]
                web_info = asset["web"]
                protocol = web_info["protocol"]
                port = web_info["port"]
                base_url = web_info["url"]

                # Pre-validate target URL syntax
                if parse_and_validate_url(base_url) is None:
                    logger.warning(
                        f"Skipping asset '{domain}': invalid base URL '{base_url}'."
                    )
                    continue

                # Verify that the asset is explicitly authorized by the configured scope
                if not is_host_in_scope(
                    domain,
                    authorized_domains=eff_domains,
                    authorized_ips=eff_ips,
                    allow_local_lab=eff_lab,
                    local_lab_hosts=eff_lab_hosts,
                    local_lab_networks=eff_lab_nets,
                ):
                    logger.warning(
                        f"Skipping out-of-scope asset '{domain}' (not in configured authorized scope)."
                    )
                    continue

                default_port = 443 if protocol == "https" else 80
                host_for_url = f"[{domain}]" if ":" in domain else domain
                target_host_arg = (
                    f"{host_for_url}:{port}"
                    if port != default_port
                    else host_for_url
                )

                # Provide full Stage 1 asset context and explicit scope in web_info
                check_web_info = copy.deepcopy(web_info)
                check_web_info["asset_metadata"] = copy.deepcopy(asset)
                # Thread the scanner's existing validated AppConfig instance
                # (by reference; never copied or rebuilt) so provider-mode
                # checks (cloud storage) can pass it to safe_request().
                # Lives outside "scope" so checks that unpack scope into
                # safe_request() kwargs are unaffected.
                check_web_info["app_config"] = self.config
                check_web_info["scope"] = {
                    "authorized_domains": eff_domains,
                    "authorized_ips": eff_ips,
                    "allow_local_lab": eff_lab,
                    "local_lab_hosts": eff_lab_hosts,
                    "local_lab_networks": eff_lab_nets,
                    "authorized_provider_domains": self.config.authorized_provider_domains,
                }

                logger.debug(f"Scanning asset: {domain} ({base_url})")

                for check_func in self.checks:
                    check_name = getattr(check_func, "__name__", str(check_func))
                    try:
                        new_findings = self._invoke_check(
                            check_func, target_host_arg, check_web_info, asset
                        )
                        if not new_findings:
                            continue
                        if not isinstance(new_findings, (list, tuple)):
                            logger.error(
                                f"Check {check_name} returned invalid result type "
                                f"{type(new_findings).__name__} for {domain}."
                            )
                            continue

                        for f in new_findings:
                            if not isinstance(f, Finding):
                                logger.error(
                                    f"Check {check_name} produced non-Finding object for {domain}; skipping."
                                )
                                continue
                            try:
                                # Normalize asset identifier to canonical domain (stripping any non-default port suffix)
                                f.asset = domain
                                self._assign_finding_id(f)
                                f.validate()
                                self.findings.append(f)
                            except (ValueError, TypeError) as val_err:
                                logger.error(
                                    f"Invalid finding from {check_name} for {domain}: {val_err}"
                                )
                    except Exception as e:
                        logger.error(
                            f"Check {check_name} failed for {domain}: {e}"
                        )

        logger.info(
            f"Scanner completed. Found {len(self.findings)} findings."
        )
        return self.findings
