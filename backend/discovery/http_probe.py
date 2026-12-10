import time
from typing import Any, Dict, Optional
from backend.config import AppConfig
from backend.logger import get_logger
from backend.utils.http import safe_request

logger = get_logger("discovery.http_probe")


def _make_request(
    url: str,
    timeout: int = 3,
    config: Optional[AppConfig] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Makes a safe request via the centralized HTTP security utility
    to gather HTTP service information while enforcing authorization and anti-SSRF policy.
    Uses HEAD by default, with a bounded GET fallback when the server returns 405 (Method Not Allowed)
    or 501 (Not Implemented).
    """
    start_time = time.time()
    try:
        resp = safe_request(
            url,
            method="HEAD",
            timeout=timeout,
            detailed_error=True,
            app_config=config,
            **kwargs
        )

        if resp is not None and resp.get("status_code") is not None:
            status_code = resp["status_code"]

            # Section 6: Bounded GET fallback only when HEAD returns 405 or 501
            if status_code in (405, 501):
                logger.debug(f"HEAD returned {status_code} for {url}; attempting bounded GET fallback.")
                get_resp = safe_request(
                    url,
                    method="GET",
                    timeout=timeout,
                    max_body_size=1024,
                    detailed_error=True,
                    app_config=config,
                    **kwargs,
                )
                if get_resp is not None and get_resp.get("status_code") is not None:
                    resp = get_resp
                    status_code = resp["status_code"]

            duration = time.time() - start_time
            headers = resp.get("headers", {})
            redirect_loc = (
                headers.get("location")
                if status_code in (301, 302, 303, 307, 308)
                else None
            )

            return {
                "available": True,
                "url": url,
                "status_code": status_code,
                "server": headers.get("server"),
                "content_type": headers.get("content-type"),
                "redirect_location": redirect_loc,
                "protocol": url.split("://")[0],
                "response_time_ms": int(duration * 1000),
            }

        # Request failed or was rejected
        error_category = resp.get("error", "connection_failed") if resp else "connection_failed"
        error_detail = resp.get("error_detail", "") if resp else ""
        return {
            "available": False,
            "url": url,
            "protocol": url.split("://")[0],
            "error": error_category,
            "error_detail": error_detail,
        }

    except Exception as e:
        logger.debug(f"Unexpected error when probing {url}: {e}")
        return {
            "available": False,
            "url": url,
            "protocol": url.split("://")[0],
            "error": "unknown_error",
            "error_detail": str(e),
        }


def probe_http(domain: str, config: Optional[AppConfig] = None, **kwargs: Any) -> Dict[str, Any]:
    """
    Probes a domain for HTTP/HTTPS availability through the centralized secure request layer.
    Enforces HTTPS-first with secure fallback policy:
    - Case G: Valid HTTPS connection -> returns HTTPS result, skips HTTP.
    - Case E & F: Out-of-scope or blocked destination -> fails closed immediately, NO HTTP retry.
    - Case C & D: TLS verification failure / Hostname mismatch -> records TLS failure explicitly,
      evaluates HTTP probe and preserves the TLS failure in the final result.
    - Case A & B: HTTPS connection refused/timeout -> tries HTTP fallback, records https_error.
    """
    https_url = f"https://{domain}"
    http_url = f"http://{domain}"

    logger.debug(f"Probing HTTPS for {domain}")
    https_res = _make_request(https_url, config=config, **kwargs)

    # Case G: Valid HTTPS connection
    if https_res.get("available") is True:
        return https_res

    https_err = https_res.get("error", "connection_failed")

    # Case E & F: Security rejections (scope or blocked destination) MUST NOT retry over HTTP
    if https_err in ("scope_rejected", "blocked_destination", "invalid_url", "dns_failure"):
        logger.debug(f"Rejecting probe for {domain} due to security/policy failure: {https_err}")
        return {
            "available": False,
            "error": https_err,
            "error_detail": https_res.get("error_detail", ""),
        }

    # Case C & D: TLS verification failure or hostname mismatch
    # HTTPS service exists, but certificate failed verification.
    if https_err in ("tls_verification_failed", "hostname_mismatch", "tls_expired_certificate"):
        logger.debug(f"HTTPS TLS error for {domain}: {https_err}. Evaluating HTTP probe...")
        http_res = _make_request(http_url, config=config, **kwargs)
        if http_res.get("available") is True:
            # Service is reachable over HTTP, but TLS on HTTPS has a verified failure
            http_res["tls_error"] = https_err
            http_res["tls_error_detail"] = https_res.get("error_detail", "")
            return http_res
        return {
            "available": False,
            "error": https_err,
            "error_detail": https_res.get("error_detail", ""),
            "tls_error": https_err,
            "http_error": http_res.get("error", "unavailable"),
        }

    # Case A & B: HTTPS connection refused or timeout -> attempt HTTP fallback
    logger.debug(f"HTTPS unavailable ({https_err}), probing HTTP for {domain}")
    http_res = _make_request(http_url, config=config, **kwargs)
    if http_res.get("available") is True:
        http_res["https_error"] = https_err
        return http_res

    return {
        "available": False,
        "error": http_res.get("error") or https_err or "unavailable",
        "error_detail": http_res.get("error_detail") or https_res.get("error_detail", ""),
        "https_error": https_err,
        "http_error": http_res.get("error"),
    }
