import sys
import os
import argparse

# Ensure backend module can be imported properly
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.config import AppConfig, LOCAL_LAB_ALLOWED_HOSTS, LOCAL_LAB_ALLOWED_NETWORKS
from backend.discovery.discovery import AssetDiscovery
from backend.discovery.output import save_assets
from backend.logger import get_logger

logger = get_logger("chainrecon.main")


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments for ChainRecon."""
    parser = argparse.ArgumentParser(
        prog="chainrecon",
        description="ChainRecon - Automated Attack-Chain Discovery Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run against a target domain with explicit authorization
  chainrecon --target example.com --authorized-domains example.com

  # Run with a configuration file
  chainrecon --config config.json

  # Run in local-lab mode against localhost
  chainrecon --target localhost --local-lab

  # Run with authorized IPs
  chainrecon --target 192.168.1.100 --authorized-ips 192.168.1.0/24 --local-lab
        """
    )

    parser.add_argument(
        "--version",
        "-V",
        action="version",
        version=f"%(prog)s {__import__('backend').__version__}",
    )
    # Target configuration
    parser.add_argument(
        "--target", "-t",
        type=str,
        help="Target domain, hostname, or IP address to assess (required unless --config is used)"
    )

    # Scope authorization
    parser.add_argument(
        "--authorized-domains", "-d",
        type=str,
        nargs="+",
        default=[],
        help="Explicitly authorized target domains (e.g., example.com). Can specify multiple."
    )

    parser.add_argument(
        "--authorized-ips", "-i",
        type=str,
        nargs="+",
        default=[],
        help="Explicitly authorized target IP addresses or CIDR ranges (e.g., 192.168.1.0/24). Can specify multiple."
    )

    # Local lab mode
    parser.add_argument(
        "--local-lab", "-L",
        action="store_true",
        help="Enable local-lab mode (permits loopback/::1 and configured local networks only)"
    )

    parser.add_argument(
        "--local-lab-networks",
        type=str,
        nargs="+",
        default=[],
        help="Additional CIDR networks to allow in local-lab mode (default: loopback only)"
    )

    # Configuration file
    parser.add_argument(
        "--config", "-c",
        type=str,
        help="Path to JSON configuration file (overrides other arguments if provided)"
    )

    # Output paths
    parser.add_argument(
        "--assets-output",
        type=str,
        help="Output path for asset_list.json (default: data/assets/asset_list.json)"
    )

    parser.add_argument(
        "--findings-output",
        type=str,
        help="Output path for findings.json (default: data/findings/findings.json)"
    )
    parser.add_argument(
        "--correlations-output",
        type=str,
        help="Output path for correlations.json (default: data/correlations/correlations.json)"
    )
    parser.add_argument(
        "--report-output",
        type=str,
        help="Output path for unified JSON report (default: data/reports/report.json)"
    )
    parser.add_argument(
        "--html-report-output",
        type=str,
        help="Output path for HTML report (default: data/reports/report.html)"
    )
    # Tool paths
    parser.add_argument(
        "--subfinder-path",
        type=str,
        help="Path to subfinder binary"
    )


    # Logging
    parser.add_argument(
        "--log-level",
        type=str,
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="INFO",
        help="Logging level (default: INFO)"
    )

    return parser.parse_args()


def build_config(args: argparse.Namespace) -> AppConfig:
    """Build AppConfig from command-line arguments or config file."""
    if args.config:
        # Load from config file
        logger.info(f"Loading configuration from {args.config}")
        config = AppConfig.from_file(args.config)
    else:
        # Build from command-line arguments
        if not args.target:
            raise ValueError("Target domain is required (use --target or --config)")

        # Prepare local lab networks
        local_lab_networks = list(LOCAL_LAB_ALLOWED_NETWORKS)
        if args.local_lab_networks:
            local_lab_networks.extend(args.local_lab_networks)

        config = AppConfig(
            target_domain=args.target,
            authorized_domains=tuple(args.authorized_domains),
            authorized_ips=tuple(args.authorized_ips),
            allow_local_lab=args.local_lab,
            local_lab_allowed_networks=tuple(local_lab_networks),
            log_level=args.log_level,
        )

        if args.subfinder_path:
            config.subfinder_path = args.subfinder_path
        if args.assets_output:
            config.assets_output = args.assets_output
        if args.findings_output:
            config.findings_output = args.findings_output
        if args.correlations_output:
            config.correlations_output = args.correlations_output
        if args.report_output:
            config.report_output = args.report_output
        if args.html_report_output:
            config.html_report_output = args.html_report_output

    return config

def resolve_output_path(filepath: str) -> str:
    """Resolve relative output paths against the current working directory."""
    return os.path.abspath(filepath)
def main():
    args = parse_args()

    logger = get_logger("chainrecon.main")
    logger.setLevel(args.log_level)

    logger.info("ChainRecon - Starting up...")

    try:
        # Build and validate configuration
        config = build_config(args)
        output_file = resolve_output_path(config.assets_output)
        findings_output_file = resolve_output_path(config.findings_output)
        correlations_output_file = resolve_output_path(config.correlations_output)
        report_output_file = resolve_output_path(config.report_output)
        html_report_output_file = resolve_output_path(config.html_report_output)
        logger.info(f"Target domain: {config.target_domain}")
        logger.info(f"Authorized domains: {config.authorized_domains}")
        logger.info(f"Authorized IPs: {config.authorized_ips}")
        logger.info(f"Local lab mode: {config.allow_local_lab}")

        # 1. Asset Discovery Stage
        output_file = config.assets_output
        if not os.path.isabs(output_file):
            output_file = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', output_file))

        discovery_engine = AssetDiscovery(config.target_domain, config=config)
        discovered_assets = discovery_engine.run_discovery()

        if not save_assets(discovered_assets, output_file):
            logger.error("Stage 1 - Asset output save failed.")
            sys.exit(1)
        logger.info("Stage 1 - Asset Discovery Complete.")

        # 2. Misconfiguration Scanner Stage
        findings_output_file = config.findings_output
        if not os.path.isabs(findings_output_file):
            findings_output_file = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', findings_output_file))

        from backend.scanner.scanner import MisconfigurationScanner
        from backend.scanner.output import save_findings

        scanner = MisconfigurationScanner(output_file, config=config)
        findings = scanner.run_scan()
        if not save_findings(findings, len(discovered_assets), findings_output_file):
            logger.error("Stage 2 - Findings output save failed.")
            sys.exit(1)

        logger.info("Stage 2 - Misconfiguration Scanner Complete.")

        # 3. Finding Correlation Stage
        correlations_output_file = config.correlations_output
        if not os.path.isabs(correlations_output_file):
            correlations_output_file = os.path.abspath(
                os.path.join(os.path.dirname(__file__), '..', correlations_output_file)
            )

        os.makedirs(os.path.dirname(correlations_output_file), exist_ok=True)

        from backend.correlation.engine import correlate_findings, load_correlation_rules
        from backend.correlation.output import save_correlations

        rules_path = os.path.join(
            os.path.dirname(__file__),
            "rules",
            "correlation_rules.json",
        )
        rules = load_correlation_rules(rules_path)
        correlations = correlate_findings(findings, rules)

        save_ok = save_correlations(correlations, len(findings), correlations_output_file, asset_count=len(discovered_assets))
        if not save_ok:
            logger.error("Stage 3 - Finding Correlation output save failed.")
            sys.exit(1)

        logger.info("Stage 3 - Finding Correlation Complete.")


        # 4. Unified Reporting Stage
        from backend.reporting.report import build_report
        from backend.reporting.output import save_report, save_html_report
        from backend.reporting.html import render_html_report

        report_output_file = config.report_output
        if not os.path.isabs(report_output_file):
            report_output_file = os.path.abspath(
                os.path.join(os.path.dirname(__file__), '..', report_output_file)
            )

        html_report_output_file = config.html_report_output
        if not os.path.isabs(html_report_output_file):
            html_report_output_file = os.path.abspath(
                os.path.join(os.path.dirname(__file__), '..', html_report_output_file)
            )

        unified_report = build_report(discovered_assets, findings, correlations)

        if not save_report(unified_report, report_output_file):
            logger.error("Stage 4 - JSON report save failed.")
            sys.exit(1)

        html_report = render_html_report(unified_report)
        if not save_html_report(html_report, html_report_output_file):
            logger.error("Stage 4 - HTML report save failed.")
            sys.exit(1)

        logger.info("Stage 4 - Unified Reporting Complete.")

    except ValueError as e:
        logger.error(f"Configuration error: {e}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Unexpected error: {e}", exc_info=True)
        sys.exit(1)

if __name__ == "__main__":
    main()
