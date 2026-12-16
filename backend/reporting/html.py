"""Safe HTML rendering for unified ChainRecon reports."""

import html
import json
from typing import Any, Dict


def _safe(value: Any) -> str:
    """Convert values to HTML-safe text."""
    if isinstance(value, (dict, list, tuple)):
        value = json.dumps(value, ensure_ascii=False, indent=2)
    return html.escape(str(value), quote=True)


def render_html_report(report: Dict[str, Any]) -> str:
    """Render a unified report as a self-contained HTML document."""
    if not isinstance(report, dict):
        raise TypeError("report must be a dictionary.")

    metadata = report.get("metadata", {})
    assets = report.get("assets", [])
    findings = report.get("findings", [])
    correlations = report.get("correlations", [])

    if not isinstance(metadata, dict):
        raise ValueError("report metadata must be a dictionary.")

    if not all(isinstance(items, list) for items in (assets, findings, correlations)):
        raise ValueError("report collections must be lists.")

    finding_rows = []
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("each finding must be a dictionary.")
        finding_rows.append(
            "<tr>"
            f"<td>{_safe(finding.get('severity', ''))}</td>"
            f"<td>{_safe(finding.get('title', ''))}</td>"
            f"<td>{_safe(finding.get('asset', ''))}</td>"
            f"<td>{_safe(finding.get('type', ''))}</td>"
            f"<td><pre>{_safe(finding.get('evidence', {}))}</pre></td>"
            "</tr>"
        )

    correlation_rows = []
    for correlation in correlations:
        if not isinstance(correlation, dict):
            raise ValueError("each correlation must be a dictionary.")
        correlation_rows.append(
            "<tr>"
            f"<td>{_safe(correlation.get('severity', ''))}</td>"
            f"<td>{_safe(correlation.get('title', ''))}</td>"
            f"<td>{_safe(correlation.get('asset', ''))}</td>"
            f"<td><pre>{_safe(correlation.get('finding_ids', []))}</pre></td>"
            "</tr>"
        )

    asset_rows = []
    for asset in assets:
        if not isinstance(asset, dict):
            raise ValueError("each asset must be a dictionary.")
        asset_rows.append(
            "<tr>"
            f"<td>{_safe(asset.get('domain', ''))}</td>"
            f"<td>{_safe(asset.get('ip_address', ''))}</td>"
            f"<td>{_safe(asset.get('status', ''))}</td>"
            f"<td><pre>{_safe(asset.get('web_technologies', []))}</pre></td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ChainRecon Security Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 2rem; color: #222; }}
h1, h2 {{ color: #183153; }}
.summary {{ display: flex; flex-wrap: wrap; gap: 1rem; }}
.metric {{ border: 1px solid #ccc; padding: 1rem; min-width: 130px; }}
table {{ border-collapse: collapse; width: 100%; margin-bottom: 2rem; }}
th, td {{ border: 1px solid #ccc; padding: 0.6rem; text-align: left; }}
th {{ background: #edf2f7; }}
pre {{ white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; }}
</style>
</head>
<body>
<h1>ChainRecon Security Report</h1>
<p>Scan timestamp: {_safe(metadata.get('scan_timestamp', ''))}</p>
<section class="summary">
<div class="metric">Assets: <strong>{_safe(metadata.get('asset_count', 0))}</strong></div>
<div class="metric">Findings: <strong>{_safe(metadata.get('finding_count', 0))}</strong></div>
<div class="metric">Correlations: <strong>{_safe(metadata.get('correlation_count', 0))}</strong></div>
</section>
<h2>Assets</h2>
<table>
<thead><tr><th>Domain</th><th>IP Address</th><th>Status</th><th>Technologies</th></tr></thead>
<tbody>{''.join(asset_rows)}</tbody>
</table>
<h2>Findings</h2>
<table>
<thead><tr><th>Severity</th><th>Title</th><th>Asset</th><th>Type</th><th>Evidence</th></tr></thead>
<tbody>{''.join(finding_rows)}</tbody>
</table>
<h2>Correlations</h2>
<table>
<thead><tr><th>Severity</th><th>Title</th><th>Asset</th><th>Finding IDs</th></tr></thead>
<tbody>{''.join(correlation_rows)}</tbody>
</table>
</body>
</html>
"""
