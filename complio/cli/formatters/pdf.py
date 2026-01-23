"""
PDF report generator for compliance scan results.

This module provides utilities to generate professional PDF reports
from compliance scan results using WeasyPrint.

Example:
    >>> from complio.cli.formatters.pdf import generate_pdf_report
    >>> pdf_path = generate_pdf_report(scan_results, scan_id, region, account_id)
    >>> print(f"Report saved to: {pdf_path}")
"""

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from complio.config.settings import get_settings
from complio.core.runner import ScanResults
from complio.utils.aggregator import aggregate_findings, group_findings_by_severity


def generate_pdf_report(
    results: ScanResults,
    scan_id: str,
    region: str,
    account_id: str,
    output_path: Optional[Path] = None,
) -> Path:
    """Generate a PDF compliance report.

    Args:
        results: Scan results to include in report
        scan_id: Unique scan identifier
        region: AWS region scanned
        account_id: AWS account ID (masked)
        output_path: Optional custom output path (defaults to ~/.complio/reports/)

    Returns:
        Path to generated PDF file

    Example:
        >>> pdf_path = generate_pdf_report(results, "scan_123", "us-east-1", "****7571")
        >>> print(f"PDF saved to: {pdf_path}")
    """
    try:
        from weasyprint import HTML, CSS
    except ImportError:
        raise ImportError(
            "WeasyPrint is required for PDF generation. "
            "Install it with: pip install weasyprint"
        )

    settings = get_settings()

    # Determine output path
    if output_path is None:
        settings.report_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
        output_path = settings.report_dir / f"scan_{timestamp}.pdf"

    # Aggregate findings
    aggregated = aggregate_findings(results)
    by_severity = group_findings_by_severity(aggregated)

    # Generate HTML content
    html_content = _generate_html_report(
        results=results,
        scan_id=scan_id,
        region=region,
        account_id=account_id,
        aggregated=aggregated,
        by_severity=by_severity,
    )

    # Generate PDF
    HTML(string=html_content).write_pdf(
        output_path,
        stylesheets=[CSS(string=_get_pdf_styles())]
    )

    return output_path


def _get_pdf_styles() -> str:
    """Get CSS styles for PDF report.

    Returns:
        CSS stylesheet string
    """
    return """
        @page {
            size: A4;
            margin: 2cm;
        }

        body {
            font-family: 'Helvetica', 'Arial', sans-serif;
            font-size: 10pt;
            line-height: 1.5;
            color: #333;
        }

        h1 {
            font-size: 24pt;
            color: #1a1a1a;
            margin-bottom: 0.5cm;
            border-bottom: 3px solid #0066cc;
            padding-bottom: 0.3cm;
        }

        h2 {
            font-size: 16pt;
            color: #0066cc;
            margin-top: 1cm;
            margin-bottom: 0.5cm;
            border-bottom: 1px solid #ccc;
            padding-bottom: 0.2cm;
        }

        h3 {
            font-size: 12pt;
            color: #333;
            margin-top: 0.5cm;
            margin-bottom: 0.3cm;
        }

        .header {
            text-align: center;
            margin-bottom: 1cm;
        }

        .metadata {
            background: #f5f5f5;
            padding: 0.5cm;
            border-radius: 5px;
            margin-bottom: 1cm;
        }

        .summary-box {
            background: #e3f2fd;
            border-left: 4px solid #0066cc;
            padding: 0.5cm;
            margin: 0.5cm 0;
        }

        .score {
            font-size: 36pt;
            font-weight: bold;
            color: #0066cc;
        }

        .score.low {
            color: #d32f2f;
        }

        .score.medium {
            color: #f57c00;
        }

        .score.high {
            color: #388e3c;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin: 0.5cm 0;
        }

        th {
            background: #0066cc;
            color: white;
            padding: 0.3cm;
            text-align: left;
            font-weight: bold;
        }

        td {
            padding: 0.3cm;
            border-bottom: 1px solid #ddd;
        }

        tr:nth-child(even) {
            background: #f9f9f9;
        }

        .severity-critical {
            color: #d32f2f;
            font-weight: bold;
        }

        .severity-high {
            color: #f57c00;
            font-weight: bold;
        }

        .severity-medium {
            color: #fbc02d;
            font-weight: bold;
        }

        .severity-low {
            color: #1976d2;
        }

        .finding {
            margin: 0.5cm 0;
            padding: 0.4cm;
            border-left: 3px solid #ccc;
            background: #fafafa;
        }

        .finding-critical {
            border-left-color: #d32f2f;
        }

        .finding-high {
            border-left-color: #f57c00;
        }

        .finding-medium {
            border-left-color: #fbc02d;
        }

        .finding-low {
            border-left-color: #1976d2;
        }

        .resources {
            font-family: 'Courier New', monospace;
            font-size: 9pt;
            background: #f5f5f5;
            padding: 0.2cm;
            margin: 0.2cm 0;
        }

        .footer {
            margin-top: 2cm;
            text-align: center;
            font-size: 8pt;
            color: #666;
            border-top: 1px solid #ccc;
            padding-top: 0.3cm;
        }

        code {
            font-family: 'Courier New', monospace;
            background: #f5f5f5;
            padding: 0.1cm 0.2cm;
            border-radius: 3px;
            font-size: 9pt;
        }

        .remediation {
            background: #fff3e0;
            border-left: 3px solid #f57c00;
            padding: 0.4cm;
            margin: 0.3cm 0;
        }
    """


def _generate_html_report(
    results: ScanResults,
    scan_id: str,
    region: str,
    account_id: str,
    aggregated: list,
    by_severity: dict,
) -> str:
    """Generate HTML content for PDF report.

    Args:
        results: Scan results
        scan_id: Scan identifier
        region: AWS region
        account_id: AWS account ID (masked)
        aggregated: Aggregated findings
        by_severity: Findings grouped by severity

    Returns:
        HTML string
    """
    # Determine score class
    score = results.overall_score
    if score >= 90:
        score_class = "high"
    elif score >= 70:
        score_class = "medium"
    else:
        score_class = "low"

    # Generate timestamp
    timestamp = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')

    # Build HTML
    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>Complio Compliance Report - {scan_id}</title>
    </head>
    <body>
        <div class="header">
            <h1>🔒 Complio Compliance Report</h1>
            <p>ISO 27001:2022 Compliance Scan Results</p>
        </div>

        <div class="metadata">
            <table>
                <tr>
                    <td><strong>Scan ID:</strong></td>
                    <td>{scan_id}</td>
                    <td><strong>Region:</strong></td>
                    <td>{region}</td>
                </tr>
                <tr>
                    <td><strong>Account:</strong></td>
                    <td>{account_id}</td>
                    <td><strong>Generated:</strong></td>
                    <td>{timestamp}</td>
                </tr>
            </table>
        </div>

        <div class="summary-box">
            <h2>Overall Compliance Score</h2>
            <p class="score {score_class}">{score}%</p>
            <table>
                <tr>
                    <td><strong>Total Tests:</strong></td>
                    <td>{results.total_tests}</td>
                    <td><strong>Passed:</strong></td>
                    <td>{results.passed_tests}</td>
                </tr>
                <tr>
                    <td><strong>Failed:</strong></td>
                    <td>{results.failed_tests}</td>
                    <td><strong>Errors:</strong></td>
                    <td>{results.error_tests}</td>
                </tr>
                <tr>
                    <td><strong>Execution Time:</strong></td>
                    <td colspan="3">{results.execution_time:.2f} seconds</td>
                </tr>
            </table>
        </div>

        <h2>Findings Summary</h2>
        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>Count</th>
                    <th>Affected Resources</th>
                </tr>
            </thead>
            <tbody>
    """

    # Add severity summary rows
    for severity in ["critical", "high", "medium", "low"]:
        findings = by_severity.get(severity, [])
        if findings:
            count = len(findings)
            resource_count = sum(f.resource_count for f in findings)
            html += f"""
                <tr>
                    <td class="severity-{severity}">{severity.upper()}</td>
                    <td>{count}</td>
                    <td>{resource_count}</td>
                </tr>
            """

    html += """
            </tbody>
        </table>
    """

    # Add detailed findings by severity
    for severity in ["critical", "high", "medium", "low"]:
        findings = by_severity.get(severity, [])
        if findings:
            severity_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}[severity]
            html += f"""
        <h2>{severity_icon} {severity.upper()} Severity Findings ({len(findings)})</h2>
            """

            for finding in findings:
                html += f"""
        <div class="finding finding-{severity}">
            <h3>{finding.title}</h3>
            <p><strong>Test:</strong> {finding.test_name} (<code>{finding.test_id}</code>)</p>
            <p><strong>Affected Resources:</strong> {finding.resource_count} {finding.resource_type}</p>
        """

                # Show first 10 resources
                if finding.resource_count <= 10:
                    resources_html = "<br>".join(finding.resource_ids)
                else:
                    resources_html = "<br>".join(finding.resource_ids[:10])
                    resources_html += f"<br><em>... and {finding.resource_count - 10} more</em>"

                html += f"""
            <div class="resources">{resources_html}</div>
        </div>
                """

    # Add test results details
    html += """
        <h2>Detailed Test Results</h2>
        <table>
            <thead>
                <tr>
                    <th>Test Name</th>
                    <th>Status</th>
                    <th>Score</th>
                    <th>Findings</th>
                </tr>
            </thead>
            <tbody>
    """

    for test_result in results.test_results:
        status_icon = "✅" if test_result.status == "passed" else "❌" if test_result.status == "failed" else "⚠️"
        html += f"""
                <tr>
                    <td>{test_result.test_name}</td>
                    <td>{status_icon} {test_result.status.upper()}</td>
                    <td>{test_result.score}%</td>
                    <td>{len(test_result.findings)}</td>
                </tr>
        """

    html += """
            </tbody>
        </table>

        <div class="footer">
            <p>Generated by Complio - Open Source ISO 27001 Compliance Scanner</p>
            <p>https://github.com/Tiger972/complio</p>
        </div>
    </body>
    </html>
    """

    return html
