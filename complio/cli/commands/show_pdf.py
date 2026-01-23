"""
Show PDF command - Open the most recent PDF report.

This command opens the most recent PDF scan report in the default PDF viewer.
"""

import subprocess
import sys
from pathlib import Path

import click
from rich.console import Console

from complio.cli.output import ComplianceOutput
from complio.config.settings import get_settings


@click.command()
@click.option(
    "--scan-id",
    default=None,
    help="Open PDF for specific scan ID (optional)",
)
def show_pdf(scan_id: str = None) -> None:
    """Open the most recent PDF compliance report.

    Opens the PDF report in your default PDF viewer.
    If --scan-id is provided, opens that specific report.

    Examples:

        # Open most recent PDF
        $ complio show-pdf

        # Open specific scan PDF
        $ complio show-pdf --scan-id scan_20260123_114704_tdrkba
    """
    console = Console()
    output_helper = ComplianceOutput()
    settings = get_settings()

    # Find PDF files
    if not settings.report_dir.exists():
        output_helper.error(
            "No reports directory found",
            f"Expected directory: {settings.report_dir}",
        )

    pdf_files = list(settings.report_dir.glob("scan_*.pdf"))

    if not pdf_files:
        output_helper.error(
            "No PDF reports found",
            f"Run a scan first: complio scan --region <region>",
        )

    # Find the right PDF
    if scan_id:
        # Look for specific scan ID
        pdf_path = settings.report_dir / f"{scan_id}.pdf"
        if not pdf_path.exists():
            # Try without timestamp suffix
            matching = [f for f in pdf_files if scan_id in f.name]
            if matching:
                pdf_path = matching[0]
            else:
                output_helper.error(
                    f"PDF for scan ID '{scan_id}' not found",
                    f"Available PDFs in {settings.report_dir}",
                )
    else:
        # Get most recent PDF
        pdf_files.sort(key=lambda f: f.stat().st_mtime, reverse=True)
        pdf_path = pdf_files[0]

    console.print(f"[cyan]📄 Opening:[/cyan] {pdf_path}")

    # Open PDF with default viewer
    try:
        if sys.platform == "darwin":
            # macOS
            subprocess.run(["open", str(pdf_path)], check=True)
        elif sys.platform == "win32":
            # Windows
            subprocess.run(["start", str(pdf_path)], shell=True, check=True)
        else:
            # Linux
            subprocess.run(["xdg-open", str(pdf_path)], check=True)

        console.print(f"[green]✓[/green] PDF opened successfully")

    except subprocess.CalledProcessError as e:
        output_helper.error(
            "Failed to open PDF",
            f"You can manually open: {pdf_path}",
        )
    except FileNotFoundError:
        output_helper.error(
            "No PDF viewer found",
            f"Please install a PDF viewer or manually open: {pdf_path}",
        )
