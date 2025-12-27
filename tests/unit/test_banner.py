"""
Unit tests for CLI banner.

Tests the ASCII art banner display functionality.
"""

import pytest
from click.testing import CliRunner

from complio.cli.main import cli


# ============================================================================
# FIXTURES
# ============================================================================


@pytest.fixture
def cli_runner() -> CliRunner:
    """Create Click CLI test runner.

    Returns:
        CliRunner for testing CLI commands
    """
    return CliRunner()


# ============================================================================
# BANNER TESTS
# ============================================================================


class TestBanner:
    """Test CLI banner display."""

    def test_banner_shows_on_no_command(self, cli_runner: CliRunner) -> None:
        """Test that banner displays when running complio without command."""
        result = cli_runner.invoke(cli, [])
        assert result.exit_code == 0
        # Check for ASCII art banner elements
        assert "COMPLIO" in result.output or "██████╗" in result.output
        assert "ISO 27001 compliance testing" in result.output

    def test_banner_not_shown_with_subcommand(self, cli_runner: CliRunner) -> None:
        """Test that banner doesn't display with subcommands."""
        result = cli_runner.invoke(cli, ["list-profiles"])
        # Banner should not appear
        assert "██████╗" not in result.output

    def test_banner_not_shown_with_help_flag(self, cli_runner: CliRunner) -> None:
        """Test that banner doesn't display with --help flag.

        Click handles --help before function body, so banner won't show.
        """
        result = cli_runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        # Banner should not appear with --help
        assert "██████╗" not in result.output
        # But help text should appear
        assert "Complio - Compliance-as-Code Platform" in result.output

    def test_banner_not_shown_with_version_flag(self, cli_runner: CliRunner) -> None:
        """Test that banner doesn't display with --version flag."""
        result = cli_runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        # Banner should not appear
        assert "██████╗" not in result.output
        # Version should appear
        assert "0.1.0" in result.output
