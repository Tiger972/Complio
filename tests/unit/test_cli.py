"""
Unit tests for CLI commands.

Tests the command-line interface using Click's testing utilities.
Covers all CLI commands: configure, list-profiles, remove-profile.
"""

from pathlib import Path
from typing import Generator

import pytest
from click.testing import CliRunner

from complio.cli.main import cli
from complio.utils.crypto import CredentialManager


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


@pytest.fixture
def temp_credentials_path(tmp_path: Path) -> Path:
    """Create temporary credentials file path for CLI testing.

    Args:
        tmp_path: pytest's temporary directory fixture

    Returns:
        Path to temporary credentials file
    """
    return tmp_path / "test_cli_credentials.enc"


@pytest.fixture
def setup_test_profile(temp_credentials_path: Path) -> dict[str, str]:
    """Set up a test profile for CLI testing.

    Args:
        temp_credentials_path: Temporary credentials file path

    Returns:
        Dictionary with test credentials and password
    """
    manager = CredentialManager(credentials_path=temp_credentials_path)

    test_data = {
        "access_key": "AKIAIOSFODNN7EXAMPLE",
        "secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "password": "TestPassword123!",
        "profile": "test-profile",
    }

    manager.encrypt_credentials(
        access_key=test_data["access_key"],
        secret_key=test_data["secret_key"],
        password=test_data["password"],
        profile_name=test_data["profile"],
    )

    return test_data


# ============================================================================
# CLI HELP TESTS
# ============================================================================


class TestCLIHelp:
    """Test CLI help and version commands."""

    def test_cli_help(self, cli_runner: CliRunner) -> None:
        """Test that --help flag works."""
        result = cli_runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "Complio - Compliance-as-Code Platform" in result.output
        assert "configure" in result.output
        assert "list-profiles" in result.output

    def test_cli_version(self, cli_runner: CliRunner) -> None:
        """Test that --version flag works."""
        result = cli_runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert "complio" in result.output.lower()
        assert "0.1.0" in result.output

    def test_configure_help(self, cli_runner: CliRunner) -> None:
        """Test configure command help."""
        result = cli_runner.invoke(cli, ["configure", "--help"])
        assert result.exit_code == 0
        assert "Configure AWS credentials" in result.output
        assert "--profile" in result.output
        assert "--access-key" in result.output

    def test_list_profiles_help(self, cli_runner: CliRunner) -> None:
        """Test list-profiles command help."""
        result = cli_runner.invoke(cli, ["list-profiles", "--help"])
        assert result.exit_code == 0
        assert "List all stored credential profiles" in result.output

    def test_remove_profile_help(self, cli_runner: CliRunner) -> None:
        """Test remove-profile command help."""
        result = cli_runner.invoke(cli, ["remove-profile", "--help"])
        assert result.exit_code == 0
        assert "Remove a credential profile" in result.output
        assert "PROFILE_NAME" in result.output


# ============================================================================
# LIST PROFILES TESTS
# ============================================================================


class TestListProfiles:
    """Test list-profiles command."""

    def test_list_profiles_empty(
        self, cli_runner: CliRunner, temp_credentials_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Test listing profiles when none exist."""
        # Monkeypatch CredentialManager to use temp path
        from complio.utils import crypto

        original_init = crypto.CredentialManager.__init__

        def patched_init(self, credentials_path=None):
            original_init(self, credentials_path=temp_credentials_path)

        monkeypatch.setattr(crypto.CredentialManager, "__init__", patched_init)

        result = cli_runner.invoke(cli, ["list-profiles"])
        assert result.exit_code == 0
        assert "No credential profiles configured" in result.output

    def test_list_profiles_with_data(
        self,
        cli_runner: CliRunner,
        temp_credentials_path: Path,
        setup_test_profile: dict[str, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test listing profiles when profiles exist."""
        # Monkeypatch CredentialManager
        from complio.utils import crypto

        original_init = crypto.CredentialManager.__init__

        def patched_init(self, credentials_path=None):
            original_init(self, credentials_path=temp_credentials_path)

        monkeypatch.setattr(crypto.CredentialManager, "__init__", patched_init)

        result = cli_runner.invoke(cli, ["list-profiles"])
        assert result.exit_code == 0
        assert "test-profile" in result.output
        assert "Profiles" in result.output


# ============================================================================
# REMOVE PROFILE TESTS
# ============================================================================


class TestRemoveProfile:
    """Test remove-profile command."""

    def test_remove_profile_with_force(
        self,
        cli_runner: CliRunner,
        temp_credentials_path: Path,
        setup_test_profile: dict[str, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test removing profile with --force flag."""
        # Monkeypatch CredentialManager
        from complio.utils import crypto

        original_init = crypto.CredentialManager.__init__

        def patched_init(self, credentials_path=None):
            original_init(self, credentials_path=temp_credentials_path)

        monkeypatch.setattr(crypto.CredentialManager, "__init__", patched_init)

        result = cli_runner.invoke(cli, ["remove-profile", "test-profile", "--force"])
        assert result.exit_code == 0
        assert "removed successfully" in result.output

    def test_remove_profile_nonexistent(
        self,
        cli_runner: CliRunner,
        temp_credentials_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test removing non-existent profile."""
        # Monkeypatch CredentialManager
        from complio.utils import crypto

        original_init = crypto.CredentialManager.__init__

        def patched_init(self, credentials_path=None):
            original_init(self, credentials_path=temp_credentials_path)

        monkeypatch.setattr(crypto.CredentialManager, "__init__", patched_init)

        result = cli_runner.invoke(cli, ["remove-profile", "nonexistent", "--force"])
        assert result.exit_code == 1
        assert "not found" in result.output

    def test_remove_profile_without_force_cancelled(
        self,
        cli_runner: CliRunner,
        temp_credentials_path: Path,
        setup_test_profile: dict[str, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test removing profile without --force (user cancels)."""
        # Monkeypatch CredentialManager
        from complio.utils import crypto

        original_init = crypto.CredentialManager.__init__

        def patched_init(self, credentials_path=None):
            original_init(self, credentials_path=temp_credentials_path)

        monkeypatch.setattr(crypto.CredentialManager, "__init__", patched_init)

        # Simulate user entering 'n' (no)
        result = cli_runner.invoke(cli, ["remove-profile", "test-profile"], input="n\n")
        assert result.exit_code == 0
        assert "cancelled" in result.output.lower()

    def test_remove_profile_without_force_confirmed(
        self,
        cli_runner: CliRunner,
        temp_credentials_path: Path,
        setup_test_profile: dict[str, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test removing profile without --force (user confirms)."""
        # Monkeypatch CredentialManager
        from complio.utils import crypto

        original_init = crypto.CredentialManager.__init__

        def patched_init(self, credentials_path=None):
            original_init(self, credentials_path=temp_credentials_path)

        monkeypatch.setattr(crypto.CredentialManager, "__init__", patched_init)

        # Simulate user entering 'y' (yes)
        result = cli_runner.invoke(cli, ["remove-profile", "test-profile"], input="y\n")
        assert result.exit_code == 0
        assert "removed successfully" in result.output


# ============================================================================
# CONFIGURE TESTS (Basic)
# ============================================================================


class TestConfigure:
    """Test configure command."""

    def test_configure_help(self, cli_runner: CliRunner) -> None:
        """Test configure command displays help correctly."""
        result = cli_runner.invoke(cli, ["configure", "--help"])
        assert result.exit_code == 0
        assert "Configure AWS credentials" in result.output
        assert "AES-256 encryption" in result.output

    def test_configure_noninteractive(
        self,
        cli_runner: CliRunner,
        temp_credentials_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test configure command in non-interactive mode."""
        # Monkeypatch CredentialManager
        from complio.utils import crypto

        original_init = crypto.CredentialManager.__init__

        def patched_init(self, credentials_path=None):
            original_init(self, credentials_path=temp_credentials_path)

        monkeypatch.setattr(crypto.CredentialManager, "__init__", patched_init)

        result = cli_runner.invoke(
            cli,
            [
                "configure",
                "--profile",
                "test",
                "--access-key",
                "AKIAIOSFODNN7EXAMPLE",
                "--secret-key",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--password",
                "TestPassword123!",
            ],
        )
        # Print output for debugging if test fails
        if result.exit_code != 0:
            print(f"CLI Output:\n{result.output}")
            if result.exception:
                print(f"Exception: {result.exception}")
        assert result.exit_code == 0, f"CLI failed with output: {result.output}"
        assert "successfully" in result.output

    def test_configure_with_existing_profile_cancelled(
        self,
        cli_runner: CliRunner,
        temp_credentials_path: Path,
        setup_test_profile: dict[str, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Test configure command with existing profile (user cancels)."""
        # Monkeypatch CredentialManager
        from complio.utils import crypto

        original_init = crypto.CredentialManager.__init__

        def patched_init(self, credentials_path=None):
            original_init(self, credentials_path=temp_credentials_path)

        monkeypatch.setattr(crypto.CredentialManager, "__init__", patched_init)

        result = cli_runner.invoke(
            cli,
            [
                "configure",
                "--profile",
                "test-profile",
                "--access-key",
                "AKIAIOSFODNN7EXAMPLE",
                "--secret-key",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--password",
                "NewPassword123!",
            ],
            input="n\n",  # User says no to overwrite
        )
        assert result.exit_code == 0
        assert "cancelled" in result.output.lower()
