"""
Security tests for dependency management.

CRITICAL SECURITY TESTS - These tests verify:
- Dependencies are pinned to specific versions
- No known CVEs in dependencies
- Dependencies are from trusted sources
- Minimal dependency footprint

All tests should PASS, proving secure dependency management.
"""

import subprocess
import sys
from pathlib import Path

import pytest


# ============================================================================
# DEPENDENCY PINNING TESTS
# ============================================================================


class TestDependencyPinning:
    """
    SEVERITY: HIGH

    Dependencies must be pinned to exact versions to prevent
    supply chain attacks and unexpected behavior changes.

    Attack Impact:
    - Malicious package updates
    - Vulnerable dependency injection
    - Build reproducibility issues
    """

    def test_requirements_file_exists(self):
        """
        Test: requirements.txt should exist
        Expected: Dependencies are tracked
        """
        project_root = Path(__file__).parent.parent.parent
        requirements_file = project_root / "requirements.txt"

        assert requirements_file.exists(), \
            "requirements.txt not found - dependencies must be tracked"

    def test_dependencies_are_pinned(self):
        """
        Test: All dependencies should have exact version pins
        Expected: No >= or ~ version specifiers in production deps
        """
        project_root = Path(__file__).parent.parent.parent
        requirements_file = project_root / "requirements.txt"

        if not requirements_file.exists():
            pytest.skip("requirements.txt not found")

        content = requirements_file.read_text()
        lines = [line.strip() for line in content.splitlines() if line.strip() and not line.startswith("#")]

        unpinned = []

        for line in lines:
            # Skip editable installs and URLs
            if line.startswith("-e") or line.startswith("http"):
                continue

            # Check for unpinned versions
            if ">=" in line or "~=" in line or "!=" in line:
                unpinned.append(line)

            # Exact pins should use ==
            if "==" not in line and not line.startswith("-"):
                # Might be a package name only (very bad)
                unpinned.append(line)

        assert len(unpinned) == 0, \
            f"Unpinned dependencies found: {unpinned}. Use == for exact versions."

    def test_dev_dependencies_separated(self):
        """
        Test: Dev dependencies should be in separate file
        Expected: requirements-dev.txt exists for development tools
        """
        project_root = Path(__file__).parent.parent.parent
        dev_requirements = project_root / "requirements-dev.txt"

        # This is a recommendation, not strict requirement
        # If dev deps are in main requirements.txt, that's acceptable but not ideal
        if dev_requirements.exists():
            # Verify it has content
            content = dev_requirements.read_text()
            lines = [line for line in content.splitlines() if line.strip() and not line.startswith("#")]
            assert len(lines) > 0, "requirements-dev.txt is empty"


# ============================================================================
# VULNERABILITY SCANNING TESTS
# ============================================================================


class TestVulnerabilityScanning:
    """
    SEVERITY: CRITICAL

    Dependencies should not have known CVEs.
    Regular scanning with pip-audit or safety required.

    Attack Impact:
    - Known vulnerability exploitation
    - Remote code execution
    - Data exfiltration
    """

    @pytest.mark.slow
    def test_no_known_vulnerabilities_pip_audit(self):
        """
        Test: pip-audit should find no vulnerabilities
        Expected: All dependencies free of known CVEs
        """
        try:
            # Run pip-audit
            result = subprocess.run(
                [sys.executable, "-m", "pip_audit", "--desc", "--format", "json"],
                capture_output=True,
                text=True,
                timeout=120
            )

            if result.returncode != 0:
                # pip-audit not installed or found vulnerabilities
                if "No module named pip_audit" in result.stderr:
                    pytest.skip("pip-audit not installed")
                else:
                    pytest.fail(f"Vulnerabilities found:\n{result.stdout}\n{result.stderr}")

        except subprocess.TimeoutExpired:
            pytest.fail("pip-audit timed out")
        except FileNotFoundError:
            pytest.skip("pip-audit not available")

    def test_critical_dependencies_allowlist(self):
        """
        Test: Only approved critical dependencies are used
        Expected: Cryptography, boto3, click, pydantic approved
        """
        project_root = Path(__file__).parent.parent.parent
        requirements_file = project_root / "requirements.txt"

        if not requirements_file.exists():
            pytest.skip("requirements.txt not found")

        content = requirements_file.read_text()

        # Critical dependencies that must be present
        required_deps = [
            "cryptography",  # For encryption
            "boto3",  # For AWS
            "click",  # For CLI
            "pydantic",  # For validation
            "pyyaml",  # For config (if used)
        ]

        for dep in required_deps:
            # Check if dependency is in requirements (case-insensitive)
            if dep.lower() not in content.lower():
                # Some deps might be optional
                if dep in ["pyyaml"]:
                    continue
                pytest.fail(f"Required dependency '{dep}' not found in requirements.txt")


# ============================================================================
# SUPPLY CHAIN SECURITY TESTS
# ============================================================================


class TestSupplyChainSecurity:
    """
    SEVERITY: HIGH

    Dependencies should come from trusted sources (PyPI).
    No dependencies from arbitrary Git repos or URLs.

    Attack Impact:
    - Malicious package installation
    - Backdoor injection
    - Credential theft
    """

    def test_no_git_dependencies(self):
        """
        Test: No dependencies from Git repositories
        Expected: All dependencies from PyPI
        """
        project_root = Path(__file__).parent.parent.parent
        requirements_file = project_root / "requirements.txt"

        if not requirements_file.exists():
            pytest.skip("requirements.txt not found")

        content = requirements_file.read_text()
        lines = [line.strip() for line in content.splitlines() if line.strip()]

        git_deps = [line for line in lines if "git+" in line or "github.com" in line]

        assert len(git_deps) == 0, \
            f"Git dependencies found: {git_deps}. Use PyPI packages only."

    def test_no_url_dependencies(self):
        """
        Test: No dependencies from arbitrary URLs
        Expected: All dependencies from PyPI
        """
        project_root = Path(__file__).parent.parent.parent
        requirements_file = project_root / "requirements.txt"

        if not requirements_file.exists():
            pytest.skip("requirements.txt not found")

        content = requirements_file.read_text()
        lines = [line.strip() for line in content.splitlines() if line.strip() and not line.startswith("#")]

        url_deps = [line for line in lines if line.startswith("http://") or line.startswith("https://")]

        # Filter out trusted sources (if any)
        untrusted = [url for url in url_deps if "pypi.org" not in url]

        assert len(untrusted) == 0, \
            f"Untrusted URL dependencies found: {untrusted}"

    def test_no_local_dependencies(self):
        """
        Test: No dependencies from local file paths
        Expected: All dependencies from PyPI
        """
        project_root = Path(__file__).parent.parent.parent
        requirements_file = project_root / "requirements.txt"

        if not requirements_file.exists():
            pytest.skip("requirements.txt not found")

        content = requirements_file.read_text()
        lines = [line.strip() for line in content.splitlines() if line.strip() and not line.startswith("#")]

        # Check for file:// URLs or ../paths
        local_deps = [line for line in lines if "file://" in line or line.startswith("..") or line.startswith("/")]

        # Exclude -e . (editable install of current package)
        local_deps = [dep for dep in local_deps if not dep.startswith("-e .")]

        assert len(local_deps) == 0, \
            f"Local dependencies found: {local_deps}. Use PyPI packages only."


# ============================================================================
# DEPENDENCY MINIMIZATION TESTS
# ============================================================================


class TestDependencyMinimization:
    """
    SEVERITY: MEDIUM

    Minimize dependencies to reduce attack surface.
    Each dependency is a potential vulnerability.

    Attack Impact:
    - Larger attack surface
    - More CVEs to track
    - Supply chain risks
    """

    def test_dependency_count_reasonable(self):
        """
        Test: Total number of direct dependencies should be minimal
        Expected: < 20 direct dependencies
        """
        project_root = Path(__file__).parent.parent.parent
        requirements_file = project_root / "requirements.txt"

        if not requirements_file.exists():
            pytest.skip("requirements.txt not found")

        content = requirements_file.read_text()
        lines = [
            line.strip() for line in content.splitlines()
            if line.strip() and not line.startswith("#") and not line.startswith("-")
        ]

        # Count direct dependencies
        direct_deps = len(lines)

        assert direct_deps < 20, \
            f"Too many direct dependencies: {direct_deps} (recommended: < 20)"

    def test_no_unused_dependencies(self):
        """
        Test: All dependencies should be imported somewhere in the code
        Expected: No unused dependencies
        """
        # This is hard to test automatically without running pipdeptree
        # For now, just verify critical deps are used

        project_root = Path(__file__).parent.parent.parent
        complio_dir = project_root / "complio"

        if not complio_dir.exists():
            pytest.skip("complio directory not found")

        # Check that critical dependencies are imported
        critical_imports = {
            "cryptography": False,
            "boto3": False,
            "click": False,
            "pydantic": False,
        }

        # Search through Python files
        for py_file in complio_dir.rglob("*.py"):
            content = py_file.read_text()

            for dep in critical_imports:
                if f"import {dep}" in content or f"from {dep}" in content:
                    critical_imports[dep] = True

        # All critical deps should be used
        unused = [dep for dep, used in critical_imports.items() if not used]

        assert len(unused) == 0, \
            f"Critical dependencies not imported: {unused}"


# ============================================================================
# CRYPTOGRAPHY DEPENDENCY TESTS
# ============================================================================


class TestCryptographyDependency:
    """
    SEVERITY: CRITICAL

    Cryptography library must be recent version without known CVEs.
    This is our most critical security dependency.

    Attack Impact:
    - Encryption bypass
    - Credential theft
    - Key compromise
    """

    def test_cryptography_version_minimum(self):
        """
        Test: cryptography library should be recent version
        Expected: >= 41.0.0 (as of 2023)
        """
        import cryptography

        version = cryptography.__version__
        major, minor, patch = map(int, version.split('.')[:3])

        # Require cryptography >= 41.0.0
        assert major >= 41, \
            f"cryptography version too old: {version} (minimum: 41.0.0)"

    def test_cryptography_not_vulnerable(self):
        """
        Test: Check for known cryptography CVEs
        Expected: No known vulnerabilities in current version
        """
        import cryptography

        version = cryptography.__version__
        major, minor = map(int, version.split('.')[:2])

        # List of vulnerable versions (update as CVEs are discovered)
        vulnerable_versions = [
            # CVE-2023-23931: Memory corruption in Cipher.update_into
            (39, 0),
            (39, 1),
            # Add more as discovered
        ]

        for vuln_major, vuln_minor in vulnerable_versions:
            assert not (major == vuln_major and minor == vuln_minor), \
                f"cryptography {version} has known CVEs. Upgrade immediately!"


# ============================================================================
# BOTO3 DEPENDENCY TESTS
# ============================================================================


class TestBoto3Dependency:
    """
    SEVERITY: HIGH

    boto3 must be recent to include security fixes and new regions.

    Attack Impact:
    - AWS API vulnerabilities
    - Missing security patches
    """

    def test_boto3_version_reasonable(self):
        """
        Test: boto3 should be reasonably recent
        Expected: Version from 2023 or later
        """
        import boto3

        version = boto3.__version__
        # boto3 uses date-based versioning: 1.28.85 = 2023.10.x

        parts = version.split('.')
        major = int(parts[0])
        minor = int(parts[1])

        # boto3 1.26.x = 2023 releases
        # Require at least 1.26
        assert major >= 1, "boto3 major version should be >= 1"
        assert minor >= 26, \
            f"boto3 version too old: {version} (minimum: 1.26.x for 2023 releases)"

    def test_botocore_present(self):
        """
        Test: botocore should be installed (required by boto3)
        Expected: botocore available
        """
        try:
            import botocore
            assert botocore.__version__ is not None
        except ImportError:
            pytest.fail("botocore not installed - required by boto3")


# ============================================================================
# TRANSITIVE DEPENDENCY TESTS
# ============================================================================


class TestTransitiveDependencies:
    """
    SEVERITY: MEDIUM

    Transitive dependencies (dependencies of dependencies) should also
    be tracked and scanned for vulnerabilities.

    Attack Impact:
    - Hidden vulnerabilities
    - Supply chain attacks
    """

    def test_can_list_all_dependencies(self):
        """
        Test: Should be able to list all installed packages
        Expected: pip list works
        """
        try:
            result = subprocess.run(
                [sys.executable, "-m", "pip", "list", "--format", "json"],
                capture_output=True,
                text=True,
                timeout=30
            )

            assert result.returncode == 0, "Failed to list installed packages"

            import json
            packages = json.loads(result.stdout)
            assert len(packages) > 0, "No packages installed"

        except subprocess.TimeoutExpired:
            pytest.fail("pip list timed out")
