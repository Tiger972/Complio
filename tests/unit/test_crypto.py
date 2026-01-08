"""
Unit tests for complio.utils.crypto module.

Tests cover:
1. Successful encryption and decryption
2. Multiple profile management
3. Input validation (credentials, password, profile names)
4. Error handling (wrong password, corrupted data, missing files)
5. File permission security
6. Edge cases (empty strings, special characters, long inputs)
7. Cryptographic properties (unique salts, deterministic decryption)
"""

import json
import os
from pathlib import Path
from typing import Generator

import pytest

from complio.utils.crypto import CredentialManager
from complio.utils.exceptions import (
    CredentialNotFoundError,
    CredentialStorageError,
    DecryptionError,
    InvalidCredentialsError,
)


# ============================================================================
# FIXTURES
# ============================================================================


@pytest.fixture
def temp_credentials_path(tmp_path: Path) -> Path:
    """Create temporary credentials file path for testing.

    Args:
        tmp_path: pytest's temporary directory fixture

    Returns:
        Path to temporary credentials file
    """
    return tmp_path / "test_credentials.enc"


@pytest.fixture
def credential_manager(temp_credentials_path: Path) -> CredentialManager:
    """Create CredentialManager with temporary file path.

    Args:
        temp_credentials_path: Temporary credentials file path

    Returns:
        CredentialManager instance for testing
    """
    return CredentialManager(credentials_path=temp_credentials_path)


@pytest.fixture
def sample_credentials() -> dict[str, str]:
    """Sample AWS credentials for testing.

    Returns:
        Dictionary with valid AWS credentials format
    """
    return {
        "access_key": "AKIAIOSFODNN7EXAMPLE",
        "secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    }


@pytest.fixture
def sample_password() -> str:
    """Sample password for encryption.

    Returns:
        Valid password string
    """
    return "TestPassword123!"


# ============================================================================
# SUCCESSFUL ENCRYPTION/DECRYPTION TESTS
# ============================================================================


class TestSuccessfulEncryptionDecryption:
    """Test successful encryption and decryption operations."""

    def test_encrypt_and_decrypt_credentials(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test basic encryption and decryption cycle.

        Verifies:
        - Credentials can be encrypted
        - Credentials can be decrypted with correct password
        - Decrypted credentials match original
        """
        # Encrypt credentials
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
            profile_name="default",
        )

        # Decrypt credentials
        decrypted = credential_manager.decrypt_credentials(
            password=sample_password,
            profile_name="default",
        )

        # Verify decrypted data matches original
        assert decrypted["access_key"] == sample_credentials["access_key"]
        assert decrypted["secret_key"] == sample_credentials["secret_key"]

    def test_encrypt_with_session_token(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test encryption with optional session token (temporary credentials).

        Verifies:
        - Session token is stored when provided
        - Session token is retrieved on decryption
        """
        session_token = "FwoGZXIvYXdzEBYaDH5J..."

        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
            profile_name="temporary",
            session_token=session_token,
        )

        decrypted = credential_manager.decrypt_credentials(
            password=sample_password,
            profile_name="temporary",
        )

        assert decrypted["session_token"] == session_token

    def test_multiple_profiles(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test managing multiple credential profiles.

        Verifies:
        - Multiple profiles can be stored
        - Each profile maintains separate credentials
        - Profiles don't interfere with each other
        """
        # Create multiple profiles
        profiles = {
            "dev": {
                "access_key": "AKIAIOSFODNN7DEV1234",
                "secret_key": "DevSecretKey1234567890abcdefghijklmnopqrst",
            },
            "staging": {
                "access_key": "AKIAIOSFODNN7STG5678",
                "secret_key": "StagingSecretKey1234567890abcdefghijklmno",
            },
            "prod": {
                "access_key": "AKIAIOSFODNN7PRD9012",
                "secret_key": "ProdSecretKey1234567890abcdefghijklmnopqr",
            },
        }

        # Encrypt each profile
        for profile_name, creds in profiles.items():
            credential_manager.encrypt_credentials(
                access_key=creds["access_key"],
                secret_key=creds["secret_key"],
                password=sample_password,
                profile_name=profile_name,
            )

        # Verify each profile can be decrypted independently
        for profile_name, expected_creds in profiles.items():
            decrypted = credential_manager.decrypt_credentials(
                password=sample_password,
                profile_name=profile_name,
            )
            assert decrypted["access_key"] == expected_creds["access_key"]
            assert decrypted["secret_key"] == expected_creds["secret_key"]

    def test_list_profiles(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test listing all available profiles.

        Verifies:
        - Empty list when no profiles exist
        - All profiles are listed after creation
        """
        # Initially no profiles
        assert credential_manager.list_profiles() == []

        # Add profiles
        profile_names = ["default", "production", "staging"]
        for profile in profile_names:
            credential_manager.encrypt_credentials(
                access_key=sample_credentials["access_key"],
                secret_key=sample_credentials["secret_key"],
                password=sample_password,
                profile_name=profile,
            )

        # Verify all profiles listed
        profiles = credential_manager.list_profiles()
        assert sorted(profiles) == sorted(profile_names)

    def test_delete_profile(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test deleting a credential profile.

        Verifies:
        - Profile can be deleted
        - Deleted profile is no longer accessible
        - Other profiles remain unaffected
        """
        # Create two profiles
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
            profile_name="keep",
        )
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
            profile_name="delete",
        )

        # Delete one profile
        credential_manager.delete_profile("delete")

        # Verify deleted profile is gone
        profiles = credential_manager.list_profiles()
        assert "delete" not in profiles
        assert "keep" in profiles

        # Verify deleted profile can't be decrypted
        with pytest.raises(CredentialNotFoundError):
            credential_manager.decrypt_credentials(
                password=sample_password,
                profile_name="delete",
            )

    def test_update_existing_profile(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test updating an existing profile with new credentials.

        Verifies:
        - Existing profile can be overwritten
        - New credentials replace old ones
        """
        # Initial credentials
        credential_manager.encrypt_credentials(
            access_key="AKIAIOSFODNN7OLD1234",
            secret_key="OldSecretKey1234567890abcdefghijklmnopqr",
            password=sample_password,
            profile_name="default",
        )

        # Update with new credentials
        credential_manager.encrypt_credentials(
            access_key="AKIAIOSFODNN7NEW5678",
            secret_key="NewSecretKey1234567890abcdefghijklmnopqr",
            password=sample_password,
            profile_name="default",
        )

        # Verify new credentials
        decrypted = credential_manager.decrypt_credentials(
            password=sample_password,
            profile_name="default",
        )
        assert decrypted["access_key"] == "AKIAIOSFODNN7NEW5678"


# ============================================================================
# INPUT VALIDATION TESTS
# ============================================================================


class TestInputValidation:
    """Test input validation for credentials, passwords, and profile names."""

    def test_empty_access_key(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test that empty access key is rejected."""
        with pytest.raises(InvalidCredentialsError) as exc_info:
            credential_manager.encrypt_credentials(
                access_key="",
                secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                password=sample_password,
            )
        assert "access key cannot be empty" in str(exc_info.value).lower()

    def test_empty_secret_key(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test that empty secret key is rejected."""
        with pytest.raises(InvalidCredentialsError) as exc_info:
            credential_manager.encrypt_credentials(
                access_key="AKIAIOSFODNN7EXAMPLE",
                secret_key="",
                password=sample_password,
            )
        assert "secret key cannot be empty" in str(exc_info.value).lower()

    def test_invalid_access_key_format(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test that access key with wrong prefix is rejected."""
        with pytest.raises(InvalidCredentialsError) as exc_info:
            credential_manager.encrypt_credentials(
                access_key="INVALID_PREFIX12345",
                secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                password=sample_password,
            )
        assert "must start with akia or asia" in str(exc_info.value).lower()

    def test_invalid_access_key_length(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test that access key with wrong length is rejected."""
        with pytest.raises(InvalidCredentialsError) as exc_info:
            credential_manager.encrypt_credentials(
                access_key="AKIA123",  # Too short
                secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                password=sample_password,
            )
        assert "invalid access key length" in str(exc_info.value).lower()

    def test_short_secret_key(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test that secret key shorter than 40 chars is rejected."""
        with pytest.raises(InvalidCredentialsError) as exc_info:
            credential_manager.encrypt_credentials(
                access_key="AKIAIOSFODNN7EXAMPLE",
                secret_key="short",  # Too short
                password=sample_password,
            )
        assert "secret key too short" in str(exc_info.value).lower()

    def test_empty_password(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
    ) -> None:
        """Test that empty password is rejected."""
        with pytest.raises(InvalidCredentialsError) as exc_info:
            credential_manager.encrypt_credentials(
                access_key=sample_credentials["access_key"],
                secret_key=sample_credentials["secret_key"],
                password="",
            )
        assert "password cannot be empty" in str(exc_info.value).lower()

    def test_short_password(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
    ) -> None:
        """Test that password shorter than minimum length is rejected."""
        with pytest.raises(InvalidCredentialsError) as exc_info:
            credential_manager.encrypt_credentials(
                access_key=sample_credentials["access_key"],
                secret_key=sample_credentials["secret_key"],
                password="short",  # Less than 8 characters
            )
        assert "password too short" in str(exc_info.value).lower()

    def test_empty_profile_name(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test that empty profile name is rejected."""
        with pytest.raises(InvalidCredentialsError) as exc_info:
            credential_manager.encrypt_credentials(
                access_key=sample_credentials["access_key"],
                secret_key=sample_credentials["secret_key"],
                password=sample_password,
                profile_name="",
            )
        assert "profile name cannot be empty" in str(exc_info.value).lower()

    def test_profile_name_path_traversal_prevention(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test that profile names with path traversal attempts are rejected.

        Verifies protection against:
        - Absolute paths (/)
        - Parent directory references (..)
        - Windows paths (\\)
        """
        malicious_names = [
            "../../../etc/passwd",
            "/etc/passwd",
            "..\\..\\windows\\system32",
            "profile/../../../secret",
        ]

        for name in malicious_names:
            with pytest.raises(InvalidCredentialsError) as exc_info:
                credential_manager.encrypt_credentials(
                    access_key=sample_credentials["access_key"],
                    secret_key=sample_credentials["secret_key"],
                    password=sample_password,
                    profile_name=name,
                )
            assert "cannot contain path separators" in str(exc_info.value).lower()

    def test_temporary_credentials_format(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test that temporary credentials (ASIA prefix) are accepted."""
        # Temporary credentials start with ASIA instead of AKIA
        credential_manager.encrypt_credentials(
            access_key="ASIAIOSFODNN7EXAMPLE",  # ASIA prefix
            secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            password=sample_password,
            profile_name="temp",
        )

        decrypted = credential_manager.decrypt_credentials(
            password=sample_password,
            profile_name="temp",
        )
        assert decrypted["access_key"] == "ASIAIOSFODNN7EXAMPLE"


# ============================================================================
# ERROR HANDLING TESTS
# ============================================================================


class TestErrorHandling:
    """Test error handling for various failure scenarios."""

    def test_decrypt_with_wrong_password(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test that decryption fails with wrong password.

        Verifies:
        - DecryptionError is raised
        - Error message doesn't leak credential data
        """
        # Encrypt with correct password
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
        )

        # Try to decrypt with wrong password
        with pytest.raises(DecryptionError) as exc_info:
            credential_manager.decrypt_credentials(
                password="WrongPassword123!",
                profile_name="default",
            )

        # Verify error message doesn't contain credentials
        error_message = str(exc_info.value).lower()
        assert "invalid password" in error_message or "decryption failed" in error_message
        assert sample_credentials["access_key"] not in str(exc_info.value)
        assert sample_credentials["secret_key"] not in str(exc_info.value)

    def test_decrypt_nonexistent_profile(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test decrypting a profile that doesn't exist."""
        with pytest.raises(CredentialNotFoundError) as exc_info:
            credential_manager.decrypt_credentials(
                password=sample_password,
                profile_name="nonexistent",
            )
        assert "not found" in str(exc_info.value).lower()

    def test_decrypt_before_any_encryption(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test decrypting when no credentials file exists."""
        with pytest.raises(CredentialNotFoundError) as exc_info:
            credential_manager.decrypt_credentials(
                password=sample_password,
                profile_name="default",
            )
        assert "not found" in str(exc_info.value).lower()

    def test_delete_nonexistent_profile(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test deleting a profile that doesn't exist."""
        # Create one profile first
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
            profile_name="exists",
        )

        # Try to delete non-existent profile
        with pytest.raises(CredentialNotFoundError) as exc_info:
            credential_manager.delete_profile("doesnt_exist")
        assert "not found" in str(exc_info.value).lower()

    def test_corrupted_credentials_file(
        self,
        credential_manager: CredentialManager,
        temp_credentials_path: Path,
    ) -> None:
        """Test handling of corrupted credentials file.

        Verifies:
        - Graceful handling of invalid JSON
        - Appropriate error message
        """
        # Create directory
        temp_credentials_path.parent.mkdir(parents=True, exist_ok=True)

        # Write corrupted JSON
        with open(temp_credentials_path, "w") as f:
            f.write("{ invalid json }")

        # Try to load credentials
        with pytest.raises(CredentialStorageError) as exc_info:
            credential_manager.list_profiles()
        assert "corrupted" in str(exc_info.value).lower()

    def test_corrupted_encrypted_data(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
        temp_credentials_path: Path,
    ) -> None:
        """Test handling of tampered encrypted data.

        Verifies:
        - Fernet's HMAC catches tampering
        - Decryption fails with appropriate error
        """
        # Encrypt credentials normally
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
        )

        # Manually corrupt the encrypted data
        with open(temp_credentials_path, "r") as f:
            data = json.load(f)

        # Flip some bits in encrypted data (simulate tampering)
        encrypted = data["default"]["encrypted_data"]
        corrupted = encrypted[:50] + "X" * 10 + encrypted[60:]
        data["default"]["encrypted_data"] = corrupted

        with open(temp_credentials_path, "w") as f:
            json.dump(data, f)

        # Try to decrypt - should fail due to HMAC mismatch
        with pytest.raises(DecryptionError):
            credential_manager.decrypt_credentials(
                password=sample_password,
                profile_name="default",
            )


# ============================================================================
# SECURITY TESTS
# ============================================================================


class TestSecurityFeatures:
    """Test security-specific features."""

    def test_file_permissions_are_secure(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
        temp_credentials_path: Path,
    ) -> None:
        """Test that credentials file has secure permissions (600).

        Verifies:
        - File is readable only by owner
        - File is not readable by group or others
        """
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
        )

        # Check file permissions
        file_stat = os.stat(temp_credentials_path)
        file_mode = file_stat.st_mode & 0o777  # Get permission bits

        # Should be 600 (rw-------)
        assert file_mode == 0o600, f"File permissions are {oct(file_mode)}, expected 0o600"

    def test_directory_permissions_are_secure(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
        temp_credentials_path: Path,
    ) -> None:
        """Test that credentials directory has secure permissions (700).

        Verifies:
        - Directory is accessible only by owner
        """
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
        )

        # Check directory permissions
        dir_stat = os.stat(temp_credentials_path.parent)
        dir_mode = dir_stat.st_mode & 0o777

        # Should be 700 (rwx------)
        assert dir_mode == 0o700, f"Directory permissions are {oct(dir_mode)}, expected 0o700"

    def test_unique_salts_for_each_profile(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
        temp_credentials_path: Path,
    ) -> None:
        """Test that each profile uses a unique salt.

        Verifies:
        - Different profiles have different salts
        - Re-encrypting same profile generates new salt
        """
        # Encrypt first profile
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
            profile_name="profile1",
        )

        # Encrypt second profile
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
            profile_name="profile2",
        )

        # Load file and check salts
        with open(temp_credentials_path, "r") as f:
            data = json.load(f)

        salt1 = data["profile1"]["salt"]
        salt2 = data["profile2"]["salt"]

        # Salts must be different (cryptographically random)
        assert salt1 != salt2, "Profiles should have unique salts"

    def test_same_password_different_encryption(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
        temp_credentials_path: Path,
    ) -> None:
        """Test that encrypting same data twice produces different ciphertext.

        Verifies:
        - Encryption is non-deterministic (due to random salt)
        - Prevents pattern analysis attacks
        """
        # Encrypt first time
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
            profile_name="test",
        )

        with open(temp_credentials_path, "r") as f:
            data1 = json.load(f)
        encrypted1 = data1["test"]["encrypted_data"]

        # Re-encrypt same credentials (overwrites)
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
            profile_name="test",
        )

        with open(temp_credentials_path, "r") as f:
            data2 = json.load(f)
        encrypted2 = data2["test"]["encrypted_data"]

        # Encrypted data should be different (different salt)
        assert encrypted1 != encrypted2, "Encryption should be non-deterministic"

    def test_decryption_is_deterministic(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test that decryption always returns same plaintext.

        Verifies:
        - Decryption is deterministic
        - Multiple decryptions produce identical results
        """
        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=sample_password,
        )

        # Decrypt multiple times
        decrypted1 = credential_manager.decrypt_credentials(
            password=sample_password,
            profile_name="default",
        )
        decrypted2 = credential_manager.decrypt_credentials(
            password=sample_password,
            profile_name="default",
        )
        decrypted3 = credential_manager.decrypt_credentials(
            password=sample_password,
            profile_name="default",
        )

        # All decryptions should be identical
        assert decrypted1 == decrypted2 == decrypted3


# ============================================================================
# EDGE CASES TESTS
# ============================================================================


class TestEdgeCases:
    """Test edge cases and boundary conditions."""

    def test_very_long_credentials(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test encryption of unusually long credentials.

        Verifies system handles credentials beyond normal AWS limits.
        """
        long_access_key = "AKIA" + "X" * 16  # Still 20 chars but all X's
        long_secret_key = "Y" * 100  # Much longer than typical 40 chars

        credential_manager.encrypt_credentials(
            access_key=long_access_key,
            secret_key=long_secret_key,
            password=sample_password,
        )

        decrypted = credential_manager.decrypt_credentials(
            password=sample_password,
            profile_name="default",
        )

        assert decrypted["access_key"] == long_access_key
        assert decrypted["secret_key"] == long_secret_key

    def test_special_characters_in_credentials(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test credentials with special characters.

        AWS secret keys can contain special characters like +, /, =
        """
        special_secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCY=EXAMPLEKEY"

        credential_manager.encrypt_credentials(
            access_key="AKIAIOSFODNN7EXAMPLE",
            secret_key=special_secret,
            password=sample_password,
        )

        decrypted = credential_manager.decrypt_credentials(
            password=sample_password,
            profile_name="default",
        )

        assert decrypted["secret_key"] == special_secret

    def test_unicode_in_password(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
    ) -> None:
        """Test password with unicode characters.

        Verifies UTF-8 encoding handles international characters.
        """
        unicode_password = "パスワード123!🔐"  # Japanese + emoji

        credential_manager.encrypt_credentials(
            access_key=sample_credentials["access_key"],
            secret_key=sample_credentials["secret_key"],
            password=unicode_password,
        )

        decrypted = credential_manager.decrypt_credentials(
            password=unicode_password,
            profile_name="default",
        )

        assert decrypted["access_key"] == sample_credentials["access_key"]

    def test_profile_name_with_special_characters(
        self,
        credential_manager: CredentialManager,
        sample_credentials: dict[str, str],
        sample_password: str,
    ) -> None:
        """Test profile names with various special characters.

        Verifies:
        - Hyphens, underscores, dots are allowed
        - Path separators are blocked
        """
        valid_names = [
            "my-profile",
            "my_profile",
            "my.profile",
            "profile123",
            "UPPERCASE",
            "MixedCase",
        ]

        for name in valid_names:
            credential_manager.encrypt_credentials(
                access_key=sample_credentials["access_key"],
                secret_key=sample_credentials["secret_key"],
                password=sample_password,
                profile_name=name,
            )

        profiles = credential_manager.list_profiles()
        for name in valid_names:
            assert name in profiles

    def test_whitespace_trimming(
        self,
        credential_manager: CredentialManager,
        sample_password: str,
    ) -> None:
        """Test that whitespace-only inputs are rejected.

        Verifies validation catches whitespace-only strings.
        """
        # Whitespace-only access key
        with pytest.raises(InvalidCredentialsError):
            credential_manager.encrypt_credentials(
                access_key="   ",  # Only spaces
                secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                password=sample_password,
            )

        # Whitespace-only password
        with pytest.raises(InvalidCredentialsError):
            credential_manager.encrypt_credentials(
                access_key="AKIAIOSFODNN7EXAMPLE",
                secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                password="        ",  # Only spaces
            )
