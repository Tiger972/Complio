"""
Integration tests for S3 encryption compliance test.

Uses moto to mock AWS S3 service for testing without real AWS credentials.
"""

import pytest
from moto import mock_aws

from complio.connectors.aws.client import AWSConnector
from complio.tests_library.base import Severity, TestStatus
from complio.tests_library.infrastructure.s3_encryption import S3EncryptionTest, run_s3_encryption_test
from complio.utils.crypto import CredentialManager


# ============================================================================
# FIXTURES
# ============================================================================


@pytest.fixture
def aws_credentials(monkeypatch):
    """Mock AWS credentials for testing."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


@pytest.fixture
def mock_connector(aws_credentials):
    """Create a mock AWS connector for testing.

    Note: Uses environment variables instead of encrypted credentials
    for testing purposes.
    """
    import boto3
    from boto3.session import Session

    # Create a mock connector without credential decryption
    connector = AWSConnector.__new__(AWSConnector)
    connector.profile_name = "test"
    connector.region = "us-east-1"
    connector.password = None
    connector._clients = {}
    connector._account_id = None
    connector._user_arn = None

    # Create boto3 session with mock credentials
    connector.session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1"
    )
    connector.connected = True

    return connector


# ============================================================================
# S3 ENCRYPTION TEST - NO BUCKETS
# ============================================================================


@mock_aws
def test_s3_encryption_no_buckets(mock_connector):
    """Test S3 encryption check with no buckets."""
    test = S3EncryptionTest(mock_connector)
    result = test.execute()

    assert result.status == TestStatus.PASSED
    assert result.passed is True
    assert result.score == 100.0
    assert result.resources_scanned == 0
    assert len(result.findings) == 0
    assert "No S3 buckets found" in result.metadata.get("message", "")


# ============================================================================
# S3 ENCRYPTION TEST - ALL ENCRYPTED
# ============================================================================


@mock_aws
def test_s3_encryption_all_encrypted(mock_connector):
    """Test S3 encryption check with all buckets encrypted."""
    # Create S3 client
    s3 = mock_connector.session.client("s3", region_name="us-east-1")

    # Create encrypted buckets
    for i in range(3):
        bucket_name = f"encrypted-bucket-{i}"
        s3.create_bucket(Bucket=bucket_name)

        # Enable encryption
        s3.put_bucket_encryption(
            Bucket=bucket_name,
            ServerSideEncryptionConfiguration={
                "Rules": [{
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "AES256"
                    }
                }]
            }
        )

    # Run test
    test = S3EncryptionTest(mock_connector)
    result = test.execute()

    assert result.status == TestStatus.PASSED
    assert result.passed is True
    assert result.score == 100.0
    assert result.resources_scanned == 3
    assert len(result.findings) == 0
    assert len(result.evidence) == 3

    # Check metadata
    assert result.metadata["total_buckets"] == 3
    assert result.metadata["encrypted_buckets"] == 3
    assert result.metadata["non_encrypted_buckets"] == 0


# ============================================================================
# S3 ENCRYPTION TEST - NONE ENCRYPTED
# ============================================================================


@mock_aws
def test_s3_encryption_none_encrypted(mock_connector):
    """Test S3 encryption check with no buckets encrypted."""
    # Create S3 client
    s3 = mock_connector.session.client("s3", region_name="us-east-1")

    # Create non-encrypted buckets
    for i in range(3):
        bucket_name = f"unencrypted-bucket-{i}"
        s3.create_bucket(Bucket=bucket_name)
        # No encryption configuration

    # Run test
    test = S3EncryptionTest(mock_connector)
    result = test.execute()

    assert result.status == TestStatus.FAILED
    assert result.passed is False
    assert result.score == 0.0
    assert result.resources_scanned == 3
    assert len(result.findings) == 3  # One finding per bucket
    assert len(result.evidence) == 3

    # Check findings
    for finding in result.findings:
        assert finding.severity == Severity.HIGH
        assert "encryption not enabled" in finding.title.lower()
        assert "unencrypted-bucket" in finding.resource_id
        assert finding.evidence is not None

    # Check metadata
    assert result.metadata["total_buckets"] == 3
    assert result.metadata["encrypted_buckets"] == 0
    assert result.metadata["non_encrypted_buckets"] == 3


# ============================================================================
# S3 ENCRYPTION TEST - MIXED
# ============================================================================


@mock_aws
def test_s3_encryption_mixed(mock_connector):
    """Test S3 encryption check with mix of encrypted and non-encrypted buckets."""
    # Create S3 client
    s3 = mock_connector.session.client("s3", region_name="us-east-1")

    # Create 2 encrypted buckets
    for i in range(2):
        bucket_name = f"encrypted-bucket-{i}"
        s3.create_bucket(Bucket=bucket_name)
        s3.put_bucket_encryption(
            Bucket=bucket_name,
            ServerSideEncryptionConfiguration={
                "Rules": [{
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "AES256"
                    }
                }]
            }
        )

    # Create 3 non-encrypted buckets
    for i in range(3):
        bucket_name = f"unencrypted-bucket-{i}"
        s3.create_bucket(Bucket=bucket_name)

    # Run test
    test = S3EncryptionTest(mock_connector)
    result = test.execute()

    assert result.status == TestStatus.FAILED
    assert result.passed is False
    assert result.score == 40.0  # 2 out of 5 = 40%
    assert result.resources_scanned == 5
    assert len(result.findings) == 3  # Findings for non-encrypted buckets
    assert len(result.evidence) == 5  # Evidence for all buckets

    # Check metadata
    assert result.metadata["total_buckets"] == 5
    assert result.metadata["encrypted_buckets"] == 2
    assert result.metadata["non_encrypted_buckets"] == 3


# ============================================================================
# S3 ENCRYPTION TEST - KMS ENCRYPTION
# ============================================================================


@mock_aws
def test_s3_encryption_kms(mock_connector):
    """Test S3 encryption check with KMS encryption."""
    # Create S3 client
    s3 = mock_connector.session.client("s3", region_name="us-east-1")

    # Create bucket with KMS encryption
    bucket_name = "kms-encrypted-bucket"
    s3.create_bucket(Bucket=bucket_name)

    s3.put_bucket_encryption(
        Bucket=bucket_name,
        ServerSideEncryptionConfiguration={
            "Rules": [{
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
                }
            }]
        }
    )

    # Run test
    test = S3EncryptionTest(mock_connector)
    result = test.execute()

    assert result.status == TestStatus.PASSED
    assert result.passed is True
    assert result.score == 100.0
    assert len(result.findings) == 0

    # Check evidence contains KMS key ID
    assert len(result.evidence) == 1
    evidence_data = result.evidence[0].data
    assert evidence_data["encryption"]["enabled"] is True
    assert evidence_data["encryption"]["algorithm"] == "aws:kms"
    assert "kms_key_id" in evidence_data["encryption"]


# ============================================================================
# S3 ENCRYPTION TEST - EVIDENCE VERIFICATION
# ============================================================================


@mock_aws
def test_s3_encryption_evidence_signatures(mock_connector):
    """Test that evidence has valid signatures."""
    # Create S3 client
    s3 = mock_connector.session.client("s3", region_name="us-east-1")

    # Create a bucket
    s3.create_bucket(Bucket="test-bucket")

    # Run test
    test = S3EncryptionTest(mock_connector)
    result = test.execute()

    # Check evidence
    assert len(result.evidence) == 1
    evidence = result.evidence[0]

    # Verify signature
    assert evidence.signature is not None
    assert len(evidence.signature) == 64  # SHA-256 hex digest
    assert evidence.verify_signature() is True

    # Tamper with evidence and verify signature fails
    evidence.data["tampered"] = True
    assert evidence.verify_signature() is False


# ============================================================================
# S3 ENCRYPTION TEST - RUN FUNCTION
# ============================================================================


@mock_aws
def test_run_s3_encryption_test(mock_connector):
    """Test the convenience run function."""
    # Create S3 client
    s3 = mock_connector.session.client("s3", region_name="us-east-1")

    # Create buckets
    s3.create_bucket(Bucket="bucket-1")
    s3.create_bucket(Bucket="bucket-2")

    # Run test using convenience function
    result = run_s3_encryption_test(mock_connector)

    assert result is not None
    assert result.test_id == "s3_encryption"
    assert result.resources_scanned == 2
    assert result.duration_seconds is not None  # Test was completed


# ============================================================================
# S3 ENCRYPTION TEST - ERROR HANDLING
# ============================================================================


@mock_aws
def test_s3_encryption_test_completion(mock_connector):
    """Test that test properly completes with timing."""
    # Create S3 client
    s3 = mock_connector.session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="test-bucket")

    # Run test
    test = S3EncryptionTest(mock_connector)
    result = test.run()  # Using run() which calls complete()

    # Check completion
    assert result.start_time is not None
    assert result.end_time is not None
    assert result.duration_seconds is not None
    assert result.duration_seconds > 0
