"""Unit tests for Day-0 Secret Scrubbing Engine and Git SHA / K8s preservation."""

import pytest
from tools.redactor import SecretRedactor, redact_text
from agent.config import Settings


@pytest.fixture
def redactor() -> SecretRedactor:
    """Fixture providing a fresh SecretRedactor instance."""
    return SecretRedactor()


class TestSecretRedaction:
    """Verify that credentials and sensitive secrets are properly scrubbed."""

    def test_aws_access_key_redaction(self, redactor: SecretRedactor) -> None:
        raw = "Error authenticating with AKIAIOSFODNN7EXAMPLE and ASIAEXAMPLEKEY123456"
        redacted, counts = redactor.redact(raw)

        assert "AKIAIOSFODNN7EXAMPLE" not in redacted
        assert "ASIAEXAMPLEKEY123456" not in redacted
        assert "[REDACTED_AWS_ACCESS_KEY]" in redacted
        assert counts.get("aws_access_key_id") == 2

    def test_aws_account_id_in_arn_redaction(self, redactor: SecretRedactor) -> None:
        raw = (
            "Role arn:aws:iam::123456789012:role/DevOpsRole assigned to "
            "cluster arn:aws:eks:us-east-1:987654321098:cluster/prod-eks"
        )
        redacted, counts = redactor.redact(raw)

        assert "123456789012" not in redacted
        assert "987654321098" not in redacted
        assert "arn:aws:iam::[REDACTED_AWS_ACCOUNT_ID]:role/DevOpsRole" in redacted
        assert "arn:aws:eks:us-east-1:[REDACTED_AWS_ACCOUNT_ID]:cluster/prod-eks" in redacted
        assert counts.get("aws_account_id_in_arn") == 2

    def test_aws_secret_key_redaction(self, redactor: SecretRedactor) -> None:
        raw = 'Exporting aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        redacted, counts = redactor.redact(raw)

        assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in redacted
        assert "[REDACTED_AWS_SECRET_KEY]" in redacted
        assert counts.get("aws_secret_access_key") == 1

    def test_database_connection_password_redaction(self, redactor: SecretRedactor) -> None:
        raw_postgres = "FATAL: connection to postgresql://dbuser:P@ssw0rd2024!@postgres.internal:5432/main failed"
        raw_mysql = "mysql://admin:My$ecr3tP@ss@mysql.internal:3306/db"
        raw_mongodb = "mongodb+srv://root:SuperSecretMongoDB123@cluster0.abc.mongodb.net/test"

        for uri in [raw_postgres, raw_mysql, raw_mongodb]:
            redacted, counts = redactor.redact(uri)
            assert "P@ssw0rd2024!" not in redacted
            assert "My$ecr3tP@ss" not in redacted
            assert "SuperSecretMongoDB123" not in redacted
            assert "[REDACTED_DB_PASSWORD]" in redacted
            assert counts.get("database_password") == 1

    def test_pem_private_key_redaction(self, redactor: SecretRedactor) -> None:
        pem_key = """
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Y1+abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGH
Ijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890
-----END RSA PRIVATE KEY-----
"""
        redacted, counts = redactor.redact(pem_key)

        assert "BEGIN RSA PRIVATE KEY" not in redacted
        assert "MIIEowIBAAKCAQEA0Y1+" not in redacted
        assert "[REDACTED_PRIVATE_KEY]" in redacted
        assert counts.get("private_key") == 1

    def test_github_token_redaction(self, redactor: SecretRedactor) -> None:
        raw = "Cloning with token ghp_111122223333444455556666777788889999"
        redacted, counts = redactor.redact(raw)

        assert "ghp_111122223333444455556666777788889999" not in redacted
        assert "[REDACTED_GITHUB_TOKEN]" in redacted
        assert counts.get("github_token") == 1

    def test_bearer_and_jwt_redaction(self, redactor: SecretRedactor) -> None:
        raw = (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkbWluIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        redacted, counts = redactor.redact(raw)

        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in redacted
        assert "[REDACTED_BEARER_TOKEN]" in redacted or "[REDACTED_JWT_TOKEN]" in redacted


class TestIdentifierPreservation:
    """CRITICAL: Ensure Git commit SHAs and Kubernetes resource names are NEVER corrupted."""

    def test_preserves_short_git_sha(self, redactor: SecretRedactor) -> None:
        raw = "Deploying revision sha-1f446ce to staging cluster"
        redacted, counts = redactor.redact(raw)

        assert "sha-1f446ce" in redacted
        assert counts == {}

    def test_preserves_full_40_char_git_commit_hash(self, redactor: SecretRedactor) -> None:
        full_commit = "commit e4d909c290d0fb1ca068ffaddf22cbd0adddefec (HEAD -> main)"
        redacted, counts = redactor.redact(full_commit)

        assert "e4d909c290d0fb1ca068ffaddf22cbd0adddefec" in redacted
        assert counts == {}

    def test_preserves_kubernetes_pod_names(self, redactor: SecretRedactor) -> None:
        k8s_log = (
            "Pod frontend-deployment-6f859d57b-x4k2l in namespace kube-system is CrashLoopBackOff. "
            "Restarted container ingress-nginx-controller-7f74f765bb-h29zl on coredns-558bd4d5db-q894m."
        )
        redacted, counts = redactor.redact(k8s_log)

        assert "frontend-deployment-6f859d57b-x4k2l" in redacted
        assert "kube-system" in redacted
        assert "ingress-nginx-controller-7f74f765bb-h29zl" in redacted
        assert "coredns-558bd4d5db-q894m" in redacted
        assert counts == {}

    def test_preserves_kubernetes_label_selectors_and_tags(self, redactor: SecretRedactor) -> None:
        k8s_yaml = (
            "app.kubernetes.io/name: frontend-service\n"
            "app.kubernetes.io/instance: staging-v1-sha-1f446ce\n"
            "image: 123456789012.dkr.ecr.us-east-1.amazonaws.com/app:v1.0.0-1f446ce"
        )
        redacted, counts = redactor.redact(k8s_yaml)

        assert "frontend-service" in redacted
        assert "staging-v1-sha-1f446ce" in redacted
        assert "v1.0.0-1f446ce" in redacted


class TestFailFastConfig:
    """Verify configuration validation and fail-fast behaviors."""

    def test_default_development_config_valid(self) -> None:
        settings = Settings(environment="development")
        assert settings.environment == "development"
        assert settings.enable_secret_redaction is True

    def test_fail_fast_in_production_without_api_key(self) -> None:
        with pytest.raises(ValueError, match="FAIL-FAST: OPENAI_API_KEY is required in production"):
            Settings(
                environment="production",
                llm_provider="openai",
                openai_api_key=None,
            )

    def test_fail_fast_in_production_when_redaction_disabled(self) -> None:
        with pytest.raises(ValueError, match="FAIL-FAST: enable_secret_redaction cannot be disabled in production"):
            Settings(
                environment="production",
                llm_provider="openai",
                openai_api_key="sk-proj-valid-fake-key",
                enable_secret_redaction=False,
            )
