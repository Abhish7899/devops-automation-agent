"""Unit tests for Day-0 Secret Scrubbing Engine and Git SHA / K8s preservation."""

import unittest
from tools.redactor import SecretRedactor, redact_text
from agent.config import Settings


class TestSecretRedaction(unittest.TestCase):
    """Verify that credentials and sensitive secrets are properly scrubbed."""

    def setUp(self) -> None:
        self.redactor = SecretRedactor()

    def test_aws_access_key_redaction(self, redactor=None) -> None:
        r = redactor or self.redactor
        raw = "Error authenticating with AKIAIOSFODNN7EXAMPLE and ASIAEXAMPLEKEY123456"
        redacted, counts = r.redact(raw)

        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", redacted)
        self.assertNotIn("ASIAEXAMPLEKEY123456", redacted)
        self.assertIn("[REDACTED_AWS_ACCESS_KEY]", redacted)
        self.assertEqual(counts.get("aws_access_key_id"), 2)

    def test_aws_account_id_in_arn_redaction(self, redactor=None) -> None:
        r = redactor or self.redactor
        raw = (
            "Role arn:aws:iam::123456789012:role/DevOpsRole assigned to "
            "cluster arn:aws:eks:us-east-1:987654321098:cluster/prod-eks"
        )
        redacted, counts = r.redact(raw)

        self.assertNotIn("123456789012", redacted)
        self.assertNotIn("987654321098", redacted)
        self.assertIn("arn:aws:iam::[REDACTED_AWS_ACCOUNT_ID]:role/DevOpsRole", redacted)
        self.assertIn("arn:aws:eks:us-east-1:[REDACTED_AWS_ACCOUNT_ID]:cluster/prod-eks", redacted)
        self.assertEqual(counts.get("aws_account_id_in_arn"), 2)

    def test_aws_secret_key_redaction(self, redactor=None) -> None:
        r = redactor or self.redactor
        raw = 'Exporting aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        redacted, counts = r.redact(raw)

        self.assertNotIn("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", redacted)
        self.assertIn("[REDACTED_AWS_SECRET_KEY]", redacted)
        self.assertEqual(counts.get("aws_secret_access_key"), 1)

    def test_database_connection_password_redaction(self, redactor=None) -> None:
        r = redactor or self.redactor
        raw_postgres = "FATAL: connection to postgresql://dbuser:P@ssw0rd2024!@postgres.internal:5432/main failed"
        raw_mysql = "mysql://admin:My$ecr3tP@ss@mysql.internal:3306/db"
        raw_mongodb = "mongodb+srv://root:SuperSecretMongoDB123@cluster0.abc.mongodb.net/test"

        for uri in [raw_postgres, raw_mysql, raw_mongodb]:
            redacted, counts = r.redact(uri)
            self.assertNotIn("P@ssw0rd2024!", redacted)
            self.assertNotIn("My$ecr3tP@ss", redacted)
            self.assertNotIn("SuperSecretMongoDB123", redacted)
            self.assertIn("[REDACTED_DB_PASSWORD]", redacted)
            self.assertEqual(counts.get("database_password"), 1)

    def test_pem_private_key_redaction(self, redactor=None) -> None:
        r = redactor or self.redactor
        pem_key = """
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Y1+abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGH
Ijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890
-----END RSA PRIVATE KEY-----
"""
        redacted, counts = r.redact(pem_key)

        self.assertNotIn("BEGIN RSA PRIVATE KEY", redacted)
        self.assertNotIn("MIIEowIBAAKCAQEA0Y1+", redacted)
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted)
        self.assertEqual(counts.get("private_key"), 1)

    def test_github_token_redaction(self, redactor=None) -> None:
        r = redactor or self.redactor
        raw = "Cloning with token ghp_111122223333444455556666777788889999"
        redacted, counts = r.redact(raw)

        self.assertNotIn("ghp_111122223333444455556666777788889999", redacted)
        self.assertIn("[REDACTED_GITHUB_TOKEN]", redacted)
        self.assertEqual(counts.get("github_token"), 1)

    def test_bearer_and_jwt_redaction(self, redactor=None) -> None:
        r = redactor or self.redactor
        raw = (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkbWluIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        redacted, counts = r.redact(raw)

        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", redacted)
        self.assertTrue("[REDACTED_BEARER_TOKEN]" in redacted or "[REDACTED_JWT_TOKEN]" in redacted)


class TestIdentifierPreservation(unittest.TestCase):
    """CRITICAL: Ensure Git commit SHAs and Kubernetes resource names are NEVER corrupted."""

    def setUp(self) -> None:
        self.redactor = SecretRedactor()

    def test_preserves_short_git_sha(self, redactor=None) -> None:
        r = redactor or self.redactor
        raw = "Deploying revision sha-1f446ce to staging cluster"
        redacted, counts = r.redact(raw)

        self.assertIn("sha-1f446ce", redacted)
        self.assertEqual(counts, {})

    def test_preserves_full_40_char_git_commit_hash(self, redactor=None) -> None:
        r = redactor or self.redactor
        full_commit = "commit e4d909c290d0fb1ca068ffaddf22cbd0adddefec (HEAD -> main)"
        redacted, counts = r.redact(full_commit)

        self.assertIn("e4d909c290d0fb1ca068ffaddf22cbd0adddefec", redacted)
        self.assertEqual(counts, {})

    def test_preserves_kubernetes_pod_names(self, redactor=None) -> None:
        r = redactor or self.redactor
        k8s_log = (
            "Pod frontend-deployment-6f859d57b-x4k2l in namespace kube-system is CrashLoopBackOff. "
            "Restarted container ingress-nginx-controller-7f74f765bb-h29zl on coredns-558bd4d5db-q894m."
        )
        redacted, counts = r.redact(k8s_log)

        self.assertIn("frontend-deployment-6f859d57b-x4k2l", redacted)
        self.assertIn("kube-system", redacted)
        self.assertIn("ingress-nginx-controller-7f74f765bb-h29zl", redacted)
        self.assertIn("coredns-558bd4d5db-q894m", redacted)
        self.assertEqual(counts, {})

    def test_preserves_kubernetes_label_selectors_and_tags(self, redactor=None) -> None:
        r = redactor or self.redactor
        k8s_yaml = (
            "app.kubernetes.io/name: frontend-service\n"
            "app.kubernetes.io/instance: staging-v1-sha-1f446ce\n"
            "image: 123456789012.dkr.ecr.us-east-1.amazonaws.com/app:v1.0.0-1f446ce"
        )
        redacted, counts = r.redact(k8s_yaml)

        self.assertIn("frontend-service", redacted)
        self.assertIn("staging-v1-sha-1f446ce", redacted)
        self.assertIn("v1.0.0-1f446ce", redacted)


class TestFailFastConfig(unittest.TestCase):
    """Verify configuration validation and fail-fast behaviors."""

    def test_default_development_config_valid(self) -> None:
        settings = Settings(environment="development")
        self.assertEqual(settings.environment, "development")
        self.assertTrue(settings.enable_secret_redaction)

    def test_fail_fast_in_production_without_api_key(self) -> None:
        with self.assertRaises(ValueError):
            Settings(
                environment="production",
                llm_provider="openai",
                openai_api_key=None,
            )

    def test_fail_fast_in_production_when_redaction_disabled(self) -> None:
        with self.assertRaises(ValueError):
            Settings(
                environment="production",
                llm_provider="openai",
                openai_api_key="sk-proj-valid-fake-key",
                enable_secret_redaction=False,
            )


if __name__ == "__main__":
    unittest.main()
