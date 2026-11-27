"""Day-0 Secret Scrubbing Middleware.

High-throughput, regex-based sanitization engine that scrubs AWS credentials,
database connection URIs, PEM certificates/private keys, and AWS Account IDs in ARNs
BEFORE any log, telemetry, or code content is passed to LLM reasoning loops.

Guarantees:
- Preserves Git commit SHAs (e.g. `sha-1f446ce`, 40-char commit hashes).
- Preserves Kubernetes resource names (e.g. `frontend-deployment-6f859d57b-x4k2l`, `kube-system`).
"""

import re
from typing import Dict, List, Pattern, Tuple


class SecretRedactor:
    """Deterministic regex scrubbing engine for sensitive infrastructure credentials."""

    def __init__(self) -> None:
        # Precompile regex patterns for maximum execution speed
        self._init_patterns()

    def _init_patterns(self) -> None:
        # 1. Private Keys / Certificates (PEM blocks)
        self.re_pem_key: Pattern[str] = re.compile(
            r"-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9_-]+ )?PRIVATE KEY-----",
            re.MULTILINE,
        )

        # 2. AWS Access Key IDs (AKIA, ASIA, ABIA, ACCA followed by 16 alphanumeric characters)
        self.re_aws_access_key: Pattern[str] = re.compile(
            r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"
        )

        # 3. AWS Account ID inside ARNs
        # Matches: arn:partition:service:region:account-id:resource
        # Replaces 12-digit account ID with [REDACTED_AWS_ACCOUNT_ID]
        self.re_arn_account: Pattern[str] = re.compile(
            r"(arn:(?:aws|aws-cn|aws-us-gov):[a-z0-9\-]*:[a-z0-9\-]*:)(\d{12})(:[^\s,;'\"]*)"
        )

        # 4. Database Connection Strings with Embedded Passwords
        # Matches standard database URIs: scheme://user:password@host[:port]/db
        # Handles special characters like '@' in passwords while maintaining host boundary.
        self.re_db_uri: Pattern[str] = re.compile(
            r"((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^\s:/?#]+:)([^\s/?#]*)(@[a-zA-Z0-9\.\-_]+(?::\d+)?(?:[/?#\s]|$))",
            re.IGNORECASE,
        )

        # 5. GitHub Personal Access Tokens (classic and fine-grained)
        self.re_github_token: Pattern[str] = re.compile(
            r"\b(?:ghp_[a-zA-Z0-9]{36}|gho_[a-zA-Z0-9]{36}|ghu_[a-zA-Z0-9]{36}|ghs_[a-zA-Z0-9]{36}|ghr_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82})\b"
        )

        # 6. JSON Web Tokens (JWT)
        self.re_jwt: Pattern[str] = re.compile(
            r"\beyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b"
        )

        # 7. Authorization Bearer Headers
        self.re_bearer_token: Pattern[str] = re.compile(
            r"(?i)\b(bearer\s+)([a-zA-Z0-9_\-\.=]{16,})\b"
        )

        # 8. AWS Secret Access Key (contextual key-value match)
        # Avoids matching standalone 40-char hex Git commits by requiring explicit contextual prefix
        self.re_aws_secret_key: Pattern[str] = re.compile(
            r"(?i)\b((?:aws_secret_access_key|aws_secret_key|secret_access_key)[\s:=]+['\"]?)([A-Za-z0-9/+=]{40})(['\"]?)",
        )

        # 9. Generic Password / Secret Key in environment or config key-value assignments
        # Context-bound to ensure Kubernetes names/labels like `app=frontend-svc` or `sha-1f446ce` are untouched.
        self.re_key_value_secret: Pattern[str] = re.compile(
            r"(?i)\b((?:password|passwd|db_password|db_pass|api_secret|client_secret)[\s:=]+['\"]?)([^\s'\",;\(\)\[\]\{\}]+)(['\"]?)",
        )

        # 10. Slack and Generic API tokens with distinct prefixes
        self.re_slack_token: Pattern[str] = re.compile(
            r"\bxox[baprs]-[0-9a-zA-Z]{10,48}\b"
        )

    def redact(self, text: str) -> Tuple[str, Dict[str, int]]:
        """Scrub sensitive credentials from the input text while preserving infrastructure identifiers.

        Args:
            text: Raw input string containing logs, code, or command outputs.

        Returns:
            Tuple of (redacted_text, counts_dict) where counts_dict maps category to number of scrubbed items.
        """
        if not text:
            return "", {}

        counts: Dict[str, int] = {}
        redacted = text

        # 1. Scrub PEM Private Keys
        pem_matches = len(self.re_pem_key.findall(redacted))
        if pem_matches > 0:
            counts["private_key"] = pem_matches
            redacted = self.re_pem_key.sub("[REDACTED_PRIVATE_KEY]", redacted)

        # 2. Scrub AWS Account IDs in ARNs
        def _replace_arn(match: re.Match) -> str:
            return f"{match.group(1)}[REDACTED_AWS_ACCOUNT_ID]{match.group(3)}"

        arn_matches = len(self.re_arn_account.findall(redacted))
        if arn_matches > 0:
            counts["aws_account_id_in_arn"] = arn_matches
            redacted = self.re_arn_account.sub(_replace_arn, redacted)

        # 3. Scrub AWS Access Key IDs
        aws_key_matches = len(self.re_aws_access_key.findall(redacted))
        if aws_key_matches > 0:
            counts["aws_access_key_id"] = aws_key_matches
            redacted = self.re_aws_access_key.sub("[REDACTED_AWS_ACCESS_KEY]", redacted)

        # 4. Scrub AWS Secret Access Keys (Context-sensitive)
        def _replace_aws_secret(match: re.Match) -> str:
            return f"{match.group(1)}[REDACTED_AWS_SECRET_KEY]{match.group(3)}"

        aws_secret_matches = len(self.re_aws_secret_key.findall(redacted))
        if aws_secret_matches > 0:
            counts["aws_secret_access_key"] = aws_secret_matches
            redacted = self.re_aws_secret_key.sub(_replace_aws_secret, redacted)

        # 5. Scrub Database Connection String Passwords
        def _replace_db_pass(match: re.Match) -> str:
            return f"{match.group(1)}[REDACTED_DB_PASSWORD]{match.group(3)}"

        db_matches = len(self.re_db_uri.findall(redacted))
        if db_matches > 0:
            counts["database_password"] = db_matches
            redacted = self.re_db_uri.sub(_replace_db_pass, redacted)

        # 6. Scrub GitHub Tokens
        gh_matches = len(self.re_github_token.findall(redacted))
        if gh_matches > 0:
            counts["github_token"] = gh_matches
            redacted = self.re_github_token.sub("[REDACTED_GITHUB_TOKEN]", redacted)

        # 7. Scrub Slack Tokens
        slack_matches = len(self.re_slack_token.findall(redacted))
        if slack_matches > 0:
            counts["slack_token"] = slack_matches
            redacted = self.re_slack_token.sub("[REDACTED_SLACK_TOKEN]", redacted)

        # 8. Scrub JWT Tokens
        jwt_matches = len(self.re_jwt.findall(redacted))
        if jwt_matches > 0:
            counts["jwt_token"] = jwt_matches
            redacted = self.re_jwt.sub("[REDACTED_JWT_TOKEN]", redacted)

        # 9. Scrub Authorization Bearer Tokens
        def _replace_bearer(match: re.Match) -> str:
            return f"{match.group(1)}[REDACTED_BEARER_TOKEN]"

        bearer_matches = len(self.re_bearer_token.findall(redacted))
        if bearer_matches > 0:
            counts["bearer_token"] = bearer_matches
            redacted = self.re_bearer_token.sub(_replace_bearer, redacted)

        # 10. Scrub Key-Value Assigned Passwords / Secrets
        def _replace_kv(match: re.Match) -> str:
            return f"{match.group(1)}[REDACTED_SECRET]{match.group(3)}"

        kv_matches = len(self.re_key_value_secret.findall(redacted))
        if kv_matches > 0:
            counts["key_value_secret"] = kv_matches
            redacted = self.re_key_value_secret.sub(_replace_kv, redacted)

        return redacted, counts


# Global singleton instance for high-performance reuse
_DEFAULT_REDACTOR = SecretRedactor()


def redact_text(text: str) -> str:
    """Convenience helper to redact sensitive secrets from a string.

    Args:
        text: Input string.

    Returns:
        Redacted string with secrets replaced by secure tokens.
    """
    redacted_output, _ = _DEFAULT_REDACTOR.redact(text)
    return redacted_output


def redact_secrets(text: str) -> str:
    """Scrub sensitive credentials and return sanitized text (alias for redact_text).

    Args:
        text: Input string.

    Returns:
        Sanitized string safe for LLM ingestion.
    """
    return redact_text(text)
