"""Configuration module with fail-fast validation for DevOps Automation Agent."""

from functools import lru_cache
from typing import Literal, Optional
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Fail-fast application configuration loaded from environment or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Environment & Logging
    environment: Literal["development", "staging", "production"] = Field(
        default="development",
        description="Runtime environment for the agent",
    )
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = Field(
        default="INFO",
        description="Logging verbosity level",
    )

    # LLM Provider Configuration
    llm_provider: Literal["openai", "anthropic", "gemini"] = Field(
        default="openai",
        description="Active LLM provider for agentic reasoning",
    )
    model_name: str = Field(
        default="gpt-4o",
        description="Model identifier to use with the selected provider",
    )
    openai_api_key: Optional[SecretStr] = Field(
        default=None,
        description="OpenAI API key (required if llm_provider is openai in production)",
    )
    anthropic_api_key: Optional[SecretStr] = Field(
        default=None,
        description="Anthropic API key (required if llm_provider is anthropic in production)",
    )
    gemini_api_key: Optional[SecretStr] = Field(
        default=None,
        description="Google Gemini API key (required if llm_provider is gemini in production)",
    )

    # GitHub Integration
    github_token: Optional[SecretStr] = Field(
        default=None,
        description="GitHub Personal Access Token for PR creation and repo access",
    )
    github_repository: Optional[str] = Field(
        default=None,
        description="Target GitHub repository in 'owner/repo' format",
    )

    # Jenkins Integration
    jenkins_url: Optional[str] = Field(
        default=None,
        description="Jenkins base URL (e.g. http://jenkins.internal:8080)",
    )
    jenkins_user: Optional[str] = Field(
        default=None,
        description="Jenkins service username",
    )
    jenkins_api_token: Optional[SecretStr] = Field(
        default=None,
        description="Jenkins API token for authentication",
    )

    # AWS Integration
    aws_region: str = Field(
        default="us-east-1",
        description="Primary AWS region for SSM and EKS operations",
    )
    aws_role_arn: Optional[str] = Field(
        default=None,
        description="IAM Role ARN for STS AssumeRole",
    )
    project_tag: str = Field(
        default="e-commerce",
        description="Project tag filter for discovering EC2 infrastructure",
    )
    k8s_master_role_tag: str = Field(
        default="k8s-master",
        description="Role tag filter for discovering Kubernetes control plane nodes",
    )

    # Agent Guardrails & Settings
    enable_secret_redaction: bool = Field(
        default=True,
        description="Mandatory Day-0 secret scrubbing before LLM ingestion",
    )
    max_repair_iterations: int = Field(
        default=3,
        ge=1,
        le=10,
        description="Maximum autonomous repair loops before escalation",
    )
    auto_create_pr: bool = Field(
        default=False,
        description="Whether to automatically push branches and open pull requests",
    )

    @field_validator("github_repository")
    @classmethod
    def validate_github_repository(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v.strip():
            parts = v.strip().split("/")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError("github_repository must follow 'owner/repo' format.")
            return v.strip()
        return None

    @model_validator(mode="after")
    def validate_production_prerequisites(self) -> "Settings":
        """Fail fast in production if required operational credentials are absent."""
        if self.environment == "production":
            # Provider Key Verification
            if self.llm_provider == "openai" and not self.openai_api_key:
                raise ValueError("FAIL-FAST: OPENAI_API_KEY is required in production when llm_provider='openai'.")
            if self.llm_provider == "anthropic" and not self.anthropic_api_key:
                raise ValueError("FAIL-FAST: ANTHROPIC_API_KEY is required in production when llm_provider='anthropic'.")
            if self.llm_provider == "gemini" and not self.gemini_api_key:
                raise ValueError("FAIL-FAST: GEMINI_API_KEY is required in production when llm_provider='gemini'.")

            # Secret redaction must NEVER be disabled in production
            if not self.enable_secret_redaction:
                raise ValueError("FAIL-FAST: enable_secret_redaction cannot be disabled in production.")

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Thread-safe cached settings loader."""
    return Settings()
