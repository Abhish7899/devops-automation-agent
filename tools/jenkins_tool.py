"""Jenkins CI integration tool for inspecting failed pipelines and fetching console output.

Fetches build status, metadata, and console logs from Jenkins with HTTP Basic Auth,
slices the tail lines, and applies Day-0 secret scrubbing before returning data.
"""

from typing import Any, Dict, Optional
import requests
from requests.auth import HTTPBasicAuth

from agent.config import get_settings
from tools.redactor import redact_secrets


def get_failed_build_log(job_name: str, tail_lines: int = 150) -> Dict[str, Any]:
    """Fetch raw console output for the latest failed Jenkins build and sanitize secrets.

    Args:
        job_name: Name of the Jenkins pipeline job (e.g. 'e-commerce-pipeline').
        tail_lines: Number of trailing log lines to extract (defaults to 150).

    Returns:
        Structured dictionary containing build metadata, sanitized log tail, and error details.
    """
    settings = get_settings()
    jenkins_url = (settings.jenkins_url or "").rstrip("/")
    if not jenkins_url:
        return {
            "job_name": job_name,
            "build_number": None,
            "result": "ERROR",
            "url": None,
            "console_log": "",
            "error": "JENKINS_URL is not configured in settings.",
        }

    auth = None
    if settings.jenkins_user and settings.jenkins_api_token:
        auth = HTTPBasicAuth(settings.jenkins_user, settings.jenkins_api_token.get_secret_value())

    meta_endpoint = f"{jenkins_url}/job/{job_name}/lastFailedBuild/api/json"
    console_endpoint = f"{jenkins_url}/job/{job_name}/lastFailedBuild/consoleText"

    build_number = None
    build_url = None
    build_result = "FAILURE"

    try:
        # Fetch metadata
        meta_resp = requests.get(meta_endpoint, auth=auth, timeout=15)
        if meta_resp.status_code == 200:
            meta_json = meta_resp.json()
            build_number = meta_json.get("number")
            build_url = meta_json.get("url")
            build_result = meta_json.get("result", "FAILURE")
        elif meta_resp.status_code == 404:
            return {
                "job_name": job_name,
                "build_number": None,
                "result": "NOT_FOUND",
                "url": None,
                "console_log": "",
                "error": f"No failed builds found for Jenkins job '{job_name}' (HTTP 404).",
            }
        else:
            meta_resp.raise_for_status()

        # Fetch console output
        console_resp = requests.get(console_endpoint, auth=auth, timeout=15)
        console_resp.raise_for_status()
        full_log = console_resp.text

        # Slice the last tail_lines
        log_lines = full_log.splitlines()
        total_lines = len(log_lines)
        if tail_lines > 0 and total_lines > tail_lines:
            sliced_lines = log_lines[-tail_lines:]
        else:
            sliced_lines = log_lines

        sliced_text = "\n".join(sliced_lines)

        # Enforce Day-0 Secret Redaction
        sanitized_log = redact_secrets(sliced_text)

        return {
            "job_name": job_name,
            "build_number": build_number,
            "result": build_result,
            "url": build_url or console_endpoint,
            "total_lines": total_lines,
            "tail_lines": len(sliced_lines),
            "console_log": sanitized_log,
            "error": None,
        }

    except requests.RequestException as exc:
        return {
            "job_name": job_name,
            "build_number": build_number,
            "result": "CONNECTION_ERROR",
            "url": build_url,
            "console_log": "",
            "error": f"Jenkins connection error for job '{job_name}': {exc}",
        }


class JenkinsTool:
    """Jenkins API client for inspecting failed pipelines and fetching console output."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        username: Optional[str] = None,
        api_token: Optional[str] = None,
    ) -> None:
        self.base_url = base_url
        self.username = username
        self.api_token = api_token

    def get_failed_build_log(self, job_name: str, tail_lines: int = 150) -> Dict[str, Any]:
        """Fetch raw console output for a specific or latest failed Jenkins build."""
        return get_failed_build_log(job_name, tail_lines=tail_lines)

    async def get_build_metadata(self, job_name: str, build_number: int) -> Dict[str, Any]:
        """Fetch Git commit SHA, branch, and trigger cause for a build (Step 3)."""
        settings = get_settings()
        url = (self.base_url or settings.jenkins_url or "").rstrip("/")
        endpoint = f"{url}/job/{job_name}/{build_number}/api/json"
        auth = None
        user = self.username or settings.jenkins_user
        token = self.api_token or (settings.jenkins_api_token.get_secret_value() if settings.jenkins_api_token else None)
        if user and token:
            auth = HTTPBasicAuth(user, token)
        resp = requests.get(endpoint, auth=auth, timeout=15)
        resp.raise_for_status()
        return resp.json()
