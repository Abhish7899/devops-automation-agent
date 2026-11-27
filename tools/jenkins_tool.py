"""Jenkins CI integration tool placeholder stub.

Scheduled for:
- Step 3: Fetching failed build console logs and job metadata.
"""

from typing import Any, Dict, Optional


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

    async def get_failed_build_log(self, job_name: str, build_number: Optional[int] = None) -> str:
        """Fetch raw console output for a specific or latest failed Jenkins build (Step 3)."""
        raise NotImplementedError("Step 3 implementation: Jenkins log fetcher is scheduled for Step 3.")

    async def get_build_metadata(self, job_name: str, build_number: int) -> Dict[str, Any]:
        """Fetch Git commit SHA, branch, and trigger cause for a build (Step 3)."""
        raise NotImplementedError("Step 3 implementation: Jenkins build metadata is scheduled for Step 3.")
