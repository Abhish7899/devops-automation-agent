"""GitHub repository analyzer and Golden Standards loader.

Provides read-only repository inspection via PyGithub, filtering noise,
detecting infrastructure stacks, extracting key configuration files,
and guaranteeing Day-0 secret scrubbing before returning data.
"""

import base64
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from github import Github, GithubException

from agent.config import get_settings
from tools.redactor import redact_secrets

KEY_FILE_CANDIDATES = [
    "Dockerfile",
    "Jenkinsfile",
    "docker-compose.yml",
    ".env.example",
    "package.json",
    "requirements.txt",
    "k8s/ingress.yaml",
    "environments/prod/main.tf",
]

IGNORE_TREE_PATTERNS = [
    ".git/",
    "node_modules/",
    ".venv/",
    "venv/",
    "__pycache__/",
    ".terraform/",
    ".pytest_cache/",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
]


def load_golden_standards(intent: str = "analyze_repo") -> str:
    """Read and return matching Golden Standards markdown specifications.

    Args:
        intent: The operational intent (e.g. 'analyze_repo', 'docker', 'terraform', 'kubernetes', 'jenkins').

    Returns:
        Consolidated markdown content of applicable standards with secret redaction applied.
    """
    standards_dir = Path(__file__).resolve().parent.parent / "standards"
    all_files = {
        "terraform": standards_dir / "terraform.md",
        "docker": standards_dir / "docker.md",
        "kubernetes": standards_dir / "kubernetes.md",
        "jenkins": standards_dir / "jenkins.md",
    }

    intent_lower = intent.lower()
    selected_files: List[Path] = []

    if intent_lower in ["analyze_repo", "all"]:
        selected_files = list(all_files.values())
    else:
        for key, filepath in all_files.items():
            if key in intent_lower or (key == "kubernetes" and "k8s" in intent_lower):
                selected_files.append(filepath)

        if not selected_files:
            selected_files = list(all_files.values())

    combined_text: List[str] = []
    for filepath in selected_files:
        if filepath.exists():
            combined_text.append(filepath.read_text(encoding="utf-8"))

    raw_output = "\n\n---\n\n".join(combined_text)
    return redact_secrets(raw_output)


def analyze_repository(repo_name: str, owner: str | None = None) -> Dict[str, Any]:
    """Perform read-only structural analysis of a target GitHub repository.

    Args:
        repo_name: Name of the repository or 'owner/repo' slug.
        owner: Optional repository owner if repo_name is just the repository name.

    Returns:
        Structured repository metadata, tree summary, detected stack, and redacted key files.
    """
    settings = get_settings()
    token = settings.github_token.get_secret_value() if settings.github_token else None
    gh = Github(token)

    if owner:
        full_repo_name = f"{owner}/{repo_name}"
    elif "/" in repo_name:
        full_repo_name = repo_name
    elif settings.github_repository:
        full_repo_name = settings.github_repository
    else:
        full_repo_name = repo_name

    try:
        repo = gh.get_repo(full_repo_name)
    except GithubException as exc:
        return {
            "repository": full_repo_name,
            "error": f"Failed to access GitHub repository '{full_repo_name}': {exc.data.get('message', str(exc)) if hasattr(exc, 'data') and isinstance(exc.data, dict) else str(exc)}",
            "detected_stack": {},
            "key_files": {},
            "tree": [],
        }

    default_branch = repo.default_branch
    description = repo.description or ""
    html_url = repo.html_url

    # Fetch recursive Git tree
    filtered_tree: List[str] = []
    try:
        tree = repo.get_git_tree(default_branch, recursive=True)
        for element in tree.tree:
            path = element.path
            # Filter noise and lockfiles
            if not any(ignored in path or path.startswith(ignored) for ignored in IGNORE_TREE_PATTERNS) and not path.endswith(".lock"):
                filtered_tree.append(path)
    except Exception as exc:
        filtered_tree = [f"Tree retrieval error: {exc}"]

    # Detect technologies / stacks
    lower_tree = [p.lower() for p in filtered_tree]
    has_dockerfile = any("dockerfile" in p for p in lower_tree)
    has_jenkinsfile = any("jenkinsfile" in p for p in lower_tree)
    has_k8s_manifests = any(
        p.startswith("k8s/") or p.startswith("kubernetes/") or p.endswith(".k8s.yaml") or p.endswith(".k8s.yml")
        for p in lower_tree
    )
    has_terraform = any(p.endswith(".tf") for p in lower_tree)
    has_ansible = any(
        "ansible" in p or p.endswith("playbook.yml") or p.endswith("playbook.yaml")
        for p in lower_tree
    )

    detected_languages = set()
    for p in lower_tree:
        if p.endswith("package.json"):
            detected_languages.add("javascript/typescript")
        elif p.endswith("requirements.txt") or p.endswith("pyproject.toml"):
            detected_languages.add("python")
        elif p.endswith(".tf"):
            detected_languages.add("hcl/terraform")
        elif p.endswith(".go"):
            detected_languages.add("go")
        elif p.endswith(".java"):
            detected_languages.add("java")

    detected_stack = {
        "has_dockerfile": has_dockerfile,
        "has_jenkinsfile": has_jenkinsfile,
        "has_k8s_manifests": has_k8s_manifests,
        "has_terraform": has_terraform,
        "has_ansible": has_ansible,
        "languages": sorted(list(detected_languages)),
    }

    # Extract up to 8 key configuration files with secret scrubbing and character bounds
    key_files: Dict[str, str] = {}
    found_candidates = [cand for cand in KEY_FILE_CANDIDATES if cand in filtered_tree][:8]

    for cand_path in found_candidates:
        try:
            content_file = repo.get_contents(cand_path, ref=default_branch)
            if hasattr(content_file, "content") and content_file.content:
                raw_bytes = base64.b64decode(content_file.content)
                raw_text = raw_bytes.decode("utf-8", errors="replace")
            else:
                raw_text = content_file.decoded_content.decode("utf-8", errors="replace")

            # Enforce max 3,500 chars limit per file
            truncated_text = raw_text[:3500]
            # Enforce Day-0 Secret Redaction
            key_files[cand_path] = redact_secrets(truncated_text)
        except Exception as exc:
            key_files[cand_path] = f"[Error reading file: {exc}]"

    return {
        "repository": full_repo_name,
        "default_branch": default_branch,
        "description": redact_secrets(description),
        "html_url": html_url,
        "detected_stack": detected_stack,
        "tree_file_count": len(filtered_tree),
        "tree_sample": filtered_tree[:100],
        "key_files": key_files,
        "error": None,
    }


class GitHubTool:
    """GitHub client interface for repository inspection and automated PR creation."""

    def __init__(self, token: Optional[str] = None, repository: Optional[str] = None) -> None:
        self.token = token
        self.repository = repository

    def load_standards(self, intent: str = "analyze_repo") -> str:
        """Read and return matching Golden Standards markdown specifications."""
        return load_golden_standards(intent)

    def analyze(self, repo_name: Optional[str] = None, owner: Optional[str] = None) -> Dict[str, Any]:
        """Perform read-only structural analysis of target repository."""
        target = repo_name or self.repository or ""
        return analyze_repository(target, owner=owner)

    async def fetch_repository_file(self, file_path: str, ref: str = "main") -> str:
        """Fetch raw content of a file from the repository (Step 3)."""
        settings = get_settings()
        token = self.token or (settings.github_token.get_secret_value() if settings.github_token else None)
        repo_name = self.repository or settings.github_repository
        if not repo_name:
            raise ValueError("No repository configured for GitHubTool.")
        gh = Github(token)
        repo = gh.get_repo(repo_name)
        content_file = repo.get_contents(file_path, ref=ref)
        raw_text = content_file.decoded_content.decode("utf-8", errors="replace")
        return redact_secrets(raw_text)

    async def list_changed_files_in_commit(self, commit_sha: str) -> List[str]:
        """List files modified in a specific Git commit SHA (Step 3)."""
        settings = get_settings()
        token = self.token or (settings.github_token.get_secret_value() if settings.github_token else None)
        repo_name = self.repository or settings.github_repository
        if not repo_name:
            raise ValueError("No repository configured for GitHubTool.")
        gh = Github(token)
        repo = gh.get_repo(repo_name)
        commit = repo.get_commit(commit_sha)
        return [f.filename for f in commit.files]

    async def create_remediation_pull_request(
        self,
        branch_name: str,
        title: str,
        body: str,
        file_changes: Dict[str, str],
        base_branch: str = "main",
    ) -> str:
        """Create a remediation branch, commit patches, and open a Pull Request (Step 6)."""
        raise NotImplementedError("Step 6 implementation: Automated PR creation is scheduled for Step 6.")
