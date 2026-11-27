"""DevOps Automation Agent - Command Line Interface.

Provides operational commands for inspecting agent health, verifying fail-fast
configuration, and testing the Day-0 secret scrubbing engine.
"""

import sys
from typing import Optional
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from agent.config import Settings, get_settings
from tools.redactor import SecretRedactor
from tools.github_tool import analyze_repository
from tools.jenkins_tool import get_failed_build_log

app = typer.Typer(
    name="devops-agent",
    help="Autonomous DevOps Remediation Agent - Infrastructure Reliability Platform",
    add_completion=False,
)
console = Console()


@app.command(name="test-redactor")
def test_redactor_command(
    text: Optional[str] = typer.Option(
        None,
        "--text",
        "-t",
        help="Custom text string to scrub secrets from.",
    ),
    sample: bool = typer.Option(
        False,
        "--sample",
        "-s",
        help="Run against a built-in realistic CI/CD log sample with mixed secrets and infrastructure identifiers.",
    ),
) -> None:
    """Execute Day-0 secret scrubbing against input text or realistic CI/CD telemetry."""
    sample_ci_log = """
[CI-RUNNER] Starting pipeline execution for commit sha-1f446ce
[GIT] Checked out repository at commit e4d909c290d0fb1ca068ffaddf22cbd0adddefec on branch main
[AWS-AUTH] Using AccessKeyId: AKIAIOSFODNN7EXAMPLE and Secret: aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
[AWS-STS] Assuming role arn:aws:iam::123456789012:role/DevOpsAutomationAgentServiceRole in region us-east-1
[DATABASE] Connecting to postgresql://postgres_admin:SuperP@ssw0rd2024!@db.internal.infra.net:5432/orders_prod
[K8S] Deploying manifest to cluster arn:aws:eks:us-east-1:123456789012:cluster/prod-eks-cluster
[K8S] Pod frontend-deployment-6f859d57b-x4k2l in namespace kube-system scheduled on node ip-10-0-12-4.ec2.internal
[K8S] Checked service-account app.kubernetes.io/name: frontend-service
[AUTH] Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
[GITHUB] Authenticating via ghp_111122223333444455556666777788889999
[SECURITY] -----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Y1+abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGH
-----END RSA PRIVATE KEY-----
[BUILD] SUCCESS: Built image tag v1.0.4-sha-1f446ce successfully.
"""

    if sample:
        input_text = sample_ci_log
    elif text is not None:
        input_text = text
    elif not sys.stdin.isatty():
        # Handle piped input (e.g., cat log.txt | python main.py test-redactor)
        try:
            input_text = sys.stdin.read()
        except Exception:
            input_text = sample_ci_log
    else:
        input_text = sample_ci_log

    redactor = SecretRedactor()
    redacted_output, counts = redactor.redact(input_text)

    console.print(Panel.fit("[bold green]Day-0 Secret Scrubbing Engine[/bold green]", border_style="green"))

    # Summary Table
    table = Table(title="Redaction Metrics Summary", show_header=True, header_style="bold magenta")
    table.add_column("Category", style="cyan")
    table.add_column("Instances Scrubbed", justify="right", style="green")

    if counts:
        for category, count in counts.items():
            table.add_row(category, str(count))
    else:
        table.add_row("No secrets detected", "0")

    console.print(table)
    console.print()

    console.print(Panel(redacted_output, title="[bold yellow]Redacted Output Stream[/bold yellow]", border_style="yellow"))


@app.command(name="check-config")
def check_config_command() -> None:
    """Validate current environment variables against fail-fast configuration policies."""
    try:
        settings = get_settings()
        table = Table(title="Fail-Fast Configuration Status", show_header=True, header_style="bold blue")
        table.add_column("Setting", style="cyan")
        table.add_column("Value / Status", style="green")

        table.add_row("Environment", settings.environment)
        table.add_row("Log Level", settings.log_level)
        table.add_row("LLM Provider", settings.llm_provider)
        table.add_row("Model Name", settings.model_name)
        table.add_row("OpenAI Key Configured", "Yes" if settings.openai_api_key else "No (Optional in dev)")
        table.add_row("AWS Region", settings.aws_region)
        table.add_row("Secret Redaction Enabled", str(settings.enable_secret_redaction))
        table.add_row("Max Repair Iterations", str(settings.max_repair_iterations))
        table.add_row("Auto Create PR", str(settings.auto_create_pr))

        console.print(table)
        console.print("[bold green]✔ Configuration validated successfully.[/bold green]")
    except Exception as exc:
        console.print(f"[bold red]✘ Fail-Fast Validation Error:[/bold red] {exc}", style="red")
        raise typer.Exit(code=1)


@app.command(name="analyze-repo")
def analyze_repo_command(
    repo_name: str = typer.Argument(
        ...,
        help="GitHub repository name or 'owner/repo' identifier.",
    ),
) -> None:
    """Analyze a GitHub repository to discover structure, detected stacks, and sanitized key files."""
    console.print(Panel.fit(f"[bold cyan]Analyzing GitHub Repository:[/bold cyan] {repo_name}", border_style="cyan"))

    result = analyze_repository(repo_name)

    if result.get("error"):
        console.print(f"[bold red]✘ Analysis Error:[/bold red] {result['error']}")
        raise typer.Exit(code=1)

    # Repository Metadata Table
    meta_table = Table(title="Repository Overview", show_header=True, header_style="bold blue")
    meta_table.add_column("Property", style="cyan")
    meta_table.add_column("Value", style="green")

    meta_table.add_row("Repository", result.get("repository", ""))
    meta_table.add_row("Default Branch", result.get("default_branch", ""))
    meta_table.add_row("Description", result.get("description", ""))
    meta_table.add_row("URL", result.get("html_url", ""))
    meta_table.add_row("Scanned Files", str(result.get("tree_file_count", 0)))
    console.print(meta_table)
    console.print()

    # Detected Stack Table
    stack = result.get("detected_stack", {})
    stack_table = Table(title="Detected DevOps Stacks & Languages", show_header=True, header_style="bold magenta")
    stack_table.add_column("Technology", style="cyan")
    stack_table.add_column("Status / Details", style="green")

    stack_table.add_row("Dockerfile", "Present" if stack.get("has_dockerfile") else "Not Found")
    stack_table.add_row("Jenkinsfile", "Present" if stack.get("has_jenkinsfile") else "Not Found")
    stack_table.add_row("Kubernetes Manifests", "Present" if stack.get("has_k8s_manifests") else "Not Found")
    stack_table.add_row("Terraform HCL", "Present" if stack.get("has_terraform") else "Not Found")
    stack_table.add_row("Ansible Automation", "Present" if stack.get("has_ansible") else "Not Found")
    stack_table.add_row("Languages", ", ".join(stack.get("languages", [])) or "None detected")
    console.print(stack_table)
    console.print()

    # Key Files Summary
    key_files = result.get("key_files", {})
    if key_files:
        console.print(f"[bold yellow]Extracted & Sanitized Key Files ({len(key_files)}):[/bold yellow]")
        for file_path, content in key_files.items():
            snippet = content[:300] + ("..." if len(content) > 300 else "")
            console.print(Panel(snippet, title=f"[bold green]{file_path}[/bold green]", border_style="dim"))
    else:
        console.print("[dim]No key configuration files matched candidates list.[/dim]")


@app.command(name="diagnose-jenkins")
def diagnose_jenkins_command(
    job_name: str = typer.Argument(
        ...,
        help="Name of the Jenkins pipeline job (e.g. 'e-commerce-pipeline').",
    ),
    tail: int = typer.Option(
        150,
        "--tail",
        "-n",
        help="Number of trailing console log lines to fetch.",
    ),
) -> None:
    """Fetch and print Day-0 sanitized failure console logs for a Jenkins job."""
    console.print(Panel.fit(f"[bold cyan]Fetching Jenkins Failure Logs for:[/bold cyan] {job_name}", border_style="cyan"))

    result = get_failed_build_log(job_name, tail_lines=tail)

    if result.get("error"):
        console.print(f"[bold red]✘ Jenkins Error:[/bold red] {result['error']}")
        if result.get("result") == "CONNECTION_ERROR":
            raise typer.Exit(code=1)

    meta_table = Table(title="Build Failure Summary", show_header=True, header_style="bold red")
    meta_table.add_column("Field", style="cyan")
    meta_table.add_column("Details", style="yellow")

    meta_table.add_row("Job Name", result.get("job_name", ""))
    meta_table.add_row("Build Number", str(result.get("build_number", "N/A")))
    meta_table.add_row("Result", str(result.get("result", "UNKNOWN")))
    meta_table.add_row("Build URL", str(result.get("url", "N/A")))
    meta_table.add_row("Total Lines", str(result.get("total_lines", 0)))
    meta_table.add_row("Tail Lines Shown", str(result.get("tail_lines", 0)))
    console.print(meta_table)
    console.print()

    console_log = result.get("console_log", "")
    if console_log:
        console.print(Panel(console_log, title="[bold yellow]Sanitized Console Output[/bold yellow]", border_style="red"))
    else:
        console.print("[dim]No console output available for display.[/dim]")


@app.command(name="version")
def version_command() -> None:
    """Display agent release version."""
    console.print("[bold cyan]DevOps Automation Agent[/bold cyan] v0.1.0-step1")


if __name__ == "__main__":
    app()
