"""AWS Systems Manager & EC2 Kubernetes Read-Only Diagnostics Tool.

Executes non-mutating diagnostics against Kubernetes control plane nodes via AWS SSM.
Enforces strict parameter sanitization, injection defense, and Day-0 secret scrubbing.
"""

import re
import time
from typing import Any, Dict, List, Optional
import boto3
from botocore.exceptions import BotoCoreError, ClientError

from agent.config import get_settings
from tools.redactor import redact_secrets

IDENTIFIER_REGEX = re.compile(r"^[a-z0-9-]+$")
FORBIDDEN_KUBECTL_VERBS = ["apply", "delete", "patch", "scale", "exec", "get secret", "edit", "replace", "create", "drain", "cordon", "taint"]


def validate_identifier(name: str, field_name: str) -> None:
    """Validate Kubernetes namespace or pod name against strict alphanumeric-hyphen pattern.

    Args:
        name: The string parameter to test.
        field_name: The name of the field for error reporting.

    Raises:
        ValueError: If string contains characters outside ^[a-z0-9-]+$
    """
    if not name or not IDENTIFIER_REGEX.match(name):
        raise ValueError(
            f"Security Violation: '{field_name}' value '{name}' is invalid. "
            f"Must strictly match '^[a-z0-9-]+$' to prevent command injection."
        )


def verify_read_only_commands(commands: List[str]) -> None:
    """Verify that none of the generated commands contain mutating kubectl operations.

    Args:
        commands: List of shell commands.

    Raises:
        ValueError: If any command contains a mutating kubectl keyword.
    """
    for cmd in commands:
        cmd_lower = cmd.lower()
        for forbidden in FORBIDDEN_KUBECTL_VERBS:
            if f"kubectl {forbidden}" in cmd_lower or f"kubectl  {forbidden}" in cmd_lower or forbidden in cmd_lower.split():
                raise ValueError(
                    f"Security Violation: Command '{cmd}' contains prohibited mutating action '{forbidden}'."
                )


def get_k8s_cluster_diagnostics(
    namespace: str = "prod",
    pod_prefix: str | None = None,
) -> Dict[str, Any]:
    """Execute strictly read-only Kubernetes diagnostic commands via AWS SSM.

    Args:
        namespace: Target Kubernetes namespace (validated against ^[a-z0-9-]+$).
        pod_prefix: Optional pod application label prefix for logs and describe (validated).

    Returns:
        Structured dictionary containing command status, sanitized stdout, and stderr.
    """
    # 1. Parameter Injection Defense
    validate_identifier(namespace, "namespace")
    if pod_prefix is not None:
        validate_identifier(pod_prefix, "pod_prefix")

    settings = get_settings()
    region = settings.aws_region
    project_tag = settings.project_tag
    role_tag = settings.k8s_master_role_tag

    ec2_client = boto3.client("ec2", region_name=region)
    ssm_client = boto3.client("ssm", region_name=region)

    # 2. Discover running k8s-master EC2 instance
    try:
        describe_resp = ec2_client.describe_instances(
            Filters=[
                {"Name": "instance-state-name", "Values": ["running"]},
                {"Name": "tag:Project", "Values": [project_tag]},
                {"Name": "tag:Role", "Values": [role_tag]},
            ]
        )
    except (BotoCoreError, ClientError) as exc:
        return {
            "instance_id": None,
            "status": "DISCOVERY_ERROR",
            "stdout": "",
            "stderr": "",
            "error": f"AWS EC2 discovery failure: {exc}",
        }

    instance_id = None
    for reservation in describe_resp.get("Reservations", []):
        for instance in reservation.get("Instances", []):
            instance_id = instance.get("InstanceId")
            if instance_id:
                break
        if instance_id:
            break

    if not instance_id:
        return {
            "instance_id": None,
            "status": "NOT_FOUND",
            "stdout": "",
            "stderr": "",
            "error": (
                f"No running Kubernetes master instance found with tags "
                f"Project='{project_tag}' and Role='{role_tag}' in region '{region}'."
            ),
        }

    # 3. Build strictly read-only command list
    commands = [
        "export KUBECONFIG=/etc/kubernetes/admin.conf",
        "kubectl get nodes -o wide",
        f"kubectl get pods,events -n {namespace} --sort-by='.lastTimestamp'",
    ]

    if pod_prefix:
        commands.append(f"kubectl describe pod -n {namespace} -l app={pod_prefix}")
        commands.append(f"kubectl logs -n {namespace} -l app={pod_prefix} --tail=80 --all-containers=true")

    # Defense-in-depth: Assert read-only guarantee
    verify_read_only_commands(commands)

    # 4. Dispatch via AWS SSM
    try:
        send_resp = ssm_client.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": commands},
            TimeoutSeconds=60,
        )
        command_id = send_resp["Command"]["CommandId"]
    except (BotoCoreError, ClientError) as exc:
        return {
            "instance_id": instance_id,
            "status": "SSM_SEND_ERROR",
            "stdout": "",
            "stderr": "",
            "error": f"Failed to send SSM command: {exc}",
        }

    # 5. Poll SSM command invocation (up to 30s)
    poll_timeout = 30
    start_time = time.time()
    final_status = "Pending"
    raw_stdout = ""
    raw_stderr = ""

    while time.time() - start_time < poll_timeout:
        try:
            invoc_resp = ssm_client.get_command_invocation(
                CommandId=command_id,
                InstanceId=instance_id,
            )
            final_status = invoc_resp.get("Status", "Pending")
            raw_stdout = invoc_resp.get("StandardOutputContent", "")
            raw_stderr = invoc_resp.get("StandardErrorContent", "")

            if final_status in ["Success", "Failed", "Cancelled", "TimedOut"]:
                break
        except (BotoCoreError, ClientError) as exc:
            raw_stderr += f"\n[Polling error: {exc}]"
            break

        time.sleep(2)

    # 6. Apply Mandatory Secret Redaction Boundary
    sanitized_stdout = redact_secrets(raw_stdout)
    sanitized_stderr = redact_secrets(raw_stderr)

    return {
        "instance_id": instance_id,
        "command_id": command_id,
        "namespace": namespace,
        "pod_prefix": pod_prefix,
        "status": final_status,
        "stdout": sanitized_stdout,
        "stderr": sanitized_stderr,
        "commands": commands,
        "error": None if final_status == "Success" else f"SSM execution finished with status '{final_status}'.",
    }


class AWSSSMTool:
    """Read-only diagnostics execution interface via AWS SSM and EKS APIs."""

    def __init__(self, region: str = "us-east-1", role_arn: Optional[str] = None) -> None:
        self.region = region
        self.role_arn = role_arn

    def get_cluster_diagnostics(
        self,
        namespace: str = "prod",
        pod_prefix: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute read-only cluster diagnostics via SSM."""
        return get_k8s_cluster_diagnostics(namespace=namespace, pod_prefix=pod_prefix)

    async def get_pod_events(self, cluster_name: str, namespace: str, pod_name: str) -> List[Dict[str, Any]]:
        """Fetch Kubernetes warning and error events for a failing pod (Step 3)."""
        validate_identifier(namespace, "namespace")
        validate_identifier(pod_name, "pod_name")
        res = get_k8s_cluster_diagnostics(namespace=namespace, pod_prefix=pod_name)
        return [{"status": res.get("status"), "stdout": res.get("stdout"), "stderr": res.get("stderr")}]

    async def execute_read_only_command(self, instance_id: str, command: str) -> str:
        """Run safe, read-only diagnostic command on an EC2/EKS node via AWS SSM."""
        verify_read_only_commands([command])
        settings = get_settings()
        ssm_client = boto3.client("ssm", region_name=self.region or settings.aws_region)
        send_resp = ssm_client.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": [command]},
        )
        command_id = send_resp["Command"]["CommandId"]
        time.sleep(2)
        invoc_resp = ssm_client.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        stdout = invoc_resp.get("StandardOutputContent", "")
        return redact_secrets(stdout)
