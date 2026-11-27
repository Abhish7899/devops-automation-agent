# Golden Standards: Kubernetes Resource Manifests

> **Status:** Step 2 Golden Standards Specification (Placeholder Header)

This document establishes the workload security and operational resilience standards for all Kubernetes manifests evaluated and patched by the DevOps Automation Agent.

---

## 1. Workload Security & Pod Security Standards (PSS)
- **Non-Root Execution:** Containers must define `securityContext.runAsNonRoot: true` with an explicit non-zero `runAsUser`.
- **Read-Only Root Filesystem:** Containers must enforce `securityContext.readOnlyRootFilesystem: true` with ephemeral volumes mounted for scratch space (`emptyDir`).
- **Privilege Escalation:** Containers must strictly set `allowPrivilegeEscalation: false` and drop all default capabilities (`drop: ["ALL"]`).

## 2. Resource Management & Reliability
- **Explicit CPU & Memory Requests/Limits:** Every container must declare both `requests` and `limits` to prevent node exhaustion (OOMKilled).
- **Liveness & Readiness Probes:** All user-facing services must implement non-blocking health and readiness probes with tuned `initialDelaySeconds` and `timeoutSeconds`.
- **Anti-Affinity & Topology Spread:** Production deployments must distribute pods across availability zones.

## 3. Autonomous Remediation Verification (Step 2 Integration)
During remediation, changes will be validated using:
```bash
kubeconform -strict -summary -schema-location default <manifest.yaml>
conftest test <manifest.yaml>
```
