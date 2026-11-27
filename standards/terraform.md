# Golden Standards: Terraform Infrastructure as Code

> **Status:** Step 2 Golden Standards Specification (Placeholder Header)

This document establishes the declarative baseline and linting standards for all Terraform HCL configurations analyzed and remediated by the DevOps Automation Agent.

---

## 1. Core Principles
- **State Management:** Remote S3/GCS backend with mandatory DynamoDB/Cloud Spanner state locking and SSE encryption.
- **Strict Version Pinning:** Exact constraint pinning on Terraform core and provider blocks (`~>` or `=`).
- **Resource Tagging Baseline:** Mandatory standard tags (`Environment`, `ManagedBy=DevOpsAutomationAgent`, `Owner`, `CostCenter`).

## 2. Security Standards
- **Zero Public Ingress:** Security groups must not allow `0.0.0.0/0` on management ports (22, 3389, 5432, 3306).
- **Encryption at Rest:** Explicit KMS encryption configured across all persistent stores (EBS, RDS, S3).
- **Least-Privilege IAM:** No wildcard `*` actions in IAM policy statements.

## 3. Autonomous Remediation Verification (Step 2 Integration)
During remediation, changes will be validated using:
```bash
terraform fmt -check
terraform validate
trivy config .
```
