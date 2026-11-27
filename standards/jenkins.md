# Golden Standards: Declarative Jenkins Pipelines

> **Status:** Step 2 Golden Standards Specification (Placeholder Header)

This document establishes architectural standards, security controls, and failure recovery conventions for Declarative Jenkinsfiles managed by the DevOps Automation Agent.

---

## 1. Pipeline Structure & Declarative Syntax
- **Pure Declarative Pipelines:** Must use `pipeline { agent ... stages { ... } }` blocks rather than legacy scripted Jenkinsfiles.
- **Explicit Stage Timeouts:** Every network or external build stage must declare explicit `timeout` blocks to prevent stalled executor locks.
- **Post Actions:** Always specify clean `post { always { ... } failure { ... } cleanup { ... } }` handlers.

## 2. Secrets & Credential Isolation
- **Credentials Binding:** Secrets must only be injected via `withCredentials([usernamePassword(...)])` or `credentials('secret-id')` blocks; never hardcoded in scripts or environmental echoes.
- **Secret Masking:** Enable Jenkins log credential masking.

## 3. Autonomous Remediation Verification (Step 2 Integration)
During remediation, changes will be validated using:
```bash
# Jenkins declarative pipeline linter CLI
ssh -p <port> <jenkins_host> declarative-linter < Jenkinsfile
```
