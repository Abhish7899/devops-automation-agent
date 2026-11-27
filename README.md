# DevOps Automation Agent 🤖🚀

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python: 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/release/python-3120/)
[![Container: Non--Root](https://img.shields.io/badge/container-non--root%20(appuser)-brightgreen.svg)](#dockerfile-containerization)

An enterprise-grade autonomous DevOps remediation agent built on **LangGraph**, **Pydantic**, and **Zero-Trust Infrastructure Security**. The agent ingests CI/CD failures (from Jenkins, GitHub Actions, and Kubernetes), scrubs secrets Day-0, performs root-cause analysis against codified Golden Standards, generates minimal deterministic patches, validates them with sandboxed linters, and opens auditable pull requests.

---

## 🏛️ Architecture Overview

```
                                      +------------------------------------+
                                      | CI/CD Failure Trigger             |
                                      | (Jenkins / GitHub Actions / K8s)   |
                                      +-----------------+------------------+
                                                        |
                                                        v
                                      +-----------------+------------------+
                                      | Day-0 Secret Scrubbing Middleware  |
                                      | (Scrub AWS, DB Pass, PEMs, ARNs)   |
                                      | [Preserves Git SHAs & K8s Names]   |
                                      +-----------------+------------------+
                                                        |
                                                        v
                                      +-----------------+------------------+
                                      | LangGraph Typed State Machine      |
                                      | (DevOpsAgentState Contract)        |
                                      +-----------------+------------------+
                                                        |
                         +------------------------------+------------------------------+
                         |                                                             |
                         v                                                             v
        +----------------+----------------+                           +----------------+----------------+
        | Root Cause Analysis & Reasoning |                           | Golden Standards Reference      |
        | (Targeted LLM Diagnosis)        |                           | (Terraform, K8s, Docker, CI)    |
        +----------------+----------------+                           +----------------+----------------+
                         |                                                             |
                         +------------------------------+------------------------------+
                                                        |
                                                        v
                                      +-----------------+------------------+
                                      | Deterministic Code Patching        |
                                      +-----------------+------------------+
                                                        |
                                                        v
                                      +-----------------+------------------+
                                      | Sandboxed Static Validators        |
                                      | (Hadolint, Kubeconform, Terraform) |
                                      +--------+------------------+--------+
                                               |                  |
                                    [Pass]     |                  | [Fail / Retry]
                                               v                  v
                              +----------------+---+      +-------+--------------------+
                              | Automated PR / Git |      | Bounded Iteration Feedback |
                              | Branch Remediation |      | (max_repair_iterations = 3)|
                              +--------------------+      +----------------------------+
```

---

## 📁 Repository Directory Structure

```text
devops-automation-agent/
├── agent/
│   ├── __init__.py
│   ├── config.py          # Pydantic fail-fast settings
│   ├── state.py           # TypedDict LangGraph state contract
│   ├── graph.py           # Placeholder stub for Step 5 LangGraph state machine
│   └── prompts.py         # Placeholder stub for Step 5 system prompts
├── tools/
│   ├── __init__.py
│   ├── redactor.py        # Day-0 regex secret scrubbing middleware
│   ├── github_tool.py     # Placeholder stub for Step 3 repo analyzer & Step 6 PR creator
│   ├── jenkins_tool.py    # Placeholder stub for Step 3 failed build log fetcher
│   ├── aws_ssm_tool.py    # Placeholder stub for Step 3 read-only K8s diagnostics
│   └── validators.py      # Placeholder stub for Step 4 hadolint/terraform/kubeconform runners
├── standards/
│   ├── terraform.md       # Placeholder header for Step 2 Golden Standards
│   ├── kubernetes.md      # Placeholder header for Step 2 Golden Standards
│   ├── docker.md          # Placeholder header for Step 2 Golden Standards
│   └── jenkins.md         # Placeholder header for Step 2 Golden Standards
├── tests/
│   └── test_redactor.py   # Unit tests verifying secret redaction & Git SHA preservation
├── main.py                # Typer CLI entrypoint with `test-redactor` command
├── Dockerfile             # Python 3.12-slim non-root container
├── requirements.txt       # Pinned production dependencies
├── .env.example           # Environment variable template
├── .gitignore
└── README.md              # Architecture overview & Step 1 setup instructions
```

---

## 🔒 Step 1 Capabilities & Standards

### 1. Fail-Fast Configuration (`agent/config.py`)
- Loaded via `pydantic-settings` with strict typed constraints.
- Environment-aware validation: in `production`, missing mandatory API keys or disabling secret redaction immediately aborts process startup (`validate_production_prerequisites`).
- Zero secret leak guarantee: all credentials wrapped in `SecretStr`.

### 2. Typed LangGraph State Contract (`agent/state.py`)
- `DevOpsAgentState` defines the strict schema across all processing stages.
- Preserves full audit trail, redacted logs, patches, and validation outputs.

### 3. Day-0 Secret Scrubbing Middleware (`tools/redactor.py`)
- High-throughput regex engine scrubbing:
  - AWS Access Key IDs (`AKIA...`, `ASIA...`)
  - AWS Secret Access Keys
  - AWS Account IDs inside ARNs (e.g. `arn:aws:iam::123456789012:role/...` -> `arn:aws:iam::[REDACTED_AWS_ACCOUNT_ID]:role/...`)
  - Database URI passwords (`postgres://user:pass@host/db`)
  - PEM / Private Keys (`-----BEGIN RSA PRIVATE KEY-----`)
  - Bearer tokens, GitHub PATs, Slack API tokens, JWTs
- **Zero False-Positive Invariants:**
  - Preserves Git commit SHAs (e.g. `sha-1f446ce`, `e4d909c290d0fb1ca068ffaddf22cbd0adddefec`).
  - Preserves Kubernetes resource names (e.g. `frontend-deployment-6f859d57b-x4k2l`, `kube-system`, label selectors).

### 4. Non-Root Container Standard (`Dockerfile`)
- Based on `python:3.12-slim`.
- Creates and enforces non-root user `appuser` (UID: 10001, GID: 10001).
- Unbuffered stdout/stderr and zero root permissions.

---

## ⚡ Quickstart Guide

### Local Development Setup

1. **Clone and enter the repository:**
   ```bash
   git clone https://github.com/Abhish7899/devops-automation-agent.git
   cd devops-automation-agent
   ```

2. **Configure environment:**
   ```bash
   cp .env.example .env
   # Edit .env with your local credentials (remember: never commit .env)
   ```

3. **Install dependencies:**
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # On Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```

4. **Verify fail-fast configuration:**
   ```bash
   python main.py check-config
   ```

5. **Test secret redactor with sample telemetry:**
   ```bash
   python main.py test-redactor --sample
   ```

6. **Run unit tests:**
   ```bash
   pytest -v tests/
   ```

---

## 🐳 Docker Deployment

Build and run using the hardened non-root container:

```bash
# Build image
docker build -t devops-automation-agent:latest .

# Run CLI container
docker run --rm devops-automation-agent:latest test-redactor --sample
```

---

## 🗺️ Roadmap Ahead
- **Step 2:** Codified Golden Standards (Terraform, Kubernetes, Docker, Declarative Jenkins).
- **Step 3:** Diagnostic Ingestion Tools (Jenkins log fetcher, GitHub repo analyzer, AWS SSM reader).
- **Step 4:** Sandboxed Policy Validators (Hadolint, Kubeconform, Terraform validate).
- **Step 5:** LangGraph State Machine Graph with bounded autonomous repair loops.
- **Step 6:** Automated Remediation PR Engine with verification artifacts.
