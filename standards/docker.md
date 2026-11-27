# Golden Standards: Container Images & Dockerfiles

> **Domain:** Containerization & Image Packaging  
> **Target OS:** Linux x86_64 / `debian-slim` / `alpine`  
> **Security Baseline:** CIS Container Benchmark & Non-Root Execution

This document establishes the mandatory packaging, runtime security, and observability standards for all Dockerfiles and container specifications managed by the DevOps Automation Agent.

---

## 1. Multi-Stage Builds & Minimal Footprint
- **Multi-Stage Separation:**
  - Build-time dependencies (compilers, build-essential, npm, cargo, pip dev packages) must be confined to ephemeral `AS builder` stages.
  - Final runtime image must copy only pre-compiled artifacts, static assets, or production wheels into a minimal base (`python:3.12-slim`, `node:20-alpine`, `nginx:alpine`).
- **Mandatory `.dockerignore`:**
  - Every build context must include a `.dockerignore` file.
  - Must explicitly exclude:
    ```text
    .git/
    .gitignore
    node_modules/
    .venv/
    __pycache__/
    *.pyc
    .env
    .env.*
    *.log
    .terraform/
    *.tfstate*
    ```

---

## 2. Mandatory Unprivileged Non-Root Execution
- **Zero Root Execution:**
  - Containers must NEVER execute application logic as `root` (UID 0).
  - Explicit non-root user creation and instruction:
    - **Python / Node APIs:** Create and enforce an unprivileged user (e.g. `appuser`, UID 10001):
      ```dockerfile
      RUN groupadd -g 10001 appuser && \
          useradd -u 10001 -g appuser -m -s /bin/bash appuser
      USER appuser:appuser
      ```
    - **Nginx Static UI:** Use `nginxinc/nginx-unprivileged` or unprivileged Nginx (UID 101) binding to unprivileged ports (`8080` instead of `80`).
- **File Ownership:**
  - Runtime files and assets must be owned by the non-root user (`COPY --chown=appuser:appuser ...`).

---

## 3. Observability & Structured Logging
- **Standard Streams Only:**
  - Applications and web servers must output logs directly to `stdout` (info/debug) and `stderr` (warnings/errors).
  - Writing logs to local container filesystem files (e.g., `/var/log/app.log`) is strictly prohibited.
- **Structured JSON Logging:**
  - Logs must be formatted as single-line JSON objects containing timestamps, log levels, correlation/session IDs, and request metadata to facilitate centralized log ingestion (Fluentbit/Loki/CloudWatch).

---

## 4. Health Checks & Upstream Timeouts
- **Explicit Health Endpoint:**
  - Every service must expose a dedicated, lightweight, unauthenticated health check endpoint:
    - Backend microservices: `/health`
    - Frontend / Nginx gateways: `/frontend-health` or `/health`
  - Health checks must test process readiness without placing excessive load on backend databases.
- **Strict Upstream Timeouts:**
  - Upstream reverse-proxy, API gateway, and internal HTTP clients must enforce strict connection and request timeouts:
    ```nginx
    proxy_connect_timeout 3.0s;
    proxy_read_timeout 3.0s;
    proxy_send_timeout 3.0s;
    ```
  - Unbounded timeouts leading to connection pool exhaustion are strictly forbidden.

---

## 5. Build Hardening & Layer Caching
- **Combine Package Manager Commands:**
  - Package installations and cache invalidation must happen within a single `RUN` layer:
    ```dockerfile
    RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates \
        && rm -rf /var/lib/apt/lists/*
    ```
- **Deterministic Pinning:**
  - Base images must be pinned to immutable tags or digests.

---

## 6. Linter Verification
During remediation, Dockerfiles must pass:
```bash
hadolint Dockerfile
```
