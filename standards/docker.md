# Golden Standards: Container Images & Dockerfiles

> **Status:** Step 2 Golden Standards Specification (Placeholder Header)

This document establishes container packaging, minimal attack surface, and security baselines for all Dockerfiles analyzed and patched by the DevOps Automation Agent.

---

## 1. Base Images & Layer Optimization
- **Minimal Footprint:** Standardize on minimal official images (`alpine` or `debian-slim` / `distroless`).
- **Deterministic Pinning:** Pin specific semantic versions or digest SHAs; never use mutable `latest` tags.
- **Multi-Stage Builds:** Separate build dependencies/compilers from the final runtime container layer.

## 2. Hardening & Security Baseline
- **Unprivileged Non-Root User:** Every container must create an unprivileged user (e.g. `appuser:10001`) and switch with `USER appuser`.
- **Cache Invalidation & Cleanup:** Combine `apt-get update && apt-get install -y --no-install-recommends ... && rm -rf /var/lib/apt/lists/*`.
- **Secret Hygiene:** Never embed credentials, SSH keys, or tokens in build layers or `ENV` instructions.

## 3. Autonomous Remediation Verification (Step 2 Integration)
During remediation, changes will be validated using:
```bash
hadolint Dockerfile
dockle --exit-code 1 <image_tag>
```
