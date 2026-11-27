# syntax=docker/dockerfile:1.4
# ==============================================================================
# DevOps Automation Agent Container
# Non-Root Unprivileged Runtime Image (Python 3.12-slim)
# ==============================================================================

FROM python:3.12-slim AS base

# Prevent Python from writing .pyc files and enable unbuffered stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Install security updates and minimal runtime OS utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Security Hardening: Create non-root unprivileged appuser and group
RUN groupadd -g 10001 appuser && \
    useradd -u 10001 -g appuser -m -d /home/appuser -s /bin/bash appuser

WORKDIR /app

# Install pinned Python dependencies
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy application source code
COPY --chown=appuser:appuser . /app

# Enforce non-root execution
USER appuser:appuser

# Default entrypoint runs CLI
ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
