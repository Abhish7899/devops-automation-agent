# Golden Standards: Declarative Jenkins Pipelines

> **Domain:** Continuous Integration & Delivery Automation  
> **Pipeline Framework:** Jenkins Declarative Pipeline Syntax  
> **Target Cloud:** AWS EC2 & Systems Manager (SSM) Integration

This document defines the strict security, concurrency, failure recovery, and command execution standards for all Jenkinsfiles and CI pipelines analyzed and remediated by the DevOps Automation Agent.

---

## 1. Declarative Pipeline Baseline & Global Options
- **Pure Declarative Format:**
  - Pipelines must strictly utilize Declarative Pipeline syntax (`pipeline { agent any ... }`). Legacy scripted pipelines (`node { ... }`) are non-compliant.
- **Mandatory Global Options:**
  - Every pipeline must declare timestamps, concurrency locking, and build artifact rotation:
    ```groovy
    pipeline {
        agent any
        options {
            timestamps()
            disableConcurrentBuilds()
            buildDiscarder(logRotator(numToKeepStr: '10'))
        }
        ...
    }
    ```

---

## 2. Authentication & Secret Masking
- **Zero Static AWS Keys:**
  - Jenkins controller and agent nodes must NEVER inject or utilize static AWS Access Keys (`AKIA...`) or Secret Access Keys.
  - AWS permissions must strictly be inherited via **EC2 IAM Instance Profiles** attached to the Jenkins host.
- **Credential Masking & Shell Hygiene (`set +x`):**
  - When fetching secrets or credentials from Jenkins credential storage or AWS Secrets Manager, commands must be wrapped in `set +x` and `set -e` to guarantee sensitive strings are never echoed into the console output:
    ```groovy
    sh '''
        set +x
        # Retrieve sensitive token or secret
        SECRET_VAL=$(cat /run/secrets/token)
        # Execute protected operation
        set -x
    '''
    ```

---

## 3. Parallel Execution Standards
- **Declarative Parallel Block with `failFast`:**
  - Multi-service testing, linting, and image building must use native Declarative `parallel` syntax at the stage level:
    ```groovy
    stage('Parallel Build & Test') {
        failFast true
        parallel {
            stage('Build Service A') {
                steps { ... }
            }
            stage('Build Service B') {
                steps { ... }
            }
        }
    }
    ```
- **Prohibited Scripted Parallel:**
  - Scripted `parallel(map)` calls inside `script { ... }` blocks are strictly forbidden.

---

## 4. AWS SSM Command Dispatch & Remote Kubernetes Execution
When executing deployment or diagnostic tasks on remote Kubernetes nodes via `aws ssm send-command`:
1. **JSON Payload File Requirement:**
   - Command parameters must NEVER be embedded directly as inline shell string flags containing complex quotes.
   - Always write JSON payloads to a temporary file (`--parameters file:///tmp/ssm-params.json`) and delete the file immediately in a cleanup trap:
     ```bash
     cat << 'EOF' > /tmp/ssm-params.json
     {"commands":["export KUBECONFIG=/etc/kubernetes/admin.conf","kubectl get nodes"]}
     EOF
     COMMAND_ID=$(aws ssm send-command \
       --instance-ids "${TARGET_INSTANCE_ID}" \
       --document-name "AWS-RunShellScript" \
       --parameters file:///tmp/ssm-params.json \
       --query "Command.CommandId" \
       --output text)
     rm -f /tmp/ssm-params.json
     ```
2. **Kubeconfig Environment Initialization:**
   - All remote commands executing `kubectl` must prepend `export KUBECONFIG=/etc/kubernetes/admin.conf`.
3. **SSM Invocation Error Inspection:**
   - When polling `aws ssm get-command-invocation`, pipelines must inspect both `Status` and explicitly output `StandardErrorContent` upon failure to ensure actionable logs.

---

## 5. Post Actions & Rollback Guarding
- **Safe Rollback in `post { failure }`:**
  - In the event of a deployment failure, automated rollbacks must be guarded with `|| true` to prevent secondary cascading failures from blocking cleanup:
    ```groovy
    post {
        failure {
            sh '''
                echo "Deployment failed. Attempting automated rollback..."
                kubectl rollout undo deployment/frontend -n prod || true
                kubectl rollout undo deployment/task-service -n prod || true
            '''
        }
        cleanup {
            cleanWs()
        }
    }
    ```
