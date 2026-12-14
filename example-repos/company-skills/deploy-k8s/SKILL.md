---
name: deploy-k8s
description: Deploy applications to a Kubernetes cluster.
metadata:
  id: deploy-k8s
  category: platform
  intended_audience: platform-team
  execution_context: subagent
  persona: ["devops"]
  version: "1.0.0"
compatibility: Requires kubectl configured and appropriate RBAC permissions.
allowed-tools: Read Shell Write
---

# Deploy to K8s

Standard skill for deploying applications to a Kubernetes cluster.

## Steps

1. `kubectl config use-context <your-cluster>`
2. `kubectl apply -f your-deployment.yaml`
3. `kubectl rollout status deployment/your-app`
