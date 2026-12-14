---
name: deploy-k8s
description: Personal k8s deployment shortcuts.
metadata:
  id: deploy-k8s
  category: platform
  intended_audience: personal
  execution_context: local
  persona: ["developer"]
  version: "2.0.0"
---

# Deploy to K8s (Personal)

Personal override of the company deploy-k8s skill. Takes precedence over company
and group versions because personal has the highest priority (3).

## Steps

1. `kubectl config use-context my-personal-cluster`
2. `kubectl apply -f my-deployment.yaml`
