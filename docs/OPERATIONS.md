# Operations, Security & Dedicated Cluster Guide

## 1. Verifying Signed OCI Chart and Container Images

Every release publishes a digest-pinned OCI Helm chart and multi-arch distroless container image to GitHub Container Registry (`ghcr.io/fwdi-ai`), signed via **Sigstore Cosign keyless OIDC** tied strictly to `.github/workflows/release.yml` in `fwdi-ai/fwdi-operator`:

```bash
# Verify the OCI Helm chart signature before installing
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/fwdi-ai/fwdi-operator/\.github/workflows/release\.yml@refs/tags/v' \
  ghcr.io/fwdi-ai/charts/fwdi-deployments-operator:0.1.4

# Verify the immutable container image signature by digest
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/fwdi-ai/fwdi-operator/\.github/workflows/release\.yml@refs/tags/v' \
  ghcr.io/fwdi-ai/fwdi-deployments-operator@sha256:<digest>
```

## 2. Security Posture

- Runs as non-root UID/GID `65532` (`gcr.io/distroless/cc-debian13:nonroot`, built on matching `rust:1-slim-trixie` for native `linux/amd64` + `linux/arm64` ABI parity) with `seccompProfile.type: RuntimeDefault`.
- `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and all Linux capabilities dropped (`drop: [ALL]`).
- Least-privilege RBAC (`forward.fwdi.ai` CRDs + status subresources, `secrets: [get]`, `events: [create, patch]`) — never requires `cluster-admin`.
- `ForwardConnection.spec.projectedTokenPath` is strictly confined to `/var/run/secrets/fwdi.ai/` (blocking reads of the operator's own Kubernetes API ServiceAccount token), and `gridUrl`/`authUrl` require `https://`.
- CRDs carry `"helm.sh/resource-policy": keep` and `ModelDeployment` defaults to `deletionPolicy: Retain`, so `helm upgrade`, `helm rollback`, and `helm uninstall` never delete paid Forward deployments unless a user explicitly sets `deletionPolicy: Delete` and deletes the CR.

## 3. Enterprise Networking (Proxies, Private Registries, Custom CA)

```bash
helm upgrade --install fwdi-operator \
  oci://ghcr.io/fwdi-ai/charts/fwdi-deployments-operator --version 0.1.4 \
  --namespace fwdi-system --create-namespace \
  --set image.repository=registry.corp.example/fwdi/fwdi-deployments-operator \
  --set image.digest=sha256:<verified-digest> \
  --set imagePullSecrets[0].name=corp-registry-secret \
  --set proxy.httpsProxy=http://proxy.corp.example:3128 \
  --set customCa.configMapName=corp-root-ca \
  --set customCa.key=ca.crt
```

## 4. Health, Metrics & Recommended Prometheus Alerts

The operator serves `/healthz`, `/readyz`, and Prometheus `/metrics` on port `8081` (`service.port`). Enable `serviceMonitor.enabled=true` when running Prometheus Operator.

Recommended alert rules:

```yaml
groups:
  - name: fwdi-deployments-operator
    rules:
      - alert: FwdiOperatorDown
        expr: absent(fwdi_operator_up == 1)
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "Forward Intelligence operator metrics endpoint is unreachable"
      - alert: FwdiOperatorNotReady
        expr: kube_deployment_status_replicas_available{deployment=~".*fwdi.*operator.*"} < 1
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "Forward Intelligence operator has zero available replicas"
      - alert: FwdiOperatorCrashLooping
        expr: increase(kube_pod_container_status_restarts_total{container="operator",namespace="fwdi-system"}[15m]) >= 3
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Forward Intelligence operator restarted >= 3 times in 15m"
      - alert: FwdiOperatorMemoryNearLimit
        expr: |
          container_memory_working_set_bytes{container="operator",namespace="fwdi-system"}
          / kube_pod_container_resource_limits{container="operator",resource="memory",namespace="fwdi-system"} > 0.85
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "Forward Intelligence operator memory usage exceeds 85% of limit"
```

## 5. Forward Dedicated Clusters — Deployment Decision

Forward dedicated clusters restrict arbitrary cluster-scoped RBAC and CRD installation by tenants.
**Recorded architectural decision:**

1. **Managed Add-On Delivery (Recommended Default):** Forward dedicated clusters deliver `fwdi-deployments-operator` (and its `forward.fwdi.ai/v1alpha1` CRDs) through the Forward Managed Add-On Catalog (`fwdi-deployments-operator` add-on), with cluster-level service-account OIDC federation enabled explicitly via the dedicated cluster opt-in toggle.
2. **Restricted Customer Helm Chart Mode:** When installed directly by a tenant into a dedicated namespace where CRDs are pre-installed by the platform, pass `--skip-crds --set rbac.namespacedOnly=true --set watchNamespace=<tenant-namespace>` so the chart creates only a namespace-scoped `Role` and `RoleBinding` with zero cluster-wide permissions.
