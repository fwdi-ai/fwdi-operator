# Forward Intelligence Kubernetes Operator (`fwdi-deployments-operator`)

Official Rust (`kube`) Kubernetes Operator for declarative GitOps management of **Forward Intelligence** model deployments (`forward.fwdi.ai/v1alpha1`).

Version **0.1.4** targets Forward Public API **v1** (`1.0.0-alpha.1` conformance contract).

## Custom Resources

- **`ForwardConnection`** (`namespaced`): binds a namespace to a scoped Forward Service Account (`svc_*`) using keyless projected Kubernetes OIDC tokens (recommended) or a same-namespace Kubernetes Secret.
- **`ModelDeployment`** (`namespaced`): reconciles desired deployment spec (`modelId`, `tier`, `gpuCount`, `tensorParallelSize`, `storage`, `placement`, `objective`, `sla`, `servingTopology`, `sessionAffinity`, `fastStart`, `labels`, `deletionPolicy`) against `https://bff.fwdi.ai/v1/deployments` using deterministic `externalId`, 24h `Idempotency-Key`, and `ETag` / `If-Match` optimistic concurrency. Default `deletionPolicy` is **`Retain`**.

## Install Signed OCI Helm Chart

```bash
# 1. Verify chart signature with Sigstore Cosign
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/fwdi-ai/fwdi-operator/\.github/workflows/release\.yml@refs/tags/v' \
  ghcr.io/fwdi-ai/charts/fwdi-deployments-operator:0.1.4

# 2. Install into fwdi-system (digest-pinned distroless non-root image)
helm upgrade --install fwdi-operator \
  oci://ghcr.io/fwdi-ai/charts/fwdi-deployments-operator --version 0.1.4 \
  --namespace fwdi-system --create-namespace
```

For restricted clusters or **Forward Dedicated Clusters** (zero cluster-scoped RBAC), install with `rbac.namespacedOnly=true`:

```bash
helm upgrade --install fwdi-operator \
  oci://ghcr.io/fwdi-ai/charts/fwdi-deployments-operator --version 0.1.4 \
  --namespace my-workloads --create-namespace --skip-crds \
  --set rbac.namespacedOnly=true \
  --set watchNamespace=my-workloads
```

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for Cosign image verification, private registries, HTTP/HTTPS proxies, custom CA bundles, Prometheus alerting rules, and the Forward Dedicated Cluster deployment decision.

## Verify Locally

```bash
cargo run -- --print-crds
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
bash scripts/scan-chart-leaks.sh
```
