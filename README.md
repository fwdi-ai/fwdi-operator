# Forward Intelligence Kubernetes Operator (`fwdi-deployments-operator`)

Official Rust (`kube`) Kubernetes Operator for declarative GitOps management of **Forward Intelligence** model deployments (`forward.fwdi.ai/v1alpha1`).

## Custom Resources

- **`ForwardConnection`** (`namespaced`): binds a namespace to a scoped Forward Service Account (`svc_*`) using keyless projected Kubernetes OIDC tokens (recommended) or a same-namespace Kubernetes Secret.
- **`ModelDeployment`** (`namespaced`): reconciles desired deployment spec (`modelId`, `tier`, `gpuCount`, `tensorParallelSize`, `labels`, `deletionPolicy`) against `https://bff.fwdi.ai/v1/deployments` using deterministic `externalId`, 24h `Idempotency-Key`, and `ETag` / `If-Match` optimistic concurrency. Default `deletionPolicy` is **`Retain`**.

## Install with Helm

```bash
helm upgrade --install fwdi-operator ./charts/fwdi-deployments-operator \
  --namespace fwdi-system --create-namespace
```

## Print CRDs / Verify Locally

```bash
cargo run -- --print-crds
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```
