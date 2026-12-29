# Working in `fwdi-ai/fwdi-operator`

Standalone Apache-2.0 repository for **`fwdi-deployments-operator`** — the official Rust (`kube-rs`) Kubernetes Operator and signed OCI Helm chart for declarative GitOps management of Forward Intelligence deployments (`forward.fwdi.ai/v1alpha1`).

## Repository Topology & Architectural Contracts

- **Umbrella superproject:** Mounted at `services/operator` (`L2-forward-vertical`, public, `branch = .`) in `fwdi-ai/workspace`. Keep `test` and `main` aligned with superproject gitlinks.
- **Custom resources:** `ForwardConnection` (keyless projected Kubernetes OIDC tokens or same-namespace Secret) and `ModelDeployment` (reconciling against `https://bff.fwdi.ai/v1/deployments` with deterministic `externalId`, 24h `Idempotency-Key`, `ETag`/`If-Match`, and default `deletionPolicy: Retain`).
- **SDK & contract alignment:** Consumes `fwdi-client` from `fwdi-ai/fwdi-rs` and aligns with the public OpenAPI v1 contract (`fwdi-ai/fwdi-openapi`).
- **Public OSS hygiene:** Never commit internal issue IDs, customer identifiers, private infrastructure hostnames, or credentials.

## Branch & Promotion Policy

- Feature PRs target **`test`** (`--base test`). Start from `fwdi-ai/workspace` with `make branch MODULE=operator BRANCH=feat/<topic>` and publish via `uv run python scripts/dev/submodule_pull_request.py --submodule operator --title "<conventional title>" --ready`.
- Release PRs promote accepted `test` commits to **`main`** (`--base main`), then tag `vX.Y.Z` to trigger signed OCI chart and multi-arch container publication.
- Never push directly to `test` or `main` or bypass branch rulesets.

## Planning & Estimation

- Anchor all plans and sequencing to **milestones** and their hierarchy (Initiative → Project → Milestone → Parent issue → Sub-issue) — never calendar days or weeks.

## Local Quality Gate

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
bash scripts/scan-chart-leaks.sh
```

CI additionally verifies full install/security/metrics/upgrade/rollback/uninstall retention proofs on both `kind` (`namespacedOnly=false`) and `k3s` (`namespacedOnly=true`).
