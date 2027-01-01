#!/usr/bin/env bash
# Scan rendered Helm manifests and packaged chart archives for internal codenames or tenant IDs.
set -euo pipefail

CHART_DIR="${1:-charts/fwdi-deployments-operator}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

helm lint "$CHART_DIR" --strict
helm template fwdi-op "$CHART_DIR" > "$TMP_DIR/rendered-cluster.yaml"
helm template fwdi-op "$CHART_DIR" \
  --set rbac.namespacedOnly=true \
  --set watchNamespace=fwdi-workloads \
  --set image.digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --set imagePullSecrets[0].name=private-regcred \
  --set proxy.httpsProxy=http://proxy.corp.internal:3128 \
  --set customCa.configMapName=corp-ca-bundle \
  --set serviceMonitor.enabled=true \
  --set datadog.env=test \
  > "$TMP_DIR/rendered-enterprise.yaml"
helm template fwdi-op "$CHART_DIR" \
  --set datadog.enabled=false \
  > "$TMP_DIR/rendered-no-dd.yaml"

# Assert security invariants on rendered templates.
grep -q 'runAsNonRoot: true' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'runAsUser: 65532' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'readOnlyRootFilesystem: true' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'allowPrivilegeEscalation: false' "$TMP_DIR/rendered-cluster.yaml"

# Assert Datadog Unified Service Tagging labels, env vars, and JSON log autodiscovery annotation.
grep -q 'tags.datadoghq.com/service: "fwdi-deployments-operator"' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'tags.datadoghq.com/env: "prod"' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'tags.datadoghq.com/version: "' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'ad.datadoghq.com/operator.logs:' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'name: DD_SERVICE' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'name: DD_ENV' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'name: DD_VERSION' "$TMP_DIR/rendered-cluster.yaml"
grep -q 'tags.datadoghq.com/env: "test"' "$TMP_DIR/rendered-enterprise.yaml"
if grep -qE 'tags\.datadoghq\.com/|ad\.datadoghq\.com/operator\.logs|DD_SERVICE' "$TMP_DIR/rendered-no-dd.yaml"; then
  echo "ERROR: datadog.enabled=false must omit Datadog UST labels, env vars, and log annotations" >&2
  exit 1
fi
if grep -qi 'cluster-admin' "$TMP_DIR/rendered-cluster.yaml" "$TMP_DIR/rendered-enterprise.yaml"; then
  echo "ERROR: chart must never reference cluster-admin" >&2
  exit 1
fi
grep -q 'kind: Role' "$TMP_DIR/rendered-enterprise.yaml"
if grep -q 'kind: ClusterRole' "$TMP_DIR/rendered-enterprise.yaml"; then
  echo "ERROR: namespacedOnly=true must not render ClusterRole" >&2
  exit 1
fi
grep -q '@sha256:0123456789abcdef' "$TMP_DIR/rendered-enterprise.yaml"
grep -q 'HTTPS_PROXY' "$TMP_DIR/rendered-enterprise.yaml"
grep -q 'SSL_CERT_FILE' "$TMP_DIR/rendered-enterprise.yaml"
grep -q 'private-regcred' "$TMP_DIR/rendered-enterprise.yaml"
grep -q 'kind: ServiceMonitor' "$TMP_DIR/rendered-enterprise.yaml"

# Assert Service metadata labels match ServiceMonitor selector so Prometheus actually scrapes metrics.
awk '/^kind: Service$/,/^---$/' "$TMP_DIR/rendered-enterprise.yaml" | grep -q 'app.kubernetes.io/name: fwdi-deployments-operator'
awk '/^kind: Service$/,/^---$/' "$TMP_DIR/rendered-enterprise.yaml" | grep -q 'app.kubernetes.io/instance: fwdi-op'

# Fail closed if any internal codename, account ID, issue ID, or retired brand/alias leaks into chart sources or rendered YAML.
LEAK_PATTERN='(forlex|oikos|axiom|ent-c050|lc-private-v2|213598696081|868017909494|793872273046|forlex\.cloud|forlex\.internal|forwardintelligence\.ai|ENG-[0-9]+)'
if grep -rniE "$LEAK_PATTERN" "$CHART_DIR" "$TMP_DIR/rendered-cluster.yaml" "$TMP_DIR/rendered-enterprise.yaml"; then
  echo "ERROR: internal name or account identifier leaked into Helm chart!" >&2
  exit 1
fi

echo "Chart lint, security invariants, enterprise feature templates, and leak scan passed."
