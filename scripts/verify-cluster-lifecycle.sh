#!/usr/bin/env bash
# End-to-end Kubernetes Operator lifecycle proof:
#   install -> non-root/RO-rootfs/metrics/health checks -> CR apply -> upgrade ->
#   rollback -> uninstall -> verify CRD & ModelDeployment (paid deployment) retained.
set -euo pipefail

CLUSTER_KIND="${1:?Usage: $0 <cluster-kind> <image-repo> <image-tag> [namespaced-only]}"
IMAGE_REPO="${2:?missing image repo}"
IMAGE_TAG="${3:?missing image tag}"
NAMESPACED_ONLY="${4:-false}"

RELEASE="fwdi-op-${CLUSTER_KIND}"
NAMESPACE="fwdi-system"
WORKLOAD_NS="fwdi-system"

echo "=== [${CLUSTER_KIND}] 1. Helm install (namespacedOnly=${NAMESPACED_ONLY}) ==="
helm upgrade --install "$RELEASE" ./charts/fwdi-deployments-operator \
  --namespace "$NAMESPACE" --create-namespace \
  --set image.repository="$IMAGE_REPO" \
  --set image.tag="$IMAGE_TAG" \
  --set image.pullPolicy=Never \
  --set rbac.namespacedOnly="$NAMESPACED_ONLY" \
  --set watchNamespace="$WORKLOAD_NS" \
  --set clusterUid="proof-${CLUSTER_KIND}" \
  --wait --timeout 120s

echo "=== [${CLUSTER_KIND}] 2. Verify non-root UID 65532, readOnlyRootFilesystem, no cluster-admin ==="
POD_NAME="$(kubectl -n "$NAMESPACE" get pods -l "app.kubernetes.io/instance=${RELEASE}" -o jsonpath='{.items[0].metadata.name}')"
RUN_AS_USER="$(kubectl -n "$NAMESPACE" get pod "$POD_NAME" -o jsonpath='{.spec.securityContext.runAsUser}')"
RUN_AS_NON_ROOT="$(kubectl -n "$NAMESPACE" get pod "$POD_NAME" -o jsonpath='{.spec.securityContext.runAsNonRoot}')"
RO_ROOTFS="$(kubectl -n "$NAMESPACE" get pod "$POD_NAME" -o jsonpath='{.spec.containers[0].securityContext.readOnlyRootFilesystem}')"
ALLOW_PRIV="$(kubectl -n "$NAMESPACE" get pod "$POD_NAME" -o jsonpath='{.spec.containers[0].securityContext.allowPrivilegeEscalation}')"
test "$RUN_AS_USER" = "65532"
test "$RUN_AS_NON_ROOT" = "true"
test "$RO_ROOTFS" = "true"
test "$ALLOW_PRIV" = "false"

if kubectl get clusterrolebindings -o jsonpath='{.items[*].roleRef.name}' | grep -qw "cluster-admin" && \
   kubectl get clusterrolebindings -o json | jq -e --arg sa "$RELEASE" '.items[] | select(.roleRef.name=="cluster-admin") | .subjects[]? | select(.name==$sa)' >/dev/null 2>&1; then
  echo "ERROR: operator ServiceAccount bound to cluster-admin" >&2
  exit 1
fi

echo "=== [${CLUSTER_KIND}] 3. Verify /healthz, /readyz, and /metrics ==="
kubectl -n "$NAMESPACE" port-forward "svc/${RELEASE}-metrics" 18081:8081 >/tmp/pf.log 2>&1 &
PF_PID=$!
trap 'kill "$PF_PID" 2>/dev/null || true' EXIT
sleep 2
curl -fsS http://127.0.0.1:18081/healthz | grep -q '"ok"'
curl -fsS http://127.0.0.1:18081/readyz | grep -q '"ok"'
curl -fsS http://127.0.0.1:18081/metrics | grep -q 'fwdi_operator_up 1'
curl -fsS http://127.0.0.1:18081/metrics | grep -q 'fwdi_operator_ready 1'
kill "$PF_PID" 2>/dev/null || true
trap - EXIT

echo "=== [${CLUSTER_KIND}] 4. Apply ForwardConnection & ModelDeployment (default deletionPolicy: Retain) ==="
cat <<'YAML' | kubectl -n "$WORKLOAD_NS" apply -f -
apiVersion: forward.fwdi.ai/v1alpha1
kind: ForwardConnection
metadata:
  name: proof-conn
spec:
  authMode: keylessKubernetesOidc
  clientId: svc_01proof000000000000000000
  gridUrl: https://bff.test.fwdi.ai
  authUrl: https://auth.test.fwdi.ai
---
apiVersion: forward.fwdi.ai/v1alpha1
kind: ModelDeployment
metadata:
  name: proof-model
spec:
  name: proof-model
  connectionRef: proof-conn
  modelId: open/qwen3.8-flash
  tier: serverless
  gpuCount: 1
  tensorParallelSize: 1
  deletionPolicy: Retain
YAML

kubectl -n "$WORKLOAD_NS" get modeldeployment proof-model -o jsonpath='{.spec.deletionPolicy}' | grep -qx 'Retain'

echo "=== [${CLUSTER_KIND}] 5. Helm upgrade (revision 2) preserves CRs and operator health ==="
helm upgrade "$RELEASE" ./charts/fwdi-deployments-operator \
  --namespace "$NAMESPACE" \
  --set image.repository="$IMAGE_REPO" \
  --set image.tag="$IMAGE_TAG" \
  --set image.pullPolicy=Never \
  --set rbac.namespacedOnly="$NAMESPACED_ONLY" \
  --set watchNamespace="$WORKLOAD_NS" \
  --set clusterUid="proof-${CLUSTER_KIND}-v2" \
  --wait --timeout 120s
kubectl -n "$WORKLOAD_NS" get modeldeployment proof-model >/dev/null

echo "=== [${CLUSTER_KIND}] 6. Helm rollback (revision 1) preserves CRs and operator health ==="
helm rollback "$RELEASE" 1 --namespace "$NAMESPACE" --wait --timeout 120s
kubectl -n "$WORKLOAD_NS" get modeldeployment proof-model >/dev/null

echo "=== [${CLUSTER_KIND}] 7. Helm uninstall preserves CRDs & ModelDeployment (paid deployments untouched) ==="
helm uninstall "$RELEASE" --namespace "$NAMESPACE" --wait
kubectl get crd modeldeployments.forward.fwdi.ai >/dev/null
kubectl get crd forwardconnections.forward.fwdi.ai >/dev/null
kubectl -n "$WORKLOAD_NS" get modeldeployment proof-model -o jsonpath='{.spec.modelId}' | grep -qx 'open/qwen3.8-flash'

echo "=== [${CLUSTER_KIND}] ALL LIFECYCLE PROOFS PASSED ==="
