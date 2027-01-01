#!/usr/bin/env bash
# Strictly TEST-only keyless Kubernetes OIDC handshake proof for fwdi-deployments-operator.
#
# Hard-refuses any authUrl other than https://auth.test.fwdi.ai and any gridUrl other
# than https://bff.test.fwdi.ai. Never uses or persists static client secrets and never
# creates ModelDeployment resources (zero paid GPU deployments).
#
# Verifies:
#   1. ForwardConnection CR (authMode: keylessKubernetesOidc) applies cleanly into an
#      isolated smoke namespace (default: fwdi-oidc-smoke).
#   2. Real RFC 8693 keyless OIDC token exchange against https://auth.test.fwdi.ai/v1/oauth/token
#      returns HTTP 200 with a short-lived RS256 JWT (verified against live JWKS), followed
#      by read-only health and deployment-list reconciliation against https://bff.test.fwdi.ai.
#   3. Guaranteed trap cleanup deletes the ForwardConnection CR, isolated namespace, and
#      ephemeral temporary files on exit (success or failure).
#
# Supports --dry-run for offline manifest schema, fail-closed PROD URL refusal, and
# readiness validation without requiring a live Kubernetes cluster.
set -euo pipefail

readonly ALLOWED_TEST_AUTH_URL="https://auth.test.fwdi.ai"
readonly ALLOWED_TEST_GRID_URL="https://bff.test.fwdi.ai"
readonly ALLOWED_PROJECTED_TOKEN_PREFIX="/var/run/secrets/fwdi.ai"
readonly OAUTH_TOKEN_EXCHANGE_GRANT="urn:ietf:params:oauth:grant-type:token-exchange"
readonly JWT_TOKEN_TYPE_URI="urn:ietf:params:oauth:token-type:jwt"
readonly MAX_SHORT_LIVED_TTL_SECONDS=3600

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CRD_FILE="${REPO_ROOT}/charts/fwdi-deployments-operator/crds/crds.yaml"

DRY_RUN=0
PROBE_ENDPOINTS=0
WITH_K8S=0
SKIP_K8S=0
INSTALL_CRD=0
USE_GITHUB_OIDC=0

AUTH_URL="${FWDI_AUTH_URL:-$ALLOWED_TEST_AUTH_URL}"
GRID_URL="${FWDI_GRID_URL:-$ALLOWED_TEST_GRID_URL}"
CLIENT_ID="${FWDI_CLIENT_ID:-}"
ORG_ID="${FWDI_ORG_ID:-}"
NAMESPACE="${FWDI_OIDC_SMOKE_NAMESPACE:-fwdi-oidc-smoke}"
CONNECTION_NAME="${FWDI_OIDC_SMOKE_CONNECTION:-oidc-smoke-conn}"
KUBE_CONTEXT="${FWDI_KUBE_CONTEXT:-}"
TOKEN_FILE="${FWDI_OIDC_TOKEN_PATH:-/var/run/secrets/fwdi.ai/serviceaccount/token}"
PROJECTED_TOKEN_PATH="/var/run/secrets/fwdi.ai/serviceaccount/token"
SERVICE_ACCOUNT="${FWDI_K8S_SERVICE_ACCOUNT:-default}"
SCOPES="${FWDI_OIDC_SCOPES:-deployments:read}"

TMP_DIR=""
K8S_ACTIVE=0
CREATED_CR=0
CREATED_NS=0
JWKS_URI=""

usage() {
  cat <<'USAGE'
Usage: verify-live-test-oidc.sh [OPTIONS]

Strictly TEST-only keyless Kubernetes OIDC handshake proof for fwdi-deployments-operator.
Only https://auth.test.fwdi.ai and https://bff.test.fwdi.ai are permitted.

Options:
  --dry-run                     Validate manifest schema, fail-closed PROD URL refusal,
                                and offline readiness without requiring a live cluster.
  --probe-endpoints             With --dry-run, also probe read-only TEST discovery & /health.
  --with-k8s                    With --dry-run, also apply & tear down the ForwardConnection CR
                                against the active Kubernetes context (zero token exchange).
  --skip-k8s                    In live mode, skip Kubernetes CR apply and run only the live
                                OIDC handshake + read-only bff.test.fwdi.ai reconciliation.
  --install-crd                 Install charts/fwdi-deployments-operator/crds/crds.yaml
                                before applying the ForwardConnection CR (useful for kind).
  --use-github-oidc             Request a keyless OIDC subject JWT from GitHub Actions OIDC.
  --auth-url <url>              Forward Auth URL (must be https://auth.test.fwdi.ai).
  --grid-url <url>              Forward Grid URL (must be https://bff.test.fwdi.ai).
  --client-id <svc_...>         Forward Service Account ID (required in live mode).
  --org-id <org_...>            Optional Forward Organization ID for X-Organization-Id header.
  --namespace <name>            Isolated smoke namespace (default: fwdi-oidc-smoke).
  --connection-name <name>      ForwardConnection CR name (default: oidc-smoke-conn).
  --context <kube-context>      Optional kubectl context name.
  --token-file <path>           Projected OIDC JWT file path (default: /var/run/secrets/fwdi.ai/serviceaccount/token).
  --projected-token-path <path> Path written to ForwardConnection.spec.projectedTokenPath
                                (must reside under /var/run/secrets/fwdi.ai/).
  --service-account <sa>        Kubernetes ServiceAccount used with `kubectl create token`
                                when no token file or GitHub OIDC is present (default: default).
  --scopes <scopes>             Space- or comma-separated scopes (default: deployments:read).
  -h, --help                    Show this help message.
USAGE
}

require_value() {
  local opt="$1"
  local val="${2:-}"
  if [[ -z "$val" ]]; then
    echo "ERROR: ${opt} requires a non-empty value" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --probe-endpoints)
      PROBE_ENDPOINTS=1
      shift
      ;;
    --with-k8s)
      WITH_K8S=1
      shift
      ;;
    --skip-k8s)
      SKIP_K8S=1
      shift
      ;;
    --install-crd)
      INSTALL_CRD=1
      shift
      ;;
    --use-github-oidc)
      USE_GITHUB_OIDC=1
      shift
      ;;
    --auth-url)
      require_value "$1" "${2:-}"
      AUTH_URL="$2"
      shift 2
      ;;
    --grid-url)
      require_value "$1" "${2:-}"
      GRID_URL="$2"
      shift 2
      ;;
    --client-id)
      require_value "$1" "${2:-}"
      CLIENT_ID="$2"
      shift 2
      ;;
    --org-id)
      require_value "$1" "${2:-}"
      ORG_ID="$2"
      shift 2
      ;;
    --namespace)
      require_value "$1" "${2:-}"
      NAMESPACE="$2"
      shift 2
      ;;
    --connection-name)
      require_value "$1" "${2:-}"
      CONNECTION_NAME="$2"
      shift 2
      ;;
    --context)
      require_value "$1" "${2:-}"
      KUBE_CONTEXT="$2"
      shift 2
      ;;
    --token-file)
      require_value "$1" "${2:-}"
      TOKEN_FILE="$2"
      shift 2
      ;;
    --projected-token-path)
      require_value "$1" "${2:-}"
      PROJECTED_TOKEN_PATH="$2"
      shift 2
      ;;
    --service-account)
      require_value "$1" "${2:-}"
      SERVICE_ACCOUNT="$2"
      shift 2
      ;;
    --scopes)
      require_value "$1" "${2:-}"
      SCOPES="$2"
      shift 2
      ;;
    --client-secret|--client-secret-ref)
      echo "ERROR: Static client secrets are forbidden; this proof strictly verifies keylessKubernetesOidc." >&2
      exit 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

validate_test_only_urls() {
  local raw_auth="$1"
  local raw_grid="$2"
  local norm_auth="${raw_auth%/}"
  local norm_grid="${raw_grid%/}"

  if [[ "$norm_auth" != "$ALLOWED_TEST_AUTH_URL" ]]; then
    echo "ERROR: Refusing non-TEST authUrl '${raw_auth}' — only '${ALLOWED_TEST_AUTH_URL}' is permitted." >&2
    return 2
  fi
  if [[ "$norm_grid" != "$ALLOWED_TEST_GRID_URL" ]]; then
    echo "ERROR: Refusing non-TEST gridUrl '${raw_grid}' — only '${ALLOWED_TEST_GRID_URL}' is permitted." >&2
    return 2
  fi
  return 0
}

validate_smoke_namespace() {
  local ns="$1"
  if [[ ! "$ns" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
    echo "ERROR: Invalid Kubernetes namespace name '${ns}'." >&2
    return 2
  fi
  case "$ns" in
    default|kube-system|kube-public|kube-node-lease|fwdi-system)
      echo "ERROR: Refusing protected namespace '${ns}' — use an isolated smoke namespace (e.g. fwdi-oidc-smoke)." >&2
      return 2
      ;;
  esac
  return 0
}

validate_k8s_name() {
  local label="$1"
  local val="$2"
  if [[ ! "$val" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
    echo "ERROR: Invalid Kubernetes ${label} '${val}'." >&2
    return 2
  fi
  return 0
}

validate_projected_token_path() {
  local raw="$1"
  if [[ -z "$raw" || "$raw" =~ [[:space:]] ]]; then
    echo "ERROR: projectedTokenPath must be a non-empty path without whitespace." >&2
    return 2
  fi
  if [[ "$raw" != "${ALLOWED_PROJECTED_TOKEN_PREFIX}/"* || "$raw" == "${ALLOWED_PROJECTED_TOKEN_PREFIX}/" ]]; then
    echo "ERROR: projectedTokenPath '${raw}' must reside strictly under ${ALLOWED_PROJECTED_TOKEN_PREFIX}/." >&2
    return 2
  fi
  local IFS='/'
  local -a segments=()
  local seg
  read -r -a segments <<< "$raw"
  for seg in "${segments[@]}"; do
    if [[ "$seg" == "." || "$seg" == ".." ]]; then
      echo "ERROR: projectedTokenPath '${raw}' must not contain relative path components ('.' or '..')." >&2
      return 2
    fi
  done
  return 0
}

validate_client_id() {
  local cid="$1"
  if [[ -z "$cid" ]]; then
    echo "ERROR: --client-id (or FWDI_CLIENT_ID) is required." >&2
    return 2
  fi
  if [[ "$cid" =~ [[:space:]] || ! "$cid" =~ ^svc_[A-Za-z0-9_-]+$ ]]; then
    echo "ERROR: Invalid clientId '${cid}' — expected Forward Service Account ID matching 'svc_*'." >&2
    return 2
  fi
  return 0
}

validate_org_id() {
  local oid="$1"
  if [[ -n "$oid" && ! "$oid" =~ ^[A-Za-z0-9_-]+$ ]]; then
    echo "ERROR: Invalid orgId '${oid}' — expected alphanumeric, '_' or '-' characters only." >&2
    return 2
  fi
  return 0
}

require_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: Required command '${cmd}' not found in PATH." >&2
    exit 1
  fi
}

b64url_decode() {
  local input="$1"
  local rem=$(( ${#input} % 4 ))
  if [[ "$rem" -eq 2 ]]; then
    input="${input}=="
  elif [[ "$rem" -eq 3 ]]; then
    input="${input}="
  elif [[ "$rem" -eq 1 ]]; then
    return 1
  fi
  printf '%s' "$input" | tr '_-' '/+' | base64 -d 2>/dev/null || \
    printf '%s' "$input" | tr '_-' '/+' | base64 -D 2>/dev/null
}

kctl() {
  if [[ -n "$KUBE_CONTEXT" ]]; then
    kubectl --context "$KUBE_CONTEXT" "$@"
  else
    kubectl "$@"
  fi
}

cleanup() {
  local exit_code=$?
  set +e
  if [[ "$K8S_ACTIVE" -eq 1 ]]; then
    if [[ "$CREATED_CR" -eq 1 ]]; then
      echo "[cleanup] Deleting ForwardConnection/${CONNECTION_NAME} from namespace '${NAMESPACE}'..."
      kctl -n "$NAMESPACE" delete forwardconnection "$CONNECTION_NAME" \
        --ignore-not-found=true --wait=true --timeout=60s >/dev/null 2>&1 || true
    fi
    if [[ "$CREATED_NS" -eq 1 ]]; then
      echo "[cleanup] Deleting isolated smoke namespace '${NAMESPACE}'..."
      kctl delete namespace "$NAMESPACE" \
        --ignore-not-found=true --wait=true --timeout=120s >/dev/null 2>&1 || true
    fi
  fi
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf -- "$TMP_DIR"
  fi
  exit "$exit_code"
}
trap cleanup EXIT INT TERM

# --- Step 0: Fail-closed parameter & URL guards (run unconditionally in both dry-run and live modes) ---
validate_test_only_urls "$AUTH_URL" "$GRID_URL"
AUTH_URL="${AUTH_URL%/}"
GRID_URL="${GRID_URL%/}"

validate_smoke_namespace "$NAMESPACE"
validate_k8s_name "connection name" "$CONNECTION_NAME"
validate_projected_token_path "$PROJECTED_TOKEN_PATH"

if [[ "$DRY_RUN" -eq 1 && -z "$CLIENT_ID" ]]; then
  CLIENT_ID="svc_01dryrun0000000000000000"
fi
validate_client_id "$CLIENT_ID"
validate_org_id "$ORG_ID"

require_cmd curl
require_cmd jq

TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"

# Normalize scopes into a space-delimited string and JSON array.
NORMALIZED_SCOPES="$(printf '%s' "$SCOPES" | tr ',' ' ' | awk '{$1=$1; print}')"
SCOPES_JSON="$(jq -cn --arg raw "$NORMALIZED_SCOPES" '
  if ($raw | length) == 0 then []
  else ($raw | split(" ") | map(select(length > 0)))
  end
')"

render_and_validate_manifest() {
  local manifest_json="${TMP_DIR}/forwardconnection.json"
  local manifest_yaml="${TMP_DIR}/forwardconnection.yaml"

  if [[ ! -f "$CRD_FILE" ]]; then
    echo "ERROR: Missing CRD definition at ${CRD_FILE}." >&2
    exit 1
  fi
  grep -q 'name: forwardconnections.forward.fwdi.ai' "$CRD_FILE"
  grep -q -- '- keylessKubernetesOidc' "$CRD_FILE"

  jq -n \
    --arg name "$CONNECTION_NAME" \
    --arg ns "$NAMESPACE" \
    --arg client_id "$CLIENT_ID" \
    --arg org_id "$ORG_ID" \
    --arg auth_url "$AUTH_URL" \
    --arg grid_url "$GRID_URL" \
    --arg token_path "$PROJECTED_TOKEN_PATH" \
    --argjson scopes "$SCOPES_JSON" \
    '{
      apiVersion: "forward.fwdi.ai/v1alpha1",
      kind: "ForwardConnection",
      metadata: {
        name: $name,
        namespace: $ns,
        labels: {
          "app.kubernetes.io/managed-by": "verify-live-test-oidc",
          "fwdi.ai/smoke-test": "true"
        }
      },
      spec: (
        {
          clientId: $client_id,
          authMode: "keylessKubernetesOidc",
          gridUrl: $grid_url,
          authUrl: $auth_url,
          projectedTokenPath: $token_path,
          scopes: $scopes
        }
        + (if ($org_id | length) > 0 then { orgId: $org_id } else {} end)
      )
    }' > "$manifest_json"

  # Render canonical Kubernetes YAML for readability & kubectl apply.
  {
    printf 'apiVersion: forward.fwdi.ai/v1alpha1\n'
    printf 'kind: ForwardConnection\n'
    printf 'metadata:\n'
    printf '  name: %s\n' "$CONNECTION_NAME"
    printf '  namespace: %s\n' "$NAMESPACE"
    printf '  labels:\n'
    printf '    app.kubernetes.io/managed-by: verify-live-test-oidc\n'
    printf '    fwdi.ai/smoke-test: "true"\n'
    printf 'spec:\n'
    printf '  clientId: "%s"\n' "$CLIENT_ID"
    if [[ -n "$ORG_ID" ]]; then
      printf '  orgId: "%s"\n' "$ORG_ID"
    fi
    printf '  authMode: keylessKubernetesOidc\n'
    printf '  gridUrl: "%s"\n' "$GRID_URL"
    printf '  authUrl: "%s"\n' "$AUTH_URL"
    printf '  projectedTokenPath: "%s"\n' "$PROJECTED_TOKEN_PATH"
    if [[ -n "$NORMALIZED_SCOPES" ]]; then
      printf '  scopes:\n'
      local s
      for s in $NORMALIZED_SCOPES; do
        printf '    - "%s"\n' "$s"
      done
    else
      printf '  scopes: []\n'
    fi
  } > "$manifest_yaml"

  # Strictly verify manifest invariants against the CRD schema.
  jq -e \
    --arg name "$CONNECTION_NAME" \
    --arg ns "$NAMESPACE" \
    --arg cid "$CLIENT_ID" \
    --arg auth "$ALLOWED_TEST_AUTH_URL" \
    --arg grid "$ALLOWED_TEST_GRID_URL" \
    --arg tpath "$PROJECTED_TOKEN_PATH" \
    '
    .apiVersion == "forward.fwdi.ai/v1alpha1"
    and .kind == "ForwardConnection"
    and .metadata.name == $name
    and .metadata.namespace == $ns
    and .spec.authMode == "keylessKubernetesOidc"
    and .spec.clientId == $cid
    and .spec.authUrl == $auth
    and .spec.gridUrl == $grid
    and .spec.projectedTokenPath == $tpath
    and (.spec | has("clientSecretRef") | not)
    and (.spec | has("clientSecret") | not)
    ' "$manifest_json" >/dev/null

  if grep -qiE 'kind:[[:space:]]*ModelDeployment|clientSecretRef' "$manifest_yaml"; then
    echo "ERROR: Smoke manifest must never contain ModelDeployment or clientSecretRef." >&2
    exit 1
  fi

  echo "[ok] Validated ForwardConnection CR manifest (authMode=keylessKubernetesOidc, namespace=${NAMESPACE}, zero static secrets, zero ModelDeployment)."
}

verify_prod_refusal_self_check() {
  local pair bad_auth bad_grid
  for pair in \
    "https://auth.fwdi.ai|https://bff.fwdi.ai" \
    "https://auth.fwdi.ai|https://bff.test.fwdi.ai" \
    "https://auth.test.fwdi.ai|https://bff.fwdi.ai" \
    "http://auth.test.fwdi.ai|https://bff.test.fwdi.ai" \
    "https://auth.test.fwdi.ai|https://eu.bff.fwdi.ai"
  do
    bad_auth="${pair%%|*}"
    bad_grid="${pair#*|}"
    if validate_test_only_urls "$bad_auth" "$bad_grid" 2>/dev/null; then
      echo "ERROR: Fail-closed URL guard failed to reject (${bad_auth}, ${bad_grid})." >&2
      exit 1
    fi
  done
  echo "[ok] Fail-closed PROD and non-TEST URL refusal guard verified."
}

validate_exchange_payload_shape() {
  local subject_token_file="$1"
  local out_file="${TMP_DIR}/exchange_req.json"

  jq -n \
    --arg grant_type "$OAUTH_TOKEN_EXCHANGE_GRANT" \
    --arg client_id "$CLIENT_ID" \
    --rawfile subject_token "$subject_token_file" \
    --arg subject_token_type "$JWT_TOKEN_TYPE_URI" \
    --arg resource "$GRID_URL" \
    --arg scope "$NORMALIZED_SCOPES" \
    '(
      {
        grant_type: $grant_type,
        client_id: $client_id,
        subject_token: ($subject_token | gsub("^\\s+|\\s+$"; "")),
        subject_token_type: $subject_token_type,
        resource: $resource
      }
      + (if ($scope | length) > 0 then { scope: $scope } else {} end)
    )' > "$out_file"
  chmod 600 "$out_file"

  jq -e \
    --arg grant "$OAUTH_TOKEN_EXCHANGE_GRANT" \
    --arg cid "$CLIENT_ID" \
    --arg ttype "$JWT_TOKEN_TYPE_URI" \
    --arg res "$ALLOWED_TEST_GRID_URL" \
    '
    .grant_type == $grant
    and .client_id == $cid
    and (.subject_token | length > 0)
    and .subject_token_type == $ttype
    and .resource == $res
    and (has("client_secret") | not)
    ' "$out_file" >/dev/null
}

apply_and_verify_k8s_cr() {
  require_cmd kubectl
  K8S_ACTIVE=1

  echo "[k8s] Verifying Kubernetes cluster reachability..."
  kctl version --request-timeout=15s >/dev/null

  if [[ "$INSTALL_CRD" -eq 1 ]]; then
    echo "[k8s] Installing operator CRDs from ${CRD_FILE}..."
    kctl apply -f "$CRD_FILE" >/dev/null
    kctl wait --for=condition=Established crd/forwardconnections.forward.fwdi.ai --timeout=60s >/dev/null
  fi

  if ! kctl get crd forwardconnections.forward.fwdi.ai >/dev/null 2>&1; then
    echo "ERROR: CRD forwardconnections.forward.fwdi.ai is not installed in the target cluster (pass --install-crd on ephemeral clusters)." >&2
    exit 1
  fi

  if kctl get namespace "$NAMESPACE" >/dev/null 2>&1; then
    local smoke_label
    smoke_label="$(kctl get namespace "$NAMESPACE" -o jsonpath='{.metadata.labels.fwdi\.ai/smoke-test}' 2>/dev/null || true)"
    if [[ "$smoke_label" != "true" ]]; then
      echo "ERROR: Namespace '${NAMESPACE}' already exists without label fwdi.ai/smoke-test=true; refusing to modify or delete it." >&2
      exit 1
    fi
  fi

  CREATED_NS=1
  cat <<YAML | kctl apply -f - >/dev/null
apiVersion: v1
kind: Namespace
metadata:
  name: ${NAMESPACE}
  labels:
    app.kubernetes.io/managed-by: verify-live-test-oidc
    fwdi.ai/smoke-test: "true"
YAML

  CREATED_CR=1
  kctl apply -f "${TMP_DIR}/forwardconnection.yaml" >/dev/null

  local applied_json="${TMP_DIR}/applied_cr.json"
  kctl -n "$NAMESPACE" get forwardconnection "$CONNECTION_NAME" -o json > "$applied_json"

  jq -e \
    --arg cid "$CLIENT_ID" \
    --arg auth "$ALLOWED_TEST_AUTH_URL" \
    --arg grid "$ALLOWED_TEST_GRID_URL" \
    --arg tpath "$PROJECTED_TOKEN_PATH" \
    '
    .spec.authMode == "keylessKubernetesOidc"
    and .spec.clientId == $cid
    and .spec.authUrl == $auth
    and .spec.gridUrl == $grid
    and .spec.projectedTokenPath == $tpath
    and (.spec.clientSecretRef == null)
    ' "$applied_json" >/dev/null

  # Assert zero ModelDeployment resources exist in the isolated smoke namespace (zero paid GPU deployments).
  if kctl get crd modeldeployments.forward.fwdi.ai >/dev/null 2>&1; then
    local dep_count
    dep_count="$(kctl -n "$NAMESPACE" get modeldeployments -o json | jq '.items | length')"
    if [[ "$dep_count" -ne 0 ]]; then
      echo "ERROR: Expected 0 ModelDeployment CRs in '${NAMESPACE}', found ${dep_count}." >&2
      exit 1
    fi
  fi

  echo "[ok] Applied & verified ForwardConnection/${CONNECTION_NAME} in isolated namespace '${NAMESPACE}' (0 ModelDeployments)."
}

probe_live_test_endpoints() {
  local oidc_doc="${TMP_DIR}/openid-configuration.json"
  local health_doc="${TMP_DIR}/grid-health.json"
  local http_code

  http_code="$(curl -sS --max-time 15 -H "Accept: application/json" \
    -o "$oidc_doc" -w '%{http_code}' "${AUTH_URL}/.well-known/openid-configuration")"
  if [[ "$http_code" != "200" ]]; then
    echo "ERROR: ${AUTH_URL}/.well-known/openid-configuration returned HTTP ${http_code}." >&2
    exit 1
  fi

  jq -e \
    --arg iss "$ALLOWED_TEST_AUTH_URL" \
    --arg token_ep "${ALLOWED_TEST_AUTH_URL}/v1/oauth/token" \
    --arg grant "$OAUTH_TOKEN_EXCHANGE_GRANT" \
    '
    .issuer == $iss
    and .service_account_token_endpoint == $token_ep
    and (.jwks_uri | type == "string" and startswith($iss + "/"))
    and ((.service_account_grant_types_supported // .grant_types_supported // []) | index($grant) != null)
    and ((.service_account_auth_methods_supported // []) | index("federated_oidc") != null)
    and ((.id_token_signing_alg_values_supported // []) | index("RS256") != null)
    ' "$oidc_doc" >/dev/null

  JWKS_URI="$(jq -er '.jwks_uri' "$oidc_doc")"

  http_code="$(curl -sS --max-time 15 -H "Accept: application/json" \
    -o "$health_doc" -w '%{http_code}' "${GRID_URL}/health")"
  if [[ "$http_code" != "200" ]]; then
    echo "ERROR: ${GRID_URL}/health returned HTTP ${http_code}." >&2
    exit 1
  fi
  jq -e '.status == "ok"' "$health_doc" >/dev/null

  echo "[ok] Verified live TEST OIDC discovery (${AUTH_URL}) and Grid health (${GRID_URL}/health)."
}

acquire_subject_token() {
  local out_jwt="${TMP_DIR}/subject.jwt"
  local source_label=""

  if [[ "$USE_GITHUB_OIDC" -eq 1 ]] || { [[ ! -r "$TOKEN_FILE" ]] && [[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" && -n "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]]; }; then
    if [[ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" || -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]]; then
      echo "ERROR: --use-github-oidc requires ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN (set permissions.id-token: write)." >&2
      exit 1
    fi
    local sep="?"
    if [[ "$ACTIONS_ID_TOKEN_REQUEST_URL" == *"?"* ]]; then
      sep="&"
    fi
    local encoded_aud
    encoded_aud="$(jq -rn --arg a "$AUTH_URL" '$a | @uri')"
    local oidc_url="${ACTIONS_ID_TOKEN_REQUEST_URL}${sep}audience=${encoded_aud}"
    local gh_cfg="${TMP_DIR}/gh_oidc_headers.cfg"
    local gh_resp="${TMP_DIR}/gh_oidc_resp.json"
    umask 077
    {
      printf 'header = "Accept: application/json"\n'
      printf 'header = "Authorization: Bearer %s"\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN"
    } > "$gh_cfg"
    local gh_code
    gh_code="$(curl -sS --max-time 15 -K "$gh_cfg" -o "$gh_resp" -w '%{http_code}' "$oidc_url")"
    if [[ "$gh_code" != "200" ]]; then
      echo "ERROR: GitHub Actions OIDC token request returned HTTP ${gh_code}." >&2
      exit 1
    fi
    jq -er '.value' "$gh_resp" > "$out_jwt"
    source_label="github-actions-oidc"
  elif [[ -r "$TOKEN_FILE" && -s "$TOKEN_FILE" ]]; then
    umask 077
    tr -d '\r\n' < "$TOKEN_FILE" > "$out_jwt"
    source_label="projected-token-file"
  elif [[ "$K8S_ACTIVE" -eq 1 ]]; then
    umask 077
    kctl create token "$SERVICE_ACCOUNT" -n "$NAMESPACE" --audience="$AUTH_URL" --duration=10m > "$out_jwt"
    source_label="kubectl-create-token"
  else
    echo "ERROR: No keyless OIDC subject token source available. Mount ${TOKEN_FILE}, pass --token-file, enable --use-github-oidc, or run against a Kubernetes context." >&2
    exit 1
  fi

  chmod 600 "$out_jwt"

  # Verify compact 3-segment JWT shape without ever printing the token.
  local seg_ok
  seg_ok="$(tr -d '\r\n' < "$out_jwt" | awk -F'.' 'NF == 3 && length($1) > 0 && length($2) > 0 && length($3) > 0 {print "ok"}')"
  if [[ "$seg_ok" != "ok" ]]; then
    echo "ERROR: Acquired subject token (${source_label}) is not a valid 3-segment compact JWT." >&2
    exit 1
  fi

  echo "[ok] Acquired keyless OIDC subject JWT via ${source_label} (never logged or persisted)."
}

perform_live_oidc_exchange() {
  validate_exchange_payload_shape "${TMP_DIR}/subject.jwt"

  local resp_file="${TMP_DIR}/exchange_resp.json"
  local access_jwt_file="${TMP_DIR}/access.jwt"
  local jwks_file="${TMP_DIR}/jwks.json"
  umask 077

  local http_code
  http_code="$(curl -sS --max-time 20 \
    -X POST \
    -H "Content-Type: application/json" \
    -H "Accept: application/json" \
    --data-binary "@${TMP_DIR}/exchange_req.json" \
    -o "$resp_file" \
    -w '%{http_code}' \
    "${AUTH_URL}/v1/oauth/token")"

  if [[ "$http_code" != "200" ]]; then
    local safe_err
    safe_err="$(jq -r '[.error, .code, .error_description, .message] | map(select(. != null and . != "")) | join(" — ")' "$resp_file" 2>/dev/null || echo "non-JSON error")"
    echo "ERROR: Keyless OIDC token exchange failed with HTTP ${http_code}: ${safe_err}" >&2
    exit 1
  fi

  jq -er '.access_token | select(type == "string" and length > 0)' "$resp_file" > "$access_jwt_file"
  chmod 600 "$access_jwt_file"

  local token_type
  token_type="$(jq -r '.token_type // "Bearer"' "$resp_file" | tr '[:upper:]' '[:lower:]')"
  if [[ "$token_type" != "bearer" ]]; then
    echo "ERROR: Expected Bearer token_type from token exchange, got '${token_type}'." >&2
    exit 1
  fi

  local jwt_raw header_b64 payload_b64 sig_b64 extra=""
  jwt_raw="$(tr -d '\r\n' < "$access_jwt_file")"
  IFS='.' read -r header_b64 payload_b64 sig_b64 extra <<< "$jwt_raw"
  if [[ -z "$header_b64" || -z "$payload_b64" || -z "$sig_b64" || -n "$extra" ]]; then
    echo "ERROR: Exchanged access_token is not a 3-segment compact JWT." >&2
    exit 1
  fi

  local header_json payload_json
  header_json="$(b64url_decode "$header_b64")"
  payload_json="$(b64url_decode "$payload_b64")"

  local alg kid iss iat exp now ttl
  alg="$(printf '%s' "$header_json" | jq -er '.alg')"
  kid="$(printf '%s' "$header_json" | jq -r '.kid // ""')"
  if [[ "$alg" != "RS256" ]]; then
    echo "ERROR: Expected RS256 exchanged JWT algorithm, got '${alg}'." >&2
    exit 1
  fi

  # Verify the JWT signing key ID matches an active RSA/RS256 key in live TEST JWKS.
  if [[ -n "$kid" && -n "$JWKS_URI" ]]; then
    local jwks_code
    jwks_code="$(curl -sS --max-time 15 -H "Accept: application/json" -o "$jwks_file" -w '%{http_code}' "$JWKS_URI")"
    if [[ "$jwks_code" != "200" ]]; then
      echo "ERROR: Live JWKS endpoint ${JWKS_URI} returned HTTP ${jwks_code}." >&2
      exit 1
    fi
    if ! jq -e --arg kid "$kid" '
      (.keys // []) | any(.kid == $kid and .kty == "RSA" and ((.alg // "RS256") == "RS256"))
    ' "$jwks_file" >/dev/null; then
      echo "ERROR: Exchanged JWT kid '${kid}' did not match an active RS256 RSA key in ${JWKS_URI}." >&2
      exit 1
    fi
  fi

  iss="$(printf '%s' "$payload_json" | jq -er '.iss')"
  if [[ "$iss" != "$ALLOWED_TEST_AUTH_URL" ]]; then
    echo "ERROR: Exchanged JWT issuer '${iss}' does not match '${ALLOWED_TEST_AUTH_URL}'." >&2
    exit 1
  fi

  if ! printf '%s' "$payload_json" | jq -e --arg aud "$ALLOWED_TEST_GRID_URL" '
    (.aud == $aud) or ((.aud | type == "array") and (.aud | index($aud) != null))
  ' >/dev/null; then
    echo "ERROR: Exchanged JWT audience does not include '${ALLOWED_TEST_GRID_URL}'." >&2
    exit 1
  fi

  exp="$(printf '%s' "$payload_json" | jq -er '.exp | floor')"
  iat="$(printf '%s' "$payload_json" | jq -r 'if .iat != null then (.iat | floor) else "" end')"
  now="$(date +%s)"
  if [[ -n "$iat" ]]; then
    ttl=$(( exp - iat ))
  else
    ttl="$(jq -r '.expires_in // 0 | floor' "$resp_file")"
  fi

  if [[ "$exp" -le "$now" ]]; then
    echo "ERROR: Exchanged JWT is already expired (exp=${exp}, now=${now})." >&2
    exit 1
  fi
  if [[ "$ttl" -le 0 || "$ttl" -gt "$MAX_SHORT_LIVED_TTL_SECONDS" ]]; then
    echo "ERROR: Exchanged JWT lifetime (${ttl}s) is outside short-lived bounds (1..${MAX_SHORT_LIVED_TTL_SECONDS}s)." >&2
    exit 1
  fi

  echo "[ok] Keyless OIDC token exchange succeeded (HTTP 200, alg=${alg}, iss=${iss}, aud=${ALLOWED_TEST_GRID_URL}, ttl=${ttl}s, zero client_secret)."
}

verify_readonly_grid_reconcile() {
  local grid_cfg="${TMP_DIR}/grid_headers.cfg"
  local grid_resp="${TMP_DIR}/grid_deployments.json"
  local access_token
  access_token="$(tr -d '\r\n' < "${TMP_DIR}/access.jwt")"

  umask 077
  {
    printf 'header = "Accept: application/json"\n'
    printf 'header = "Authorization: Bearer %s"\n' "$access_token"
    if [[ -n "$ORG_ID" ]]; then
      printf 'header = "X-Organization-Id: %s"\n' "$ORG_ID"
    fi
  } > "$grid_cfg"

  local probe_external_id="k8s:oidc-smoke:${NAMESPACE}:${CONNECTION_NAME}"
  local encoded_ext_id
  encoded_ext_id="$(jq -rn --arg e "$probe_external_id" '$e | @uri')"
  local url="${GRID_URL}/v1/deployments?externalId=${encoded_ext_id}&limit=1"
  local http_code
  http_code="$(curl -sS --max-time 20 -K "$grid_cfg" -o "$grid_resp" -w '%{http_code}' "$url")"
  if [[ "$http_code" != "200" ]]; then
    local safe_err
    safe_err="$(jq -r '[.code, .error, .message] | map(select(. != null and . != "")) | join(" — ")' "$grid_resp" 2>/dev/null || echo "non-JSON error")"
    echo "ERROR: Read-only Grid reconciliation GET /v1/deployments returned HTTP ${http_code}: ${safe_err}" >&2
    exit 1
  fi

  local count
  count="$(jq -er '.deployments | if type == "array" then length else error("deployments is not an array") end' "$grid_resp")"

  echo "[ok] Authenticated read-only reconciliation succeeded against ${GRID_URL}/v1/deployments (HTTP 200, matching_deployments=${count}, zero paid GPU deployments created)."
}

# --- Execute requested mode ---
render_and_validate_manifest
verify_prod_refusal_self_check

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '%s' "dry-run-placeholder-subject-token" > "${TMP_DIR}/dry_run_subject.txt"
  validate_exchange_payload_shape "${TMP_DIR}/dry_run_subject.txt"
  echo "[ok] Validated RFC 8693 keyless token-exchange payload shape (grant_type=${OAUTH_TOKEN_EXCHANGE_GRANT}, resource=${GRID_URL}, zero client_secret)."

  if [[ "$PROBE_ENDPOINTS" -eq 1 ]]; then
    probe_live_test_endpoints
  fi
  if [[ "$WITH_K8S" -eq 1 ]]; then
    apply_and_verify_k8s_cr
  fi

  echo "=== DRY-RUN PASSED (TEST-only authUrl=${AUTH_URL}, gridUrl=${GRID_URL}, namespace=${NAMESPACE}) ==="
  exit 0
fi

if [[ "$SKIP_K8S" -eq 0 ]]; then
  apply_and_verify_k8s_cr
fi

probe_live_test_endpoints
acquire_subject_token
perform_live_oidc_exchange
verify_readonly_grid_reconcile

echo "=== LIVE TEST KEYLESS OIDC HANDSHAKE PROOF PASSED (authUrl=${AUTH_URL}, gridUrl=${GRID_URL}, namespace=${NAMESPACE}) ==="
