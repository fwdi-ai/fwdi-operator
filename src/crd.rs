use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FINALIZER_NAME: &str = "forward.fwdi.ai/finalizer";
pub const MANAGED_BY_LABEL_KEY: &str = "managed-by";
pub const MANAGED_BY_LABEL_VAL: &str = "fwdi-deployments-operator";

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ConnectionAuthMode {
    KeylessKubernetesOidc,
    ClientSecretRef,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecretKeyRef {
    /// Name of a Kubernetes Secret in the SAME namespace as this ForwardConnection.
    pub name: String,
    /// Key inside the Secret storing the `fwsa_*` client secret.
    #[serde(default = "default_secret_key")]
    pub key: String,
}

fn default_secret_key() -> String {
    "client_secret".to_string()
}

fn default_grid_url() -> String {
    "https://bff.fwdi.ai".to_string()
}

fn default_auth_url() -> String {
    "https://auth.fwdi.ai".to_string()
}

fn default_projected_token_path() -> String {
    "/var/run/secrets/fwdi.ai/serviceaccount/token".to_string()
}

#[derive(CustomResource, Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "forward.fwdi.ai",
    version = "v1alpha1",
    kind = "ForwardConnection",
    plural = "forwardconnections",
    namespaced,
    status = "ForwardConnectionStatus",
    shortname = "fwconn"
)]
#[serde(rename_all = "camelCase")]
pub struct ForwardConnectionSpec {
    /// Forward Service Account ID (`svc_*`).
    pub client_id: String,
    /// Optional Forward organization ID (`org_*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// Authentication mode (defaults to keyless projected Kubernetes OIDC token).
    pub auth_mode: ConnectionAuthMode,
    /// Forward Control Plane base URL (`https://bff.fwdi.ai` or `https://bff.test.fwdi.ai`).
    #[serde(default = "default_grid_url")]
    pub grid_url: String,
    /// Forward Auth / OAuth 2.1 token exchange URL (`https://auth.fwdi.ai`).
    #[serde(default = "default_auth_url")]
    pub auth_url: String,
    /// Same-namespace Kubernetes Secret reference when `authMode == clientSecretRef`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<SecretKeyRef>,
    /// Projected Kubernetes ServiceAccount JWT path when `authMode == keylessKubernetesOidc`.
    #[serde(default = "default_projected_token_path")]
    pub projected_token_path: String,
    /// Optional scopes requested during token exchange (attenuated subset of SA scopes).
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    pub r#type: String,
    pub status: String,
    pub reason: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_transition_time: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForwardConnectionStatus {
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_authenticated_at: Option<String>,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub enum DeletionPolicy {
    /// Leave the remote Forward deployment running when the Kubernetes CR is deleted (safe default).
    #[default]
    Retain,
    /// Delete the remote Forward deployment when the Kubernetes CR is deleted.
    Delete,
}

fn default_tier() -> String {
    "serverless".to_string()
}

fn default_gpu_count() -> u32 {
    1
}

fn default_tp_size() -> u32 {
    1
}

#[derive(CustomResource, Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "forward.fwdi.ai",
    version = "v1alpha1",
    kind = "ModelDeployment",
    plural = "modeldeployments",
    namespaced,
    status = "ModelDeploymentStatus",
    shortname = "fwdep",
    printcolumn = r#"{"name":"Model","type":"string","jsonPath":".spec.modelId"}"#,
    printcolumn = r#"{"name":"Tier","type":"string","jsonPath":".spec.tier"}"#,
    printcolumn = r#"{"name":"State","type":"string","jsonPath":".status.observedState"}"#,
    printcolumn = r#"{"name":"DeploymentID","type":"string","jsonPath":".status.deploymentId"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct ModelDeploymentSpec {
    /// Name of a `ForwardConnection` in the SAME namespace.
    pub connection_ref: String,
    /// Human-readable Forward deployment name.
    pub name: String,
    /// Forward catalog model ID (e.g. `open/qwen3.8-flash`).
    pub model_id: String,
    /// Serving tier (`serverless`, `dedicated`, `private`).
    #[serde(default = "default_tier")]
    pub tier: String,
    /// Number of GPUs per replica.
    #[serde(default = "default_gpu_count")]
    pub gpu_count: u32,
    /// Tensor-parallel degree.
    #[serde(default = "default_tp_size")]
    pub tensor_parallel_size: u32,
    /// Optional maximum context length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_model_len: Option<u32>,
    /// Minimum replicas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_replicas: Option<u32>,
    /// Maximum replicas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_replicas: Option<u32>,
    /// Optional dedicated cluster ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    /// User-supplied key=value labels synced to Forward Intelligence.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Behavior when the Kubernetes `ModelDeployment` object is deleted (defaults to `Retain`).
    #[serde(default)]
    pub deletion_policy: DeletionPolicy,
    /// When true, reconciliation pauses without mutating the remote deployment.
    #[serde(default)]
    pub paused: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelDeploymentStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_generation: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}
