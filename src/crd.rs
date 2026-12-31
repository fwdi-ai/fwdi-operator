use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FINALIZER_NAME: &str = "forward.fwdi.ai/finalizer";
pub const MANAGED_BY_LABEL_KEY: &str = "managed-by";
pub const MANAGED_BY_LABEL_VAL: &str = "fwdi-deployments-operator";
pub const STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY: &str = "fwdi.ai/weight-cache-tier";
pub const STORAGE_KV_OFFLOAD_TIER_LABEL_KEY: &str = "fwdi.ai/kv-offload-tier";
pub const STORAGE_LORA_ADAPTER_REF_LABEL_KEY: &str = "fwdi.ai/lora-adapter-ref";
pub const STORAGE_CMEK_KEY_URI_LABEL_KEY: &str = "fwdi.ai/cmek-key-uri";

/// Reserved storage label keys stripped unconditionally from user `spec.labels`.
/// Declarative storage policy is sent exclusively through the typed `storage` request field.
pub const RESERVED_STORAGE_LABEL_KEYS: [&str; 4] = [
    STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY,
    STORAGE_KV_OFFLOAD_TIER_LABEL_KEY,
    STORAGE_LORA_ADAPTER_REF_LABEL_KEY,
    STORAGE_CMEK_KEY_URI_LABEL_KEY,
];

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

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum WeightCacheTier {
    /// Automatic tier selection managed by Forward Intelligence.
    #[default]
    Auto,
    /// Standard durable weight caching tier.
    Standard,
    /// High-throughput weight caching tier for faster model loading.
    Performance,
    /// Ultra-low-latency weight caching tier for rapid cold starts and scale-out.
    Extreme,
}

impl WeightCacheTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Standard => "standard",
            Self::Performance => "performance",
            Self::Extreme => "extreme",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum KvOffloadTier {
    /// Automatic KV-cache offload selection managed by Forward Intelligence.
    #[default]
    Auto,
    /// Disable KV-cache offloading.
    None,
    /// Ultra-low-latency KV-cache offload tier.
    Extreme,
}

impl KvOffloadTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::None => "none",
            Self::Extreme => "extreme",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelStorageSpec {
    /// Desired vendor-neutral weight cache tier (`auto`, `standard`, `performance`, `extreme`).
    #[serde(default)]
    pub weight_cache_tier: WeightCacheTier,
    /// Desired vendor-neutral KV-cache offload tier (`auto`, `none`, `extreme`).
    #[serde(default)]
    pub kv_offload_tier: KvOffloadTier,
    /// Optional LoRA adapter artifact reference to mount alongside the base model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lora_adapter_ref: Option<String>,
    /// Optional customer-managed encryption key (CMEK) URI for model artifacts and caches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmek_key_uri: Option<String>,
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
    /// Optional declarative vendor-neutral storage and caching policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<ModelStorageSpec>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use kube::CustomResourceExt;
    use std::collections::BTreeSet;

    #[test]
    fn model_deployment_spec_deserializes_without_storage() {
        let yaml = r#"
connectionRef: prod-conn
name: qwen-prod
modelId: open/qwen3.8-flash
"#;
        let spec: ModelDeploymentSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(spec.connection_ref, "prod-conn");
        assert_eq!(spec.tier, "serverless");
        assert_eq!(spec.gpu_count, 1);
        assert_eq!(spec.tensor_parallel_size, 1);
        assert_eq!(spec.deletion_policy, DeletionPolicy::Retain);
        assert!(!spec.paused);
        assert_eq!(spec.storage, None);

        let serialized = serde_json::to_value(&spec).unwrap();
        assert!(serialized.get("storage").is_none());
    }

    #[test]
    fn model_deployment_spec_deserializes_with_default_and_explicit_storage() {
        let yaml_default_storage = r#"
connectionRef: prod-conn
name: qwen-prod
modelId: open/qwen3.8-flash
storage: {}
"#;
        let spec_default: ModelDeploymentSpec = serde_yaml::from_str(yaml_default_storage).unwrap();
        assert_eq!(
            spec_default.storage,
            Some(ModelStorageSpec {
                weight_cache_tier: WeightCacheTier::Auto,
                kv_offload_tier: KvOffloadTier::Auto,
                lora_adapter_ref: None,
                cmek_key_uri: None,
            })
        );

        let yaml_explicit = r#"
connectionRef: prod-conn
name: qwen-prod
modelId: open/qwen3.8-flash
storage:
  weightCacheTier: extreme
  kvOffloadTier: none
  loraAdapterRef: org/lora-adapter-v1
  cmekKeyUri: kms://keys/prod-model-key
"#;
        let spec_explicit: ModelDeploymentSpec = serde_yaml::from_str(yaml_explicit).unwrap();
        let storage = spec_explicit.storage.as_ref().unwrap();
        assert_eq!(storage.weight_cache_tier, WeightCacheTier::Extreme);
        assert_eq!(storage.kv_offload_tier, KvOffloadTier::None);
        assert_eq!(
            storage.lora_adapter_ref.as_deref(),
            Some("org/lora-adapter-v1")
        );
        assert_eq!(
            storage.cmek_key_uri.as_deref(),
            Some("kms://keys/prod-model-key")
        );

        let serialized = serde_json::to_value(&spec_explicit).unwrap();
        assert_eq!(
            serialized["storage"],
            serde_json::json!({
                "weightCacheTier": "extreme",
                "kvOffloadTier": "none",
                "loraAdapterRef": "org/lora-adapter-v1",
                "cmekKeyUri": "kms://keys/prod-model-key"
            })
        );
    }

    #[test]
    fn storage_tier_enums_round_trip_and_reject_unknown_values() {
        for (tier, expected) in [
            (WeightCacheTier::Auto, "auto"),
            (WeightCacheTier::Standard, "standard"),
            (WeightCacheTier::Performance, "performance"),
            (WeightCacheTier::Extreme, "extreme"),
        ] {
            assert_eq!(tier.as_str(), expected);
            let encoded = serde_json::to_string(&tier).unwrap();
            assert_eq!(encoded, format!("\"{expected}\""));
            let decoded: WeightCacheTier = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, tier);
        }

        for (tier, expected) in [
            (KvOffloadTier::Auto, "auto"),
            (KvOffloadTier::None, "none"),
            (KvOffloadTier::Extreme, "extreme"),
        ] {
            assert_eq!(tier.as_str(), expected);
            let encoded = serde_json::to_string(&tier).unwrap();
            assert_eq!(encoded, format!("\"{expected}\""));
            let decoded: KvOffloadTier = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, tier);
        }

        assert!(serde_json::from_str::<WeightCacheTier>("\"custom-fs\"").is_err());
        assert!(serde_json::from_str::<KvOffloadTier>("\"standard\"").is_err());
    }

    #[test]
    fn model_deployment_crd_schema_emits_strictly_vendor_neutral_storage_contract() {
        let crd = serde_json::to_value(ModelDeployment::crd()).unwrap();
        let spec_schema =
            &crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"];

        let required: BTreeSet<&str> = spec_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(!required.contains("storage"));

        let storage_schema = &spec_schema["properties"]["storage"];
        assert_eq!(storage_schema["type"], "object");
        assert_eq!(storage_schema["nullable"], true);

        let props = storage_schema["properties"].as_object().unwrap();
        let prop_keys: BTreeSet<&str> = props.keys().map(String::as_str).collect();
        assert_eq!(
            prop_keys,
            BTreeSet::from([
                "cmekKeyUri",
                "kvOffloadTier",
                "loraAdapterRef",
                "weightCacheTier",
            ])
        );

        assert_eq!(props["weightCacheTier"]["type"], "string");
        assert_eq!(props["weightCacheTier"]["default"], "auto");
        assert_eq!(
            props["weightCacheTier"]["enum"],
            serde_json::json!(["auto", "standard", "performance", "extreme"])
        );

        assert_eq!(props["kvOffloadTier"]["type"], "string");
        assert_eq!(props["kvOffloadTier"]["default"], "auto");
        assert_eq!(
            props["kvOffloadTier"]["enum"],
            serde_json::json!(["auto", "none", "extreme"])
        );

        assert_eq!(props["loraAdapterRef"]["type"], "string");
        assert_eq!(props["loraAdapterRef"]["nullable"], true);

        assert_eq!(props["cmekKeyUri"]["type"], "string");
        assert_eq!(props["cmekKeyUri"]["nullable"], true);
    }
}
