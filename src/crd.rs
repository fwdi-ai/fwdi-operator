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

pub const DGDR_API_VERSION_LABEL_KEY: &str = "fwdi.ai/dgdr-api-version";
pub const DGDR_API_VERSION_V1BETA2: &str = "nvidia.com/v1beta2";
pub const SLA_CLASS_LABEL_KEY: &str = "fwdi.ai/sla-class";
pub const SLA_TTFT_MS_LABEL_KEY: &str = "fwdi.ai/sla-ttft-ms";
pub const SLA_ITL_MS_LABEL_KEY: &str = "fwdi.ai/sla-itl-ms";
pub const DRR_QUEUE_LABEL_KEY: &str = "fwdi.ai/drr-queue";
pub const DRR_QUANTUM_LABEL_KEY: &str = "fwdi.ai/drr-quantum";
pub const SERVING_TOPOLOGY_LABEL_KEY: &str = "fwdi.ai/serving-topology";
pub const SESSION_AFFINITY_LABEL_KEY: &str = "fwdi.ai/session-affinity";
pub const SESSION_AFFINITY_TTL_LABEL_KEY: &str = "fwdi.ai/session-affinity-ttl-seconds";
pub const FAST_START_LABEL_KEY: &str = "fwdi.ai/fast-start";

/// Reserved storage label keys stripped unconditionally from user `spec.labels`.
/// Declarative storage policy is sent exclusively through the typed `storage` request field.
pub const RESERVED_STORAGE_LABEL_KEYS: [&str; 4] = [
    STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY,
    STORAGE_KV_OFFLOAD_TIER_LABEL_KEY,
    STORAGE_LORA_ADAPTER_REF_LABEL_KEY,
    STORAGE_CMEK_KEY_URI_LABEL_KEY,
];

/// Reserved serving-intent annotation keys stripped unconditionally from user `spec.labels`.
/// These keys are compiled deterministically from typed CRD serving-intent fields only.
pub const RESERVED_SERVING_INTENT_LABEL_KEYS: [&str; 10] = [
    DGDR_API_VERSION_LABEL_KEY,
    SLA_CLASS_LABEL_KEY,
    SLA_TTFT_MS_LABEL_KEY,
    SLA_ITL_MS_LABEL_KEY,
    DRR_QUEUE_LABEL_KEY,
    DRR_QUANTUM_LABEL_KEY,
    SERVING_TOPOLOGY_LABEL_KEY,
    SESSION_AFFINITY_LABEL_KEY,
    SESSION_AFFINITY_TTL_LABEL_KEY,
    FAST_START_LABEL_KEY,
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

pub const DEFAULT_SESSION_AFFINITY_TTL_SECONDS: u32 = 86_400;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlacementCloud {
    /// Allow Forward Intelligence to place across any eligible cloud provider.
    #[default]
    Any,
    /// Restrict placement to AWS serving cells.
    Aws,
    /// Restrict placement to GCP serving cells.
    Gcp,
    /// Restrict placement to Forward-owned dedicated hardware pools.
    Owned,
}

impl PlacementCloud {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Aws => "aws",
            Self::Gcp => "gcp",
            Self::Owned => "owned",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResidencyFence {
    /// Unrestricted global placement across eligible cells.
    #[default]
    Global,
    /// Strict European Union / EEA data residency fence.
    EuStrict,
    /// Strict United States data residency fence.
    UsStrict,
    /// Strict Brazil data residency fence.
    BrStrict,
    /// Strict Asia-Pacific data residency fence.
    ApacStrict,
    /// United Kingdom residency fence.
    Uk,
    /// Switzerland residency fence.
    Ch,
    /// Canada residency fence.
    Ca,
    /// Middle East residency fence.
    Me,
}

impl ResidencyFence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::EuStrict => "eu_strict",
            Self::UsStrict => "us_strict",
            Self::BrStrict => "br_strict",
            Self::ApacStrict => "apac_strict",
            Self::Uk => "uk",
            Self::Ch => "ch",
            Self::Ca => "ca",
            Self::Me => "me",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SovereignIsolationClass {
    /// Standard multi-tenant or standard dedicated placement.
    #[default]
    Standard,
    /// Dedicated cluster isolation class allowing opt-in idle capacity lending.
    DedicatedP0a,
    /// Strict sovereign isolation class (`spotAllowed=false`, `lendingLimit=0`, zero shared pools).
    SovereignP0b,
}

impl SovereignIsolationClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::DedicatedP0a => "dedicated_p0a",
            Self::SovereignP0b => "sovereign_p0b",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelPlacementSpec {
    /// Optional preferred cloud provider (`any`, `aws`, `gcp`, `owned`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<PlacementCloud>,
    /// Optional target cloud region (e.g. `us-west-2`, `europe-west4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional target serving cell identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell: Option<String>,
    /// Optional data residency fence (`global`, `eu_strict`, `us_strict`, `br_strict`, `apac_strict`, `uk`, `ch`, `ca`, `me`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residency_fence: Option<ResidencyFence>,
    /// Optional sovereign isolation class (`standard`, `dedicated_p0a`, `sovereign_p0b`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sovereign_isolation_class: Option<SovereignIsolationClass>,
    /// Optional explicit Spot capacity preference (`false` forbids Spot pools).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_spot: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObjectiveMode {
    /// Optimize for lowest request latency (TTFT / ITL).
    Latency,
    /// Optimize for highest aggregate token throughput per GPU.
    Throughput,
    /// Optimize for lowest total serving cost.
    Cost,
    /// Balanced latency, throughput, and cost profile.
    #[default]
    Balanced,
    /// Multi-objective Pareto frontier optimization across ThroughputPerGPU and ThroughputPerUser.
    Pareto,
}

impl ObjectiveMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latency => "latency",
            Self::Throughput => "throughput",
            Self::Cost => "cost",
            Self::Balanced => "balanced",
            Self::Pareto => "pareto",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ParetoTarget {
    /// Select the Pareto frontier point maximizing ThroughputPerGPU.
    ThroughputPerGpu,
    /// Select the Pareto frontier point maximizing ThroughputPerUser.
    ThroughputPerUser,
    /// Select the balanced knee point on the Pareto frontier.
    BalancedFrontier,
    /// Select the lowest cost-per-token point meeting SLA bounds on the Pareto frontier.
    CostPerToken,
}

impl ParetoTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ThroughputPerGpu => "throughput_per_gpu",
            Self::ThroughputPerUser => "throughput_per_user",
            Self::BalancedFrontier => "balanced_frontier",
            Self::CostPerToken => "cost_per_token",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelObjectiveSpec {
    /// Primary scheduling and sizing objective (`latency`, `throughput`, `cost`, `balanced`, `pareto`).
    #[serde(default)]
    pub mode: ObjectiveMode,
    /// Optional Pareto target when `mode == pareto` (`throughput_per_gpu`, `throughput_per_user`, `balanced_frontier`, `cost_per_token`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pareto_target: Option<ParetoTarget>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SlaClass {
    /// Highest-priority interactive serving class.
    #[default]
    InteractiveP0,
    /// Evaluation and reinforcement-learning rollout serving class.
    EvalsRlP1,
    /// Asynchronous batch inference serving class.
    BatchP2,
    /// Background synthetic generation and flywheel backfill class.
    FlywheelP3,
}

impl SlaClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InteractiveP0 => "interactive_p0",
            Self::EvalsRlP1 => "evals_rl_p1",
            Self::BatchP2 => "batch_p2",
            Self::FlywheelP3 => "flywheel_p3",
        }
    }

    pub const fn drr_queue(self) -> &'static str {
        match self {
            Self::InteractiveP0 => "P0_interactive",
            Self::EvalsRlP1 => "P1_evals_rl",
            Self::BatchP2 => "P2_batch",
            Self::FlywheelP3 => "P3_flywheel",
        }
    }

    pub const fn drr_quantum(self) -> u32 {
        match self {
            Self::InteractiveP0 => 4096,
            Self::EvalsRlP1 => 2048,
            Self::BatchP2 => 512,
            Self::FlywheelP3 => 256,
        }
    }

    pub const fn drr_priority(self) -> u8 {
        match self {
            Self::InteractiveP0 => 3,
            Self::EvalsRlP1 => 2,
            Self::BatchP2 => 1,
            Self::FlywheelP3 => 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServingSlaSpec {
    /// Traffic fairness and priority class (`interactive_p0`, `evals_rl_p1`, `batch_p2`, `flywheel_p3`).
    #[serde(default)]
    pub class: SlaClass,
    /// Optional Time-To-First-Token (TTFT) latency target in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<u32>,
    /// Optional Inter-Token Latency (ITL) target in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itl_ms: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServingTopology {
    /// Automatic topology selection based on workload profile and cell stability.
    #[default]
    Auto,
    /// Colocated prefill and decode on unified worker replicas.
    Aggregated,
    /// Conditional prefill-decode disaggregation triggered by input length or queue load.
    ConditionalDisagg,
    /// Dedicated prefill and decode pools connected over KV transfer fabric.
    DisaggregatedPd,
    /// Decoupled encoder, prefill, and decode pools for multimodal workloads.
    Epd,
}

impl ServingTopology {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Aggregated => "aggregated",
            Self::ConditionalDisagg => "conditional_disagg",
            Self::DisaggregatedPd => "disaggregated_pd",
            Self::Epd => "epd",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionAffinityMode {
    /// Soft session affinity defaulting to a 24-hour TTL with overload fallback.
    #[default]
    #[serde(rename = "soft_24h")]
    Soft24h,
    /// Disable session affinity routing.
    None,
}

impl SessionAffinityMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Soft24h => "soft_24h",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionAffinitySpec {
    /// Session affinity routing mode (`soft_24h`, `none`).
    #[serde(default)]
    pub mode: SessionAffinityMode,
    /// Optional affinity TTL in seconds (defaults to 86400 when `mode == soft_24h`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
}

impl SessionAffinitySpec {
    /// Return the effective TTL in seconds (`None` when `mode == none`).
    pub const fn effective_ttl_seconds(&self) -> Option<u32> {
        match self.mode {
            SessionAffinityMode::Soft24h => match self.ttl_seconds {
                Some(ttl) => Some(ttl),
                None => Some(DEFAULT_SESSION_AFFINITY_TTL_SECONDS),
            },
            SessionAffinityMode::None => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FastStartMode {
    /// Peer-to-peer weight distribution and accelerated model loading.
    #[serde(rename = "modelexpress")]
    ModelExpress,
    /// GPU memory residency service for rapid engine restarts.
    Gms,
    /// Checkpoint snapshot restore backed by local NVMe cache.
    Snapshot,
    /// Standard cold-start model loading without fast-start acceleration.
    #[default]
    None,
}

impl FastStartMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModelExpress => "modelexpress",
            Self::Gms => "gms",
            Self::Snapshot => "snapshot",
            Self::None => "none",
        }
    }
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
    /// Optional declarative multi-cloud placement, residency fence, and isolation policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<ModelPlacementSpec>,
    /// Optional optimization objective (`latency`, `throughput`, `cost`, `balanced`, `pareto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objective: Option<ModelObjectiveSpec>,
    /// Optional vendor-neutral SLA fairness class and TTFT/ITL latency targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla: Option<ServingSlaSpec>,
    /// Optional vendor-neutral serving topology (`auto`, `aggregated`, `conditional_disagg`, `disaggregated_pd`, `epd`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serving_topology: Option<ServingTopology>,
    /// Optional session affinity routing intent (`soft_24h`, `none`) and TTL override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_affinity: Option<SessionAffinitySpec>,
    /// Optional fast-start model loading acceleration mode (`modelexpress`, `gms`, `snapshot`, `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_start: Option<FastStartMode>,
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

    #[test]
    fn legacy_model_deployment_spec_deserializes_with_all_new_optional_fields_none_and_omitted() {
        let legacy_yaml = r#"
connectionRef: legacy-conn
name: qwen-legacy
modelId: open/qwen3.8-flash
tier: dedicated
gpuCount: 4
tensorParallelSize: 4
maxModelLen: 32768
minReplicas: 1
maxReplicas: 4
labels:
  team: inference
"#;
        let spec: ModelDeploymentSpec = serde_yaml::from_str(legacy_yaml).unwrap();
        assert_eq!(spec.placement, None);
        assert_eq!(spec.objective, None);
        assert_eq!(spec.sla, None);
        assert_eq!(spec.serving_topology, None);
        assert_eq!(spec.session_affinity, None);
        assert_eq!(spec.fast_start, None);

        let serialized = serde_json::to_value(&spec).unwrap();
        for omitted in [
            "storage",
            "placement",
            "objective",
            "sla",
            "servingTopology",
            "sessionAffinity",
            "fastStart",
        ] {
            assert!(
                serialized.get(omitted).is_none(),
                "legacy CR serialization must omit unset field {omitted}"
            );
        }
    }

    #[test]
    fn model_deployment_spec_round_trips_placement_objective_and_serving_intents() {
        let yaml = r#"
connectionRef: prod-conn
name: qwen-v014
modelId: open/qwen3.8-flash
tier: dedicated
gpuCount: 8
tensorParallelSize: 8
placement:
  cloud: aws
  region: us-west-2
  cell: fwdi-usw2-prod
  residencyFence: us_strict
  sovereignIsolationClass: dedicated_p0a
  allowSpot: false
objective:
  mode: pareto
  paretoTarget: throughput_per_gpu
sla:
  class: interactive_p0
  ttftMs: 200
  itlMs: 30
servingTopology: conditional_disagg
sessionAffinity:
  mode: soft_24h
  ttlSeconds: 43200
fastStart: modelexpress
"#;
        let spec: ModelDeploymentSpec = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            spec.placement,
            Some(ModelPlacementSpec {
                cloud: Some(PlacementCloud::Aws),
                region: Some("us-west-2".to_string()),
                cell: Some("fwdi-usw2-prod".to_string()),
                residency_fence: Some(ResidencyFence::UsStrict),
                sovereign_isolation_class: Some(SovereignIsolationClass::DedicatedP0a),
                allow_spot: Some(false),
            })
        );
        assert_eq!(
            spec.objective,
            Some(ModelObjectiveSpec {
                mode: ObjectiveMode::Pareto,
                pareto_target: Some(ParetoTarget::ThroughputPerGpu),
            })
        );
        assert_eq!(
            spec.sla,
            Some(ServingSlaSpec {
                class: SlaClass::InteractiveP0,
                ttft_ms: Some(200),
                itl_ms: Some(30),
            })
        );
        assert_eq!(
            spec.serving_topology,
            Some(ServingTopology::ConditionalDisagg)
        );
        assert_eq!(
            spec.session_affinity,
            Some(SessionAffinitySpec {
                mode: SessionAffinityMode::Soft24h,
                ttl_seconds: Some(43_200),
            })
        );
        assert_eq!(spec.fast_start, Some(FastStartMode::ModelExpress));

        let serialized = serde_json::to_value(&spec).unwrap();
        let reparsed: ModelDeploymentSpec = serde_json::from_value(serialized.clone()).unwrap();
        assert_eq!(reparsed.placement, spec.placement);
        assert_eq!(reparsed.objective, spec.objective);
        assert_eq!(reparsed.sla, spec.sla);
        assert_eq!(reparsed.serving_topology, spec.serving_topology);
        assert_eq!(reparsed.session_affinity, spec.session_affinity);
        assert_eq!(reparsed.fast_start, spec.fast_start);
        assert_eq!(serialized["servingTopology"], "conditional_disagg");
        assert_eq!(serialized["fastStart"], "modelexpress");
    }

    fn assert_no_non_structural_combinators(value: &serde_json::Value, path: &str) {
        if let Some(obj) = value.as_object() {
            for forbidden in ["oneOf", "anyOf", "allOf"] {
                assert!(
                    !obj.contains_key(forbidden),
                    "CRD OpenAPI v3 schema must stay Kubernetes-structural (found {forbidden} at {path})"
                );
            }
            for (k, v) in obj {
                assert_no_non_structural_combinators(v, &format!("{path}.{k}"));
            }
        } else if let Some(arr) = value.as_array() {
            for (idx, item) in arr.iter().enumerate() {
                assert_no_non_structural_combinators(item, &format!("{path}[{idx}]"));
            }
        }
    }

    #[test]
    fn model_deployment_crd_schema_emits_structural_placement_objective_and_intent_contracts() {
        let crd = serde_json::to_value(ModelDeployment::crd()).unwrap();
        let open_api = &crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"];
        assert_no_non_structural_combinators(open_api, "openAPIV3Schema");

        let spec_schema = &open_api["properties"]["spec"];
        let required: BTreeSet<&str> = spec_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for optional_field in [
            "storage",
            "placement",
            "objective",
            "sla",
            "servingTopology",
            "sessionAffinity",
            "fastStart",
        ] {
            assert!(
                !required.contains(optional_field),
                "optional field {optional_field} must not be required in CRD schema"
            );
        }

        let props = spec_schema["properties"].as_object().unwrap();
        assert_eq!(
            props["servingTopology"]["enum"],
            serde_json::json!([
                "auto",
                "aggregated",
                "conditional_disagg",
                "disaggregated_pd",
                "epd"
            ])
        );
        assert_eq!(
            props["fastStart"]["enum"],
            serde_json::json!(["modelexpress", "gms", "snapshot", "none"])
        );
        assert_eq!(
            props["sla"]["properties"]["class"]["enum"],
            serde_json::json!(["interactive_p0", "evals_rl_p1", "batch_p2", "flywheel_p3"])
        );
        assert_eq!(
            props["sessionAffinity"]["properties"]["mode"]["enum"],
            serde_json::json!(["soft_24h", "none"])
        );
        assert_eq!(
            props["objective"]["properties"]["mode"]["enum"],
            serde_json::json!(["latency", "throughput", "cost", "balanced", "pareto"])
        );
        assert_eq!(
            props["placement"]["properties"]["residencyFence"]["enum"],
            serde_json::json!([
                "global",
                "eu_strict",
                "us_strict",
                "br_strict",
                "apac_strict",
                "uk",
                "ch",
                "ca",
                "me"
            ])
        );
        assert_eq!(
            props["placement"]["properties"]["sovereignIsolationClass"]["enum"],
            serde_json::json!(["standard", "dedicated_p0a", "sovereign_p0b"])
        );
    }

    #[test]
    fn placement_objective_and_serving_intent_enums_round_trip_and_reject_unknown_values() {
        for (val, expected) in [
            (PlacementCloud::Any, "any"),
            (PlacementCloud::Aws, "aws"),
            (PlacementCloud::Gcp, "gcp"),
            (PlacementCloud::Owned, "owned"),
        ] {
            assert_eq!(val.as_str(), expected);
            let enc = serde_json::to_string(&val).unwrap();
            assert_eq!(enc, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<PlacementCloud>(&enc).unwrap(), val);
        }

        for (val, expected) in [
            (ResidencyFence::Global, "global"),
            (ResidencyFence::EuStrict, "eu_strict"),
            (ResidencyFence::UsStrict, "us_strict"),
            (ResidencyFence::BrStrict, "br_strict"),
            (ResidencyFence::ApacStrict, "apac_strict"),
            (ResidencyFence::Uk, "uk"),
            (ResidencyFence::Ch, "ch"),
            (ResidencyFence::Ca, "ca"),
            (ResidencyFence::Me, "me"),
        ] {
            assert_eq!(val.as_str(), expected);
            let enc = serde_json::to_string(&val).unwrap();
            assert_eq!(enc, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<ResidencyFence>(&enc).unwrap(), val);
        }

        for (val, expected) in [
            (SovereignIsolationClass::Standard, "standard"),
            (SovereignIsolationClass::DedicatedP0a, "dedicated_p0a"),
            (SovereignIsolationClass::SovereignP0b, "sovereign_p0b"),
        ] {
            assert_eq!(val.as_str(), expected);
            let enc = serde_json::to_string(&val).unwrap();
            assert_eq!(enc, format!("\"{expected}\""));
            assert_eq!(
                serde_json::from_str::<SovereignIsolationClass>(&enc).unwrap(),
                val
            );
        }

        for (val, expected) in [
            (ObjectiveMode::Latency, "latency"),
            (ObjectiveMode::Throughput, "throughput"),
            (ObjectiveMode::Cost, "cost"),
            (ObjectiveMode::Balanced, "balanced"),
            (ObjectiveMode::Pareto, "pareto"),
        ] {
            assert_eq!(val.as_str(), expected);
            let enc = serde_json::to_string(&val).unwrap();
            assert_eq!(enc, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<ObjectiveMode>(&enc).unwrap(), val);
        }

        for (val, expected) in [
            (ParetoTarget::ThroughputPerGpu, "throughput_per_gpu"),
            (ParetoTarget::ThroughputPerUser, "throughput_per_user"),
            (ParetoTarget::BalancedFrontier, "balanced_frontier"),
            (ParetoTarget::CostPerToken, "cost_per_token"),
        ] {
            assert_eq!(val.as_str(), expected);
            let enc = serde_json::to_string(&val).unwrap();
            assert_eq!(enc, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<ParetoTarget>(&enc).unwrap(), val);
        }

        for (val, expected) in [
            (SlaClass::InteractiveP0, "interactive_p0"),
            (SlaClass::EvalsRlP1, "evals_rl_p1"),
            (SlaClass::BatchP2, "batch_p2"),
            (SlaClass::FlywheelP3, "flywheel_p3"),
        ] {
            assert_eq!(val.as_str(), expected);
            let enc = serde_json::to_string(&val).unwrap();
            assert_eq!(enc, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<SlaClass>(&enc).unwrap(), val);
        }

        for (val, expected) in [
            (ServingTopology::Auto, "auto"),
            (ServingTopology::Aggregated, "aggregated"),
            (ServingTopology::ConditionalDisagg, "conditional_disagg"),
            (ServingTopology::DisaggregatedPd, "disaggregated_pd"),
            (ServingTopology::Epd, "epd"),
        ] {
            assert_eq!(val.as_str(), expected);
            let enc = serde_json::to_string(&val).unwrap();
            assert_eq!(enc, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<ServingTopology>(&enc).unwrap(), val);
        }

        for (val, expected) in [
            (SessionAffinityMode::Soft24h, "soft_24h"),
            (SessionAffinityMode::None, "none"),
        ] {
            assert_eq!(val.as_str(), expected);
            let enc = serde_json::to_string(&val).unwrap();
            assert_eq!(enc, format!("\"{expected}\""));
            assert_eq!(
                serde_json::from_str::<SessionAffinityMode>(&enc).unwrap(),
                val
            );
        }

        for (val, expected) in [
            (FastStartMode::ModelExpress, "modelexpress"),
            (FastStartMode::Gms, "gms"),
            (FastStartMode::Snapshot, "snapshot"),
            (FastStartMode::None, "none"),
        ] {
            assert_eq!(val.as_str(), expected);
            let enc = serde_json::to_string(&val).unwrap();
            assert_eq!(enc, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<FastStartMode>(&enc).unwrap(), val);
        }

        assert_eq!(
            serde_json::from_str::<SessionAffinitySpec>("{}")
                .unwrap()
                .effective_ttl_seconds(),
            Some(86_400)
        );
        assert_eq!(
            serde_json::from_str::<ModelObjectiveSpec>("{}")
                .unwrap()
                .mode,
            ObjectiveMode::Balanced
        );
        assert_eq!(
            serde_json::from_str::<ServingSlaSpec>("{}").unwrap().class,
            SlaClass::InteractiveP0
        );

        assert!(serde_json::from_str::<PlacementCloud>("\"azure\"").is_err());
        assert!(serde_json::from_str::<ResidencyFence>("\"mars\"").is_err());
        assert!(serde_json::from_str::<SovereignIsolationClass>("\"p0c\"").is_err());
        assert!(serde_json::from_str::<ObjectiveMode>("\"magic\"").is_err());
        assert!(serde_json::from_str::<SlaClass>("\"p9\"").is_err());
        assert!(serde_json::from_str::<ServingTopology>("\"mesh\"").is_err());
        assert!(serde_json::from_str::<SessionAffinityMode>("\"soft24h\"").is_err());
        assert!(serde_json::from_str::<FastStartMode>("\"warm\"").is_err());
    }
}
