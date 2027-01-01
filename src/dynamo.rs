use crate::crd::{
    DGDR_API_VERSION_LABEL_KEY, DGDR_API_VERSION_V1BETA2, DRR_QUANTUM_LABEL_KEY,
    DRR_QUEUE_LABEL_KEY, FAST_START_LABEL_KEY, FastStartMode, MANAGED_BY_LABEL_KEY,
    MANAGED_BY_LABEL_VAL, ModelDeploymentSpec, ModelObjectiveSpec, ModelPlacementSpec,
    ModelStorageSpec, ObjectiveMode, ResidencyFence, SERVING_TOPOLOGY_LABEL_KEY,
    SESSION_AFFINITY_LABEL_KEY, SESSION_AFFINITY_TTL_LABEL_KEY, SLA_CLASS_LABEL_KEY,
    SLA_ITL_MS_LABEL_KEY, SLA_TTFT_MS_LABEL_KEY, ServingSlaSpec, ServingTopology,
    SessionAffinityMode, SessionAffinitySpec, SovereignIsolationClass,
};
use crate::reconciler::validate_storage_spec;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DGDR_KIND: &str = "DynamoGraphDeploymentRequest";
pub const MAX_PLACEMENT_IDENTIFIER_LEN: usize = 64;
pub const MAX_TTFT_MS: u32 = 600_000;
pub const MAX_ITL_MS: u32 = 60_000;
pub const MIN_SESSION_AFFINITY_TTL_SECONDS: u32 = 60;
pub const MAX_SESSION_AFFINITY_TTL_SECONDS: u32 = 604_800;

/// Fail-closed specification validation error with a Kubernetes Condition reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct SpecValidationError {
    pub reason: &'static str,
    pub message: String,
}

impl SpecValidationError {
    pub fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

/// Normalize a string into lowercase ASCII alphanumerics for separator-insensitive token checks.
fn compact_alnum(raw: &str) -> String {
    raw.bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|b| b.to_ascii_lowercase() as char)
        .collect()
}

/// Return a canonical excluded estate identifier if `raw` references a permanently isolated estate.
pub fn find_excluded_estate_identifier(raw: &str) -> Option<&'static str> {
    let compact = compact_alnum(raw);
    if compact.is_empty() {
        return None;
    }
    if compact.contains("entc050") {
        return Some("ent-c050");
    }
    if compact.contains("213598696081") {
        return Some("213598696081");
    }
    if compact.contains("lcprivatev2") {
        return Some("lc-private-v2");
    }
    None
}

fn contains_sovereign_p0b_marker(raw: &str) -> bool {
    let lowered = raw.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return false;
    }
    let compact = compact_alnum(&lowered);
    if compact.contains("sovereignp0b") || compact.contains("isolatedsovereignpsccmek") {
        return true;
    }
    lowered
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == "p0b")
}

/// Return `true` when a `ModelDeploymentSpec` targets Sovereign `P0b` isolation.
pub fn is_sovereign_p0b_spec(spec: &ModelDeploymentSpec) -> bool {
    if spec
        .placement
        .as_ref()
        .and_then(|p| p.sovereign_isolation_class)
        == Some(SovereignIsolationClass::SovereignP0b)
    {
        return true;
    }
    if contains_sovereign_p0b_marker(&spec.name) {
        return true;
    }
    if spec
        .cluster_id
        .as_deref()
        .is_some_and(contains_sovereign_p0b_marker)
    {
        return true;
    }
    if spec
        .placement
        .as_ref()
        .and_then(|p| p.cell.as_deref())
        .is_some_and(contains_sovereign_p0b_marker)
    {
        return true;
    }
    spec.labels
        .iter()
        .any(|(k, v)| contains_sovereign_p0b_marker(k) || contains_sovereign_p0b_marker(v))
}

fn validate_no_excluded_estate(field: &str, value: &str) -> Result<(), SpecValidationError> {
    if let Some(excluded) = find_excluded_estate_identifier(value) {
        return Err(SpecValidationError::new(
            "SovereignPolicyViolation",
            format!(
                "{field} references permanently excluded sovereign estate '{excluded}' and is rejected fail-closed"
            ),
        ));
    }
    Ok(())
}

fn validate_placement_identifier(field: &str, raw: &str) -> Result<(), SpecValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SpecValidationError::new(
            "InvalidPlacementSpec",
            format!("{field} must not be empty or whitespace"),
        ));
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SpecValidationError::new(
            "InvalidPlacementSpec",
            format!("{field} must not contain whitespace or control characters"),
        ));
    }
    if raw.len() > MAX_PLACEMENT_IDENTIFIER_LEN {
        return Err(SpecValidationError::new(
            "InvalidPlacementSpec",
            format!("{field} must not exceed {MAX_PLACEMENT_IDENTIFIER_LEN} characters"),
        ));
    }
    if !raw
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SpecValidationError::new(
            "InvalidPlacementSpec",
            format!("{field} contains unsupported characters: {raw:?}"),
        ));
    }
    Ok(())
}

/// Check strict regional residency purity against a canonical `ResidencyFence`.
pub fn region_matches_residency_fence(region: &str, fence: ResidencyFence) -> bool {
    let r = region.trim().to_ascii_lowercase();
    let is_uk = matches!(r.as_str(), "eu-west-2" | "europe-west2");
    let is_ch = matches!(r.as_str(), "eu-central-2" | "europe-west6");
    match fence {
        ResidencyFence::Global => true,
        ResidencyFence::Uk => is_uk,
        ResidencyFence::Ch => is_ch,
        ResidencyFence::Ca => r.starts_with("ca-") || r.starts_with("northamerica-northeast"),
        ResidencyFence::Me => r.starts_with("me-"),
        ResidencyFence::EuStrict => {
            (r.starts_with("eu-") || r.starts_with("europe-")) && !is_uk && !is_ch
        }
        ResidencyFence::UsStrict => r.starts_with("us-") || r.starts_with("us_") || r == "ohio",
        ResidencyFence::BrStrict => r.starts_with("sa-east") || r.starts_with("southamerica-east"),
        ResidencyFence::ApacStrict => {
            r.starts_with("ap-") || r.starts_with("asia-") || r.starts_with("australia-")
        }
    }
}

/// Validate `spec.placement` syntax and strict residency fence purity.
pub fn validate_placement_spec(placement: &ModelPlacementSpec) -> Result<(), SpecValidationError> {
    if let Some(region) = placement.region.as_deref() {
        validate_placement_identifier("spec.placement.region", region)?;
    }
    if let Some(cell) = placement.cell.as_deref() {
        validate_placement_identifier("spec.placement.cell", cell)?;
    }
    if let (Some(region), Some(fence)) = (placement.region.as_deref(), placement.residency_fence)
        && !region_matches_residency_fence(region, fence)
    {
        return Err(SpecValidationError::new(
            "InvalidPlacementSpec",
            format!(
                "spec.placement.region '{region}' violates residencyFence '{}'",
                fence.as_str()
            ),
        ));
    }
    Ok(())
}

/// Validate `spec.objective` configuration.
pub fn validate_objective_spec(objective: &ModelObjectiveSpec) -> Result<(), SpecValidationError> {
    if objective.pareto_target.is_some() && objective.mode != ObjectiveMode::Pareto {
        return Err(SpecValidationError::new(
            "InvalidObjectiveSpec",
            "spec.objective.paretoTarget is only permitted when spec.objective.mode is 'pareto'",
        ));
    }
    Ok(())
}

/// Validate `spec.sla` TTFT and ITL latency targets.
pub fn validate_sla_spec(sla: &ServingSlaSpec) -> Result<(), SpecValidationError> {
    if let Some(ttft_ms) = sla.ttft_ms
        && (ttft_ms == 0 || ttft_ms > MAX_TTFT_MS)
    {
        return Err(SpecValidationError::new(
            "InvalidServingIntentSpec",
            format!("spec.sla.ttftMs must be between 1 and {MAX_TTFT_MS} ms (got {ttft_ms})"),
        ));
    }
    if let Some(itl_ms) = sla.itl_ms
        && (itl_ms == 0 || itl_ms > MAX_ITL_MS)
    {
        return Err(SpecValidationError::new(
            "InvalidServingIntentSpec",
            format!("spec.sla.itlMs must be between 1 and {MAX_ITL_MS} ms (got {itl_ms})"),
        ));
    }
    Ok(())
}

/// Validate `spec.sessionAffinity` mode and TTL bounds.
pub fn validate_session_affinity_spec(
    affinity: &SessionAffinitySpec,
) -> Result<(), SpecValidationError> {
    match affinity.mode {
        SessionAffinityMode::None => {
            if affinity.ttl_seconds.is_some() {
                return Err(SpecValidationError::new(
                    "InvalidServingIntentSpec",
                    "spec.sessionAffinity.ttlSeconds must not be set when spec.sessionAffinity.mode is 'none'",
                ));
            }
        }
        SessionAffinityMode::Soft24h => {
            if let Some(ttl) = affinity.ttl_seconds
                && !(MIN_SESSION_AFFINITY_TTL_SECONDS..=MAX_SESSION_AFFINITY_TTL_SECONDS)
                    .contains(&ttl)
            {
                return Err(SpecValidationError::new(
                    "InvalidServingIntentSpec",
                    format!(
                        "spec.sessionAffinity.ttlSeconds must be between {MIN_SESSION_AFFINITY_TTL_SECONDS} and {MAX_SESSION_AFFINITY_TTL_SECONDS} seconds (got {ttl})"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn split_alnum_tokens(raw: &str) -> Vec<String> {
    raw.trim()
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn is_forbidden_p0b_label(key: &str, val: &str) -> bool {
    let v = val.trim().to_ascii_lowercase();
    let is_explicit_false = matches!(v.as_str(), "false" | "0" | "none" | "disabled" | "no");
    if is_explicit_false {
        return false;
    }

    let k_tokens = split_alnum_tokens(key);
    let v_tokens = split_alnum_tokens(val);
    let has_tok =
        |needle: &str| k_tokens.iter().any(|t| t == needle) || v_tokens.iter().any(|t| t == needle);

    if has_tok("spot") || has_tok("shared") || has_tok("lending") || has_tok("mps") {
        return true;
    }
    if k_tokens.iter().any(|t| t == "elastic") && k_tokens.iter().any(|t| t == "yield") {
        return true;
    }
    false
}

fn validate_sovereign_p0b_isolation(spec: &ModelDeploymentSpec) -> Result<(), SpecValidationError> {
    if !is_sovereign_p0b_spec(spec) {
        return Ok(());
    }
    let tier_lc = spec.tier.trim().to_ascii_lowercase();
    if !matches!(tier_lc.as_str(), "dedicated" | "reserved" | "private") {
        return Err(SpecValidationError::new(
            "SovereignPolicyViolation",
            format!(
                "Sovereign P0b deployments forbid shared or spot serving tier '{tier_lc}'; use 'dedicated', 'reserved', or 'private'"
            ),
        ));
    }
    if spec.placement.as_ref().and_then(|p| p.allow_spot) == Some(true) {
        return Err(SpecValidationError::new(
            "SovereignPolicyViolation",
            "Sovereign P0b deployments forbid Spot capacity (spec.placement.allowSpot cannot be true)",
        ));
    }
    if spec.placement.as_ref().and_then(|p| p.residency_fence) == Some(ResidencyFence::Global) {
        return Err(SpecValidationError::new(
            "SovereignPolicyViolation",
            "Sovereign P0b deployments forbid unrestricted 'global' residencyFence; pin a strict regional residency fence",
        ));
    }
    if spec.serving_topology == Some(ServingTopology::Epd) {
        return Err(SpecValidationError::new(
            "SovereignPolicyViolation",
            "Sovereign P0b deployments forbid shared Spot decoupled encoder ('epd') topology",
        ));
    }
    if spec.fast_start == Some(FastStartMode::ModelExpress) {
        return Err(SpecValidationError::new(
            "SovereignPolicyViolation",
            "Sovereign P0b deployments forbid shared peer-to-peer 'modelexpress' fast-start pools",
        ));
    }
    if spec.fast_start == Some(FastStartMode::Snapshot)
        && spec
            .storage
            .as_ref()
            .and_then(|s| s.cmek_key_uri.as_deref())
            .is_none()
    {
        return Err(SpecValidationError::new(
            "SovereignPolicyViolation",
            "Sovereign P0b deployments require spec.storage.cmekKeyUri when spec.fastStart is 'snapshot' (shared snapshots are forbidden)",
        ));
    }
    for (k, v) in &spec.labels {
        if is_forbidden_p0b_label(k, v) {
            return Err(SpecValidationError::new(
                "SovereignPolicyViolation",
                format!("Sovereign P0b deployments forbid shared/spot/lending/MPS label '{k}={v}'"),
            ));
        }
    }
    Ok(())
}

/// Fail-closed validation across protected estates, Sovereign `P0b` isolation, storage,
/// placement, objective, and vendor-neutral serving intents.
pub fn validate_deployment_spec(
    namespace: &str,
    cr_name: &str,
    spec: &ModelDeploymentSpec,
) -> Result<(), SpecValidationError> {
    // 1. Unconditional fail-closed guard against permanently excluded sovereign estates.
    validate_no_excluded_estate("metadata.namespace", namespace)?;
    validate_no_excluded_estate("metadata.name", cr_name)?;
    validate_no_excluded_estate("spec.connectionRef", &spec.connection_ref)?;
    validate_no_excluded_estate("spec.name", &spec.name)?;
    validate_no_excluded_estate("spec.modelId", &spec.model_id)?;
    validate_no_excluded_estate("spec.tier", &spec.tier)?;
    if let Some(cluster_id) = spec.cluster_id.as_deref() {
        validate_no_excluded_estate("spec.clusterId", cluster_id)?;
    }
    if let Some(placement) = spec.placement.as_ref() {
        if let Some(region) = placement.region.as_deref() {
            validate_no_excluded_estate("spec.placement.region", region)?;
        }
        if let Some(cell) = placement.cell.as_deref() {
            validate_no_excluded_estate("spec.placement.cell", cell)?;
        }
    }
    if let Some(storage) = spec.storage.as_ref() {
        if let Some(lora) = storage.lora_adapter_ref.as_deref() {
            validate_no_excluded_estate("spec.storage.loraAdapterRef", lora)?;
        }
        if let Some(cmek) = storage.cmek_key_uri.as_deref() {
            validate_no_excluded_estate("spec.storage.cmekKeyUri", cmek)?;
        }
    }
    for (k, v) in &spec.labels {
        validate_no_excluded_estate("spec.labels key", k)?;
        validate_no_excluded_estate(&format!("spec.labels[{k}]"), v)?;
    }

    // 2. Typed storage validation (preserving exact InvalidStorageSpec reason).
    if let Some(storage) = spec.storage.as_ref() {
        validate_storage_spec(storage)
            .map_err(|msg| SpecValidationError::new("InvalidStorageSpec", msg))?;
    }

    // 3. Placement, objective, and serving-intent validation.
    if let Some(placement) = spec.placement.as_ref() {
        validate_placement_spec(placement)?;
    }
    if let Some(objective) = spec.objective.as_ref() {
        validate_objective_spec(objective)?;
    }
    if let Some(sla) = spec.sla.as_ref() {
        validate_sla_spec(sla)?;
    }
    if let Some(affinity) = spec.session_affinity.as_ref() {
        validate_session_affinity_spec(affinity)?;
    }

    // 4. Sovereign P0b isolation guard (forbids shared/spot topologies and shared pools).
    validate_sovereign_p0b_isolation(spec)?;

    Ok(())
}

/// Convert a CRD `ModelPlacementSpec` into the JSON payload for `CreateDeploymentRequest.placement`.
pub fn to_client_placement(placement: &ModelPlacementSpec) -> serde_json::Value {
    serde_json::to_value(placement).expect("ModelPlacementSpec serialization is infallible")
}

/// Convert a CRD `ModelObjectiveSpec` into the canonical wire string for `CreateDeploymentRequest.objective`.
pub fn to_client_objective(objective: &ModelObjectiveSpec) -> String {
    match (objective.mode, objective.pareto_target) {
        (ObjectiveMode::Pareto, Some(target)) => format!("pareto:{}", target.as_str()),
        (mode, _) => mode.as_str().to_string(),
    }
}

/// Compile vendor-neutral serving intent fields (`sla`, `servingTopology`, `sessionAffinity`, `fastStart`)
/// into deterministic `fwdi.ai/*` deployment annotations.
///
/// Returns an empty map when none of the serving-intent fields are set, preserving zero-diff
/// backward compatibility for legacy `ModelDeployment` resources.
pub fn compile_deployment_annotations(spec: &ModelDeploymentSpec) -> BTreeMap<String, String> {
    let mut annotations = BTreeMap::new();

    if let Some(sla) = spec.sla.as_ref() {
        annotations.insert(
            SLA_CLASS_LABEL_KEY.to_string(),
            sla.class.as_str().to_string(),
        );
        annotations.insert(
            DRR_QUEUE_LABEL_KEY.to_string(),
            sla.class.drr_queue().to_string(),
        );
        annotations.insert(
            DRR_QUANTUM_LABEL_KEY.to_string(),
            sla.class.drr_quantum().to_string(),
        );
        if let Some(ttft_ms) = sla.ttft_ms {
            annotations.insert(SLA_TTFT_MS_LABEL_KEY.to_string(), ttft_ms.to_string());
        }
        if let Some(itl_ms) = sla.itl_ms {
            annotations.insert(SLA_ITL_MS_LABEL_KEY.to_string(), itl_ms.to_string());
        }
    }

    if let Some(topology) = spec.serving_topology {
        annotations.insert(
            SERVING_TOPOLOGY_LABEL_KEY.to_string(),
            topology.as_str().to_string(),
        );
    }

    if let Some(affinity) = spec.session_affinity.as_ref() {
        annotations.insert(
            SESSION_AFFINITY_LABEL_KEY.to_string(),
            affinity.mode.as_str().to_string(),
        );
        if let Some(ttl) = affinity.effective_ttl_seconds() {
            annotations.insert(SESSION_AFFINITY_TTL_LABEL_KEY.to_string(), ttl.to_string());
        }
    }

    if let Some(fast_start) = spec.fast_start {
        annotations.insert(
            FAST_START_LABEL_KEY.to_string(),
            fast_start.as_str().to_string(),
        );
    }

    if !annotations.is_empty() {
        annotations.insert(
            DGDR_API_VERSION_LABEL_KEY.to_string(),
            DGDR_API_VERSION_V1BETA2.to_string(),
        );
    }

    annotations
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DgdrMetadata {
    pub name: String,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DgdrControlPlaneSpec {
    pub discovery_backend: String,
    pub request_plane: String,
    pub event_plane: String,
}

impl Default for DgdrControlPlaneSpec {
    fn default() -> Self {
        Self {
            discovery_backend: "kubernetes".to_string(),
            request_plane: "tcp".to_string(),
            event_plane: "zmq".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DgdrPlacementSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residency_fence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sovereign_isolation_class: Option<String>,
    pub spot_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lending_limit: Option<u32>,
    pub shared_pool_allowed: bool,
    pub shared_snapshot_allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DgdrObjectiveSpec {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pareto_target: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pareto_metrics: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DgdrSlaSpec {
    pub class: String,
    pub drr_queue: String,
    pub drr_quantum: u32,
    pub drr_priority: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itl_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DgdrTopologySpec {
    pub mode: String,
    pub disaggregated: bool,
    pub conditional_disagg: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditional_disagg_policy: Option<String>,
    pub decoupled_encoder: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_transfer_enforcement: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DgdrSessionAffinitySpec {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_decode_blocks_threshold: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DgdrFastStartSpec {
    pub mode: String,
    pub load_format: String,
    pub model_express_enabled: bool,
    pub gms_enabled: bool,
    pub snapshot_enabled: bool,
    pub snapshot_node_cache_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_restore_retry_limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DgdrSpec {
    pub model_id: String,
    pub tier: String,
    pub gpu_count: u32,
    pub tensor_parallel_size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_model_len: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_replicas: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_replicas: Option<u32>,
    pub control_plane: DgdrControlPlaneSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<DgdrPlacementSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objective: Option<DgdrObjectiveSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla: Option<DgdrSlaSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serving_topology: Option<DgdrTopologySpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_affinity: Option<DgdrSessionAffinitySpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_start: Option<DgdrFastStartSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<ModelStorageSpec>,
}

/// Compiled NVIDIA Dynamo `DGDR v1beta2` (`nvidia.com/v1beta2`) manifest derived from a
/// vendor-neutral `ModelDeploymentSpec`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DynamoGraphDeploymentRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: DgdrMetadata,
    pub spec: DgdrSpec,
}

fn sanitize_k8s_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(63));
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 63 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "fwdi-deployment".to_string()
    } else {
        out
    }
}

/// Compile a `ModelDeploymentSpec` into a validated NVIDIA Dynamo `DGDR v1beta2` manifest.
pub fn compile_dgdr_v1beta2(
    namespace: &str,
    cr_name: &str,
    spec: &ModelDeploymentSpec,
) -> Result<DynamoGraphDeploymentRequest, SpecValidationError> {
    validate_deployment_spec(namespace, cr_name, spec)?;

    let p0b = is_sovereign_p0b_spec(spec);
    let mut labels = BTreeMap::from([
        (
            MANAGED_BY_LABEL_KEY.to_string(),
            MANAGED_BY_LABEL_VAL.to_string(),
        ),
        ("fwdi.ai/deployment-name".to_string(), spec.name.clone()),
        ("fwdi.ai/tier".to_string(), spec.tier.clone()),
    ]);
    if let Some(fence) = spec.placement.as_ref().and_then(|p| p.residency_fence) {
        labels.insert(
            "fwdi.ai/residency-fence".to_string(),
            fence.as_str().to_string(),
        );
    }
    if let Some(iso) = spec
        .placement
        .as_ref()
        .and_then(|p| p.sovereign_isolation_class)
    {
        labels.insert(
            "fwdi.ai/isolation-class".to_string(),
            iso.as_str().to_string(),
        );
    }

    let mut annotations = compile_deployment_annotations(spec);
    annotations
        .entry(DGDR_API_VERSION_LABEL_KEY.to_string())
        .or_insert_with(|| DGDR_API_VERSION_V1BETA2.to_string());

    let placement = spec.placement.as_ref().map(|p| {
        let spot_allowed = if p0b {
            false
        } else {
            p.allow_spot.unwrap_or(spec.tier == "serverless")
        };
        DgdrPlacementSpec {
            cloud: p.cloud.map(|c| c.as_str().to_string()),
            region: p.region.clone(),
            cell: p.cell.clone(),
            residency_fence: p.residency_fence.map(|f| f.as_str().to_string()),
            sovereign_isolation_class: p.sovereign_isolation_class.map(|c| c.as_str().to_string()),
            spot_allowed,
            lending_limit: if p0b { Some(0) } else { None },
            shared_pool_allowed: !p0b,
            shared_snapshot_allowed: !p0b,
        }
    });

    let objective = spec.objective.as_ref().map(|obj| {
        let pareto_metrics = if obj.mode == ObjectiveMode::Pareto {
            vec![
                "ThroughputPerGPU".to_string(),
                "ThroughputPerUser".to_string(),
            ]
        } else {
            Vec::new()
        };
        DgdrObjectiveSpec {
            mode: obj.mode.as_str().to_string(),
            pareto_target: obj.pareto_target.map(|t| t.as_str().to_string()),
            pareto_metrics,
        }
    });

    let sla = spec.sla.as_ref().map(|s| DgdrSlaSpec {
        class: s.class.as_str().to_string(),
        drr_queue: s.class.drr_queue().to_string(),
        drr_quantum: s.class.drr_quantum(),
        drr_priority: s.class.drr_priority(),
        ttft_ms: s.ttft_ms,
        itl_ms: s.itl_ms,
    });

    let serving_topology = spec.serving_topology.map(|topo| match topo {
        ServingTopology::Auto => DgdrTopologySpec {
            mode: topo.as_str().to_string(),
            disaggregated: false,
            conditional_disagg: false,
            conditional_disagg_policy: None,
            decoupled_encoder: false,
            kv_transfer_enforcement: None,
        },
        ServingTopology::Aggregated => DgdrTopologySpec {
            mode: topo.as_str().to_string(),
            disaggregated: false,
            conditional_disagg: false,
            conditional_disagg_policy: None,
            decoupled_encoder: false,
            kv_transfer_enforcement: None,
        },
        ServingTopology::ConditionalDisagg => DgdrTopologySpec {
            mode: topo.as_str().to_string(),
            disaggregated: true,
            conditional_disagg: true,
            conditional_disagg_policy: Some("isl_or_load".to_string()),
            decoupled_encoder: false,
            kv_transfer_enforcement: Some("required".to_string()),
        },
        ServingTopology::DisaggregatedPd => DgdrTopologySpec {
            mode: topo.as_str().to_string(),
            disaggregated: true,
            conditional_disagg: false,
            conditional_disagg_policy: None,
            decoupled_encoder: false,
            kv_transfer_enforcement: Some("required".to_string()),
        },
        ServingTopology::Epd => DgdrTopologySpec {
            mode: topo.as_str().to_string(),
            disaggregated: true,
            conditional_disagg: false,
            conditional_disagg_policy: None,
            decoupled_encoder: true,
            kv_transfer_enforcement: Some("required".to_string()),
        },
    });

    let session_affinity = spec.session_affinity.as_ref().map(|aff| match aff.mode {
        SessionAffinityMode::Soft24h => DgdrSessionAffinitySpec {
            mode: aff.mode.as_str().to_string(),
            ttl_seconds: aff.effective_ttl_seconds(),
            active_decode_blocks_threshold: Some(0.9),
        },
        SessionAffinityMode::None => DgdrSessionAffinitySpec {
            mode: aff.mode.as_str().to_string(),
            ttl_seconds: None,
            active_decode_blocks_threshold: None,
        },
    });

    let fast_start = spec.fast_start.map(|fs| match fs {
        FastStartMode::ModelExpress => DgdrFastStartSpec {
            mode: fs.as_str().to_string(),
            load_format: "modelexpress".to_string(),
            model_express_enabled: true,
            gms_enabled: false,
            snapshot_enabled: false,
            snapshot_node_cache_enabled: false,
            snapshot_restore_retry_limit: None,
        },
        FastStartMode::Gms => DgdrFastStartSpec {
            mode: fs.as_str().to_string(),
            load_format: "gms".to_string(),
            model_express_enabled: false,
            gms_enabled: true,
            snapshot_enabled: false,
            snapshot_node_cache_enabled: false,
            snapshot_restore_retry_limit: None,
        },
        FastStartMode::Snapshot => DgdrFastStartSpec {
            mode: fs.as_str().to_string(),
            load_format: "auto".to_string(),
            model_express_enabled: false,
            gms_enabled: false,
            snapshot_enabled: true,
            snapshot_node_cache_enabled: true,
            snapshot_restore_retry_limit: Some(2),
        },
        FastStartMode::None => DgdrFastStartSpec {
            mode: fs.as_str().to_string(),
            load_format: "auto".to_string(),
            model_express_enabled: false,
            gms_enabled: false,
            snapshot_enabled: false,
            snapshot_node_cache_enabled: false,
            snapshot_restore_retry_limit: None,
        },
    });

    Ok(DynamoGraphDeploymentRequest {
        api_version: DGDR_API_VERSION_V1BETA2.to_string(),
        kind: DGDR_KIND.to_string(),
        metadata: DgdrMetadata {
            name: sanitize_k8s_name(cr_name),
            namespace: namespace.to_string(),
            labels,
            annotations,
        },
        spec: DgdrSpec {
            model_id: spec.model_id.clone(),
            tier: spec.tier.clone(),
            gpu_count: spec.gpu_count,
            tensor_parallel_size: spec.tensor_parallel_size,
            max_model_len: spec.max_model_len,
            min_replicas: spec.min_replicas,
            max_replicas: spec.max_replicas,
            control_plane: DgdrControlPlaneSpec::default(),
            placement,
            objective,
            sla,
            serving_topology,
            session_affinity,
            fast_start,
            storage: spec.storage.clone(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::{DeletionPolicy, ParetoTarget, PlacementCloud, SlaClass};

    fn base_dedicated_spec() -> ModelDeploymentSpec {
        ModelDeploymentSpec {
            connection_ref: "prod-conn".to_string(),
            name: "qwen-prod".to_string(),
            model_id: "open/qwen3.8-flash".to_string(),
            tier: "dedicated".to_string(),
            gpu_count: 4,
            tensor_parallel_size: 4,
            max_model_len: Some(32768),
            min_replicas: Some(1),
            max_replicas: Some(4),
            cluster_id: None,
            labels: BTreeMap::from([("env".to_string(), "prod".to_string())]),
            deletion_policy: DeletionPolicy::Retain,
            paused: false,
            storage: None,
            placement: None,
            objective: None,
            sla: None,
            serving_topology: None,
            session_affinity: None,
            fast_start: None,
        }
    }

    #[test]
    fn compiles_full_vendor_neutral_intents_to_dgdr_v1beta2_and_annotations() {
        let mut spec = base_dedicated_spec();
        spec.placement = Some(ModelPlacementSpec {
            cloud: Some(PlacementCloud::Aws),
            region: Some("us-west-2".to_string()),
            cell: Some("fwdi-usw2-prod".to_string()),
            residency_fence: Some(ResidencyFence::UsStrict),
            sovereign_isolation_class: Some(SovereignIsolationClass::DedicatedP0a),
            allow_spot: Some(false),
        });
        spec.objective = Some(ModelObjectiveSpec {
            mode: ObjectiveMode::Pareto,
            pareto_target: Some(ParetoTarget::ThroughputPerGpu),
        });
        spec.sla = Some(ServingSlaSpec {
            class: SlaClass::InteractiveP0,
            ttft_ms: Some(180),
            itl_ms: Some(25),
        });
        spec.serving_topology = Some(ServingTopology::ConditionalDisagg);
        spec.session_affinity = Some(SessionAffinitySpec {
            mode: SessionAffinityMode::Soft24h,
            ttl_seconds: None,
        });
        spec.fast_start = Some(FastStartMode::ModelExpress);

        let dgdr = compile_dgdr_v1beta2("ml-prod", "qwen-prod", &spec).unwrap();
        assert_eq!(dgdr.api_version, "nvidia.com/v1beta2");
        assert_eq!(dgdr.kind, "DynamoGraphDeploymentRequest");
        assert_eq!(dgdr.metadata.name, "qwen-prod");
        assert_eq!(dgdr.metadata.namespace, "ml-prod");
        assert_eq!(
            dgdr.metadata.labels.get("fwdi.ai/residency-fence"),
            Some(&"us_strict".to_string())
        );
        assert_eq!(
            dgdr.metadata.labels.get("fwdi.ai/isolation-class"),
            Some(&"dedicated_p0a".to_string())
        );

        // Zero-etcd, zero-NATS control plane invariants.
        assert_eq!(dgdr.spec.control_plane.discovery_backend, "kubernetes");
        assert_eq!(dgdr.spec.control_plane.request_plane, "tcp");
        assert_eq!(dgdr.spec.control_plane.event_plane, "zmq");

        // Objective Pareto metrics.
        let obj = dgdr.spec.objective.as_ref().unwrap();
        assert_eq!(obj.mode, "pareto");
        assert_eq!(obj.pareto_target.as_deref(), Some("throughput_per_gpu"));
        assert_eq!(
            obj.pareto_metrics,
            vec!["ThroughputPerGPU", "ThroughputPerUser"]
        );

        // SLA -> DRR fairness mapping.
        let sla = dgdr.spec.sla.as_ref().unwrap();
        assert_eq!(sla.class, "interactive_p0");
        assert_eq!(sla.drr_queue, "P0_interactive");
        assert_eq!(sla.drr_quantum, 4096);
        assert_eq!(sla.drr_priority, 3);
        assert_eq!(sla.ttft_ms, Some(180));
        assert_eq!(sla.itl_ms, Some(25));

        // Topology -> conditional disagg policy.
        let topo = dgdr.spec.serving_topology.as_ref().unwrap();
        assert_eq!(topo.mode, "conditional_disagg");
        assert!(topo.disaggregated);
        assert!(topo.conditional_disagg);
        assert_eq!(
            topo.conditional_disagg_policy.as_deref(),
            Some("isl_or_load")
        );
        assert_eq!(topo.kv_transfer_enforcement.as_deref(), Some("required"));

        // Session affinity -> 24h default TTL + 0.9 active decode threshold.
        let aff = dgdr.spec.session_affinity.as_ref().unwrap();
        assert_eq!(aff.mode, "soft_24h");
        assert_eq!(aff.ttl_seconds, Some(86_400));
        assert_eq!(aff.active_decode_blocks_threshold, Some(0.9));

        // Fast start -> modelexpress load format.
        let fs = dgdr.spec.fast_start.as_ref().unwrap();
        assert_eq!(fs.mode, "modelexpress");
        assert_eq!(fs.load_format, "modelexpress");
        assert!(fs.model_express_enabled);
        assert!(!fs.gms_enabled);
        assert!(!fs.snapshot_enabled);

        // Deployment annotations.
        let ann = compile_deployment_annotations(&spec);
        assert_eq!(
            ann.get(DGDR_API_VERSION_LABEL_KEY),
            Some(&"nvidia.com/v1beta2".to_string())
        );
        assert_eq!(
            ann.get(SLA_CLASS_LABEL_KEY),
            Some(&"interactive_p0".to_string())
        );
        assert_eq!(
            ann.get(DRR_QUEUE_LABEL_KEY),
            Some(&"P0_interactive".to_string())
        );
        assert_eq!(ann.get(DRR_QUANTUM_LABEL_KEY), Some(&"4096".to_string()));
        assert_eq!(ann.get(SLA_TTFT_MS_LABEL_KEY), Some(&"180".to_string()));
        assert_eq!(ann.get(SLA_ITL_MS_LABEL_KEY), Some(&"25".to_string()));
        assert_eq!(
            ann.get(SERVING_TOPOLOGY_LABEL_KEY),
            Some(&"conditional_disagg".to_string())
        );
        assert_eq!(
            ann.get(SESSION_AFFINITY_LABEL_KEY),
            Some(&"soft_24h".to_string())
        );
        assert_eq!(
            ann.get(SESSION_AFFINITY_TTL_LABEL_KEY),
            Some(&"86400".to_string())
        );
        assert_eq!(
            ann.get(FAST_START_LABEL_KEY),
            Some(&"modelexpress".to_string())
        );
    }

    #[test]
    fn compiles_all_sla_classes_topologies_affinity_and_fast_start_variants() {
        for (class, queue, quantum, priority) in [
            (SlaClass::InteractiveP0, "P0_interactive", 4096, 3),
            (SlaClass::EvalsRlP1, "P1_evals_rl", 2048, 2),
            (SlaClass::BatchP2, "P2_batch", 512, 1),
            (SlaClass::FlywheelP3, "P3_flywheel", 256, 0),
        ] {
            let mut spec = base_dedicated_spec();
            spec.sla = Some(ServingSlaSpec {
                class,
                ttft_ms: None,
                itl_ms: None,
            });
            let dgdr = compile_dgdr_v1beta2("ml", "test", &spec).unwrap();
            let sla = dgdr.spec.sla.unwrap();
            assert_eq!(sla.drr_queue, queue);
            assert_eq!(sla.drr_quantum, quantum);
            assert_eq!(sla.drr_priority, priority);
        }

        for (topo, disagg, cond, enc) in [
            (ServingTopology::Auto, false, false, false),
            (ServingTopology::Aggregated, false, false, false),
            (ServingTopology::ConditionalDisagg, true, true, false),
            (ServingTopology::DisaggregatedPd, true, false, false),
            (ServingTopology::Epd, true, false, true),
        ] {
            let mut spec = base_dedicated_spec();
            spec.serving_topology = Some(topo);
            let dgdr = compile_dgdr_v1beta2("ml", "test", &spec).unwrap();
            let compiled = dgdr.spec.serving_topology.unwrap();
            assert_eq!(compiled.mode, topo.as_str());
            assert_eq!(compiled.disaggregated, disagg);
            assert_eq!(compiled.conditional_disagg, cond);
            assert_eq!(compiled.decoupled_encoder, enc);
        }

        let mut gms_spec = base_dedicated_spec();
        gms_spec.fast_start = Some(FastStartMode::Gms);
        gms_spec.session_affinity = Some(SessionAffinitySpec {
            mode: SessionAffinityMode::Soft24h,
            ttl_seconds: Some(1800),
        });
        let gms_dgdr = compile_dgdr_v1beta2("ml", "gms-dep", &gms_spec).unwrap();
        let gms_fs = gms_dgdr.spec.fast_start.unwrap();
        assert_eq!(gms_fs.load_format, "gms");
        assert!(gms_fs.gms_enabled);
        assert_eq!(
            gms_dgdr.spec.session_affinity.unwrap().ttl_seconds,
            Some(1800)
        );

        let mut snap_spec = base_dedicated_spec();
        snap_spec.fast_start = Some(FastStartMode::Snapshot);
        snap_spec.session_affinity = Some(SessionAffinitySpec {
            mode: SessionAffinityMode::None,
            ttl_seconds: None,
        });
        let snap_dgdr = compile_dgdr_v1beta2("ml", "snap-dep", &snap_spec).unwrap();
        let snap_fs = snap_dgdr.spec.fast_start.unwrap();
        assert!(snap_fs.snapshot_enabled);
        assert!(snap_fs.snapshot_node_cache_enabled);
        assert_eq!(snap_fs.snapshot_restore_retry_limit, Some(2));
        assert_eq!(snap_dgdr.spec.session_affinity.unwrap().ttl_seconds, None);
    }

    #[test]
    fn fail_closed_rejects_excluded_sovereign_estates_in_any_field() {
        for forbidden in [
            "ent-c050",
            "ENT_C050",
            "entc050-prod",
            "213598696081",
            "aws-213598696081-prod",
            "lc-private-v2",
            "LC_PRIVATE_V2",
            "lcprivatev2",
        ] {
            // In clusterId
            let mut spec = base_dedicated_spec();
            spec.cluster_id = Some(forbidden.to_string());
            let err = validate_deployment_spec("ml", "qwen", &spec).unwrap_err();
            assert_eq!(err.reason, "SovereignPolicyViolation");

            // In placement.cell
            let mut spec_cell = base_dedicated_spec();
            spec_cell.placement = Some(ModelPlacementSpec {
                cell: Some(forbidden.to_string()),
                ..Default::default()
            });
            let err = validate_deployment_spec("ml", "qwen", &spec_cell).unwrap_err();
            assert_eq!(err.reason, "SovereignPolicyViolation");

            // In labels
            let mut spec_label = base_dedicated_spec();
            spec_label
                .labels
                .insert("account".to_string(), forbidden.to_string());
            let err = validate_deployment_spec("ml", "qwen", &spec_label).unwrap_err();
            assert_eq!(err.reason, "SovereignPolicyViolation");

            // In namespace
            let clean = base_dedicated_spec();
            let err = validate_deployment_spec(forbidden, "qwen", &clean).unwrap_err();
            assert_eq!(err.reason, "SovereignPolicyViolation");
        }

        // Protected AWS account inside CMEK ARN must also fail closed.
        let mut spec_cmek = base_dedicated_spec();
        spec_cmek.storage = Some(ModelStorageSpec {
            cmek_key_uri: Some(
                "arn:aws:kms:us-east-1:213598696081:key/1234abcd-12ab-34cd-56ef-1234567890ab"
                    .to_string(),
            ),
            ..Default::default()
        });
        let err = validate_deployment_spec("ml", "qwen", &spec_cmek).unwrap_err();
        assert_eq!(err.reason, "SovereignPolicyViolation");
    }

    #[test]
    fn fail_closed_rejects_sovereign_p0b_shared_or_spot_topologies_and_allows_isolated_private() {
        let make_p0b = || {
            let mut spec = base_dedicated_spec();
            spec.tier = "private".to_string();
            spec.placement = Some(ModelPlacementSpec {
                cloud: Some(PlacementCloud::Gcp),
                region: Some("europe-west4".to_string()),
                cell: Some("fwdi-euw4-private".to_string()),
                residency_fence: Some(ResidencyFence::EuStrict),
                sovereign_isolation_class: Some(SovereignIsolationClass::SovereignP0b),
                allow_spot: Some(false),
            });
            spec.serving_topology = Some(ServingTopology::DisaggregatedPd);
            spec.fast_start = Some(FastStartMode::Gms);
            spec
        };

        // Valid isolated Sovereign P0b succeeds and enforces strict locks in DGDR v1beta2.
        let valid = make_p0b();
        let dgdr = compile_dgdr_v1beta2("sovereign-ns", "eu-p0b", &valid).unwrap();
        let pl = dgdr.spec.placement.unwrap();
        assert!(!pl.spot_allowed);
        assert_eq!(pl.lending_limit, Some(0));
        assert!(!pl.shared_pool_allowed);
        assert!(!pl.shared_snapshot_allowed);

        // 1. Serverless / shared tier rejected
        let mut bad_tier = make_p0b();
        bad_tier.tier = "serverless".to_string();
        assert_eq!(
            validate_deployment_spec("sovereign-ns", "eu-p0b", &bad_tier)
                .unwrap_err()
                .reason,
            "SovereignPolicyViolation"
        );

        // 2. allowSpot: true rejected
        let mut bad_spot = make_p0b();
        bad_spot.placement.as_mut().unwrap().allow_spot = Some(true);
        assert_eq!(
            validate_deployment_spec("sovereign-ns", "eu-p0b", &bad_spot)
                .unwrap_err()
                .reason,
            "SovereignPolicyViolation"
        );

        // 3. Shared Spot encoder (epd) topology rejected
        let mut bad_epd = make_p0b();
        bad_epd.serving_topology = Some(ServingTopology::Epd);
        assert_eq!(
            validate_deployment_spec("sovereign-ns", "eu-p0b", &bad_epd)
                .unwrap_err()
                .reason,
            "SovereignPolicyViolation"
        );

        // 4. Shared P2P ModelExpress fastStart rejected
        let mut bad_mx = make_p0b();
        bad_mx.fast_start = Some(FastStartMode::ModelExpress);
        assert_eq!(
            validate_deployment_spec("sovereign-ns", "eu-p0b", &bad_mx)
                .unwrap_err()
                .reason,
            "SovereignPolicyViolation"
        );

        // 5. Snapshot without tenant CMEK rejected on Sovereign P0b
        let mut bad_snap = make_p0b();
        bad_snap.fast_start = Some(FastStartMode::Snapshot);
        assert_eq!(
            validate_deployment_spec("sovereign-ns", "eu-p0b", &bad_snap)
                .unwrap_err()
                .reason,
            "SovereignPolicyViolation"
        );
        // Snapshot WITH tenant CMEK is permitted (with sharedSnapshotAllowed=false).
        bad_snap.storage = Some(ModelStorageSpec {
            cmek_key_uri: Some("kms://keys/sovereign-eu-key".to_string()),
            ..Default::default()
        });
        let snap_dgdr = compile_dgdr_v1beta2("sovereign-ns", "eu-p0b", &bad_snap).unwrap();
        assert!(!snap_dgdr.spec.placement.unwrap().shared_snapshot_allowed);

        // 6. Global residency fence rejected on Sovereign P0b
        let mut bad_global = make_p0b();
        bad_global.placement.as_mut().unwrap().residency_fence = Some(ResidencyFence::Global);
        assert_eq!(
            validate_deployment_spec("sovereign-ns", "eu-p0b", &bad_global)
                .unwrap_err()
                .reason,
            "SovereignPolicyViolation"
        );

        // 7. Implicit P0b marker in clusterId requesting serverless/spot rejected
        let mut implicit_p0b = base_dedicated_spec();
        implicit_p0b.tier = "serverless".to_string();
        implicit_p0b.cluster_id = Some("clu-sovereign-p0b-eu".to_string());
        assert_eq!(
            validate_deployment_spec("ml", "qwen", &implicit_p0b)
                .unwrap_err()
                .reason,
            "SovereignPolicyViolation"
        );

        // 8. User labels trying to opt into spot or shared pools rejected on Sovereign P0b
        let mut bad_label = make_p0b();
        bad_label
            .labels
            .insert("capacity-class".to_string(), "spot".to_string());
        assert_eq!(
            validate_deployment_spec("sovereign-ns", "eu-p0b", &bad_label)
                .unwrap_err()
                .reason,
            "SovereignPolicyViolation"
        );

        // Benign labels containing substrings like "timestamps" or explicit "allow-spot=false" are allowed.
        let mut benign_label = make_p0b();
        benign_label
            .labels
            .insert("timestamps".to_string(), "enabled".to_string());
        benign_label
            .labels
            .insert("allow-spot".to_string(), "false".to_string());
        assert!(validate_deployment_spec("sovereign-ns", "eu-p0b", &benign_label).is_ok());
    }

    #[test]
    fn legacy_spec_compiles_minimal_dgdr_v1beta2_with_zero_serving_intent_annotations() {
        let spec = base_dedicated_spec();
        assert!(compile_deployment_annotations(&spec).is_empty());

        let dgdr = compile_dgdr_v1beta2("ml", "legacy-qwen", &spec).unwrap();
        let json = serde_json::to_value(&dgdr).unwrap();
        assert_eq!(json["apiVersion"], "nvidia.com/v1beta2");
        assert_eq!(json["kind"], "DynamoGraphDeploymentRequest");
        assert!(json["spec"].get("placement").is_none());
        assert!(json["spec"].get("objective").is_none());
        assert!(json["spec"].get("sla").is_none());
        assert!(json["spec"].get("servingTopology").is_none());
        assert!(json["spec"].get("sessionAffinity").is_none());
        assert!(json["spec"].get("fastStart").is_none());
        assert!(
            dgdr.metadata
                .labels
                .keys()
                .all(|k| k == MANAGED_BY_LABEL_KEY || k.starts_with("fwdi.ai/"))
        );
    }

    #[test]
    fn enforces_strict_residency_purity_and_intent_bounds() {
        // UK and Switzerland are strictly excluded from eu_strict!
        assert!(region_matches_residency_fence(
            "europe-west4",
            ResidencyFence::EuStrict
        ));
        assert!(region_matches_residency_fence(
            "eu-central-1",
            ResidencyFence::EuStrict
        ));
        assert!(!region_matches_residency_fence(
            "eu-west-2",
            ResidencyFence::EuStrict
        ));
        assert!(!region_matches_residency_fence(
            "europe-west2",
            ResidencyFence::EuStrict
        ));
        assert!(!region_matches_residency_fence(
            "eu-central-2",
            ResidencyFence::EuStrict
        ));
        assert!(!region_matches_residency_fence(
            "europe-west6",
            ResidencyFence::EuStrict
        ));
        assert!(region_matches_residency_fence(
            "eu-west-2",
            ResidencyFence::Uk
        ));
        assert!(region_matches_residency_fence(
            "europe-west6",
            ResidencyFence::Ch
        ));
        assert!(region_matches_residency_fence(
            "ca-central-1",
            ResidencyFence::Ca
        ));
        assert!(!region_matches_residency_fence(
            "ca-central-1",
            ResidencyFence::UsStrict
        ));
        assert!(region_matches_residency_fence(
            "me-central-1",
            ResidencyFence::Me
        ));
        assert!(region_matches_residency_fence(
            "sa-east-1",
            ResidencyFence::BrStrict
        ));
        assert!(region_matches_residency_fence(
            "ap-northeast-1",
            ResidencyFence::ApacStrict
        ));

        // Cross-residency mismatch fails closed.
        let mut cross = base_dedicated_spec();
        cross.placement = Some(ModelPlacementSpec {
            region: Some("us-west-2".to_string()),
            residency_fence: Some(ResidencyFence::EuStrict),
            ..Default::default()
        });
        assert_eq!(
            validate_deployment_spec("ml", "qwen", &cross)
                .unwrap_err()
                .reason,
            "InvalidPlacementSpec"
        );

        // paretoTarget requires mode == pareto.
        let mut bad_obj = base_dedicated_spec();
        bad_obj.objective = Some(ModelObjectiveSpec {
            mode: ObjectiveMode::Latency,
            pareto_target: Some(ParetoTarget::ThroughputPerGpu),
        });
        assert_eq!(
            validate_deployment_spec("ml", "qwen", &bad_obj)
                .unwrap_err()
                .reason,
            "InvalidObjectiveSpec"
        );

        // Zero TTFT / ITL or TTL on affinity=none fails closed.
        let mut bad_sla = base_dedicated_spec();
        bad_sla.sla = Some(ServingSlaSpec {
            class: SlaClass::InteractiveP0,
            ttft_ms: Some(0),
            itl_ms: None,
        });
        assert_eq!(
            validate_deployment_spec("ml", "qwen", &bad_sla)
                .unwrap_err()
                .reason,
            "InvalidServingIntentSpec"
        );

        let mut bad_aff = base_dedicated_spec();
        bad_aff.session_affinity = Some(SessionAffinitySpec {
            mode: SessionAffinityMode::None,
            ttl_seconds: Some(3600),
        });
        assert_eq!(
            validate_deployment_spec("ml", "qwen", &bad_aff)
                .unwrap_err()
                .reason,
            "InvalidServingIntentSpec"
        );
    }

    #[test]
    fn client_placement_and_objective_serialization_matches_api_contract() {
        let placement = ModelPlacementSpec {
            cloud: Some(PlacementCloud::Gcp),
            region: Some("europe-west4".to_string()),
            cell: Some("fwdi-euw4-prod".to_string()),
            residency_fence: Some(ResidencyFence::EuStrict),
            sovereign_isolation_class: Some(SovereignIsolationClass::Standard),
            allow_spot: Some(true),
        };
        assert_eq!(
            to_client_placement(&placement),
            serde_json::json!({
                "cloud": "gcp",
                "region": "europe-west4",
                "cell": "fwdi-euw4-prod",
                "residencyFence": "eu_strict",
                "sovereignIsolationClass": "standard",
                "allowSpot": true,
            })
        );

        assert_eq!(
            to_client_objective(&ModelObjectiveSpec {
                mode: ObjectiveMode::Latency,
                pareto_target: None,
            }),
            "latency"
        );
        assert_eq!(
            to_client_objective(&ModelObjectiveSpec {
                mode: ObjectiveMode::Throughput,
                pareto_target: None,
            }),
            "throughput"
        );
        assert_eq!(
            to_client_objective(&ModelObjectiveSpec {
                mode: ObjectiveMode::Cost,
                pareto_target: None,
            }),
            "cost"
        );
        assert_eq!(
            to_client_objective(&ModelObjectiveSpec {
                mode: ObjectiveMode::Balanced,
                pareto_target: None,
            }),
            "balanced"
        );
        assert_eq!(
            to_client_objective(&ModelObjectiveSpec {
                mode: ObjectiveMode::Pareto,
                pareto_target: None,
            }),
            "pareto"
        );
        assert_eq!(
            to_client_objective(&ModelObjectiveSpec {
                mode: ObjectiveMode::Pareto,
                pareto_target: Some(ParetoTarget::ThroughputPerUser),
            }),
            "pareto:throughput_per_user"
        );
    }
}
