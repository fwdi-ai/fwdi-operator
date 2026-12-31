use crate::crd::{
    Condition, DeletionPolicy, KvOffloadTier, MANAGED_BY_LABEL_KEY, MANAGED_BY_LABEL_VAL,
    ModelDeploymentSpec, ModelDeploymentStatus, ModelStorageSpec,
    RESERVED_SERVING_INTENT_LABEL_KEYS, RESERVED_STORAGE_LABEL_KEYS, WeightCacheTier,
};
use crate::dynamo::{
    compile_deployment_annotations, to_client_objective, to_client_placement,
    validate_deployment_spec,
};
use fwdi_client::{
    ClientError, CreateDeploymentRequest, DeploymentRecord, ForwardClient, UpdateDeploymentRequest,
};
use std::collections::BTreeMap;
use std::time::Duration;

const MAX_LORA_ADAPTER_REF_LEN: usize = 512;
const MAX_CMEK_KEY_URI_LEN: usize = 1024;

impl From<WeightCacheTier> for fwdi_client::WeightCacheTier {
    fn from(tier: WeightCacheTier) -> Self {
        match tier {
            WeightCacheTier::Auto => Self::Auto,
            WeightCacheTier::Standard => Self::Standard,
            WeightCacheTier::Performance => Self::Performance,
            WeightCacheTier::Extreme => Self::Extreme,
        }
    }
}

impl From<KvOffloadTier> for fwdi_client::KvOffloadTier {
    fn from(tier: KvOffloadTier) -> Self {
        match tier {
            KvOffloadTier::Auto => Self::Auto,
            KvOffloadTier::None => Self::None,
            KvOffloadTier::Extreme => Self::Extreme,
        }
    }
}

impl From<&ModelStorageSpec> for fwdi_client::ModelStorageSpec {
    fn from(storage: &ModelStorageSpec) -> Self {
        Self {
            weight_cache_tier: storage.weight_cache_tier.into(),
            kv_offload_tier: storage.kv_offload_tier.into(),
            lora_adapter_ref: storage.lora_adapter_ref.clone(),
            cmek_key_uri: storage.cmek_key_uri.clone(),
        }
    }
}

/// Convert a CRD `ModelStorageSpec` into the typed Forward API `fwdi_client::ModelStorageSpec`.
pub fn to_client_storage_spec(storage: &ModelStorageSpec) -> fwdi_client::ModelStorageSpec {
    storage.into()
}

/// Deterministic externalId binding a Kubernetes CR to its remote Forward deployment.
pub fn build_external_id(cluster_uid: &str, namespace: &str, name: &str) -> String {
    format!("k8s:{cluster_uid}:{namespace}:{name}")
}

fn is_valid_kms_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn is_valid_hierarchical_kms_uri(uri: &str) -> bool {
    let parts: Vec<&str> = uri.split('/').collect();
    match parts.as_slice() {
        [
            "projects",
            project,
            "locations",
            location,
            "keyRings",
            keyring,
            "cryptoKeys",
            key,
        ] => {
            is_valid_kms_segment(project)
                && is_valid_kms_segment(location)
                && is_valid_kms_segment(keyring)
                && is_valid_kms_segment(key)
        }
        [
            "projects",
            project,
            "locations",
            location,
            "keyRings",
            keyring,
            "cryptoKeys",
            key,
            "cryptoKeyVersions",
            version,
        ] => {
            is_valid_kms_segment(project)
                && is_valid_kms_segment(location)
                && is_valid_kms_segment(keyring)
                && is_valid_kms_segment(key)
                && is_valid_kms_segment(version)
        }
        _ => false,
    }
}

fn is_valid_arn_kms_uri(uri: &str) -> bool {
    let parts: Vec<&str> = uri.splitn(6, ':').collect();
    let [arn, partition, service, region, account, resource] = parts.as_slice() else {
        return false;
    };
    if *arn != "arn" || !matches!(*partition, "aws" | "aws-us-gov" | "aws-cn") || *service != "kms"
    {
        return false;
    }
    if region.is_empty()
        || region.starts_with('-')
        || region.ends_with('-')
        || !region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    if account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(key_id) = resource.strip_prefix("key/") {
        return is_valid_kms_segment(key_id) && !key_id.contains(':');
    }
    if let Some(alias) = resource.strip_prefix("alias/") {
        return !alias.is_empty()
            && !alias.starts_with('/')
            && !alias.ends_with('/')
            && alias
                .split('/')
                .all(|seg| is_valid_kms_segment(seg) && !seg.contains(':'));
    }
    false
}

fn is_valid_kms_scheme_uri(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("kms://") else {
        return false;
    };
    !rest.is_empty()
        && !rest.starts_with('/')
        && !rest.ends_with('/')
        && rest.split('/').all(is_valid_kms_segment)
}

fn validate_lora_adapter_ref(lora_ref: &str) -> Result<(), String> {
    if lora_ref.trim().is_empty() {
        return Err("spec.storage.loraAdapterRef must not be empty or whitespace".to_string());
    }
    if lora_ref
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(
            "spec.storage.loraAdapterRef must not contain whitespace or control characters"
                .to_string(),
        );
    }
    if lora_ref.len() > MAX_LORA_ADAPTER_REF_LEN {
        return Err(format!(
            "spec.storage.loraAdapterRef must not exceed {MAX_LORA_ADAPTER_REF_LEN} characters"
        ));
    }

    let (base_ref, digest) = match lora_ref.split_once('@') {
        Some((base, digest)) => (base, Some(digest)),
        None => (lora_ref, None),
    };

    if let Some(digest) = digest {
        let Some(hex) = digest.strip_prefix("sha256:") else {
            return Err(
                "spec.storage.loraAdapterRef digest must use '@sha256:<64-hex>' format".to_string(),
            );
        };
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(
                "spec.storage.loraAdapterRef '@sha256:' digest must be exactly 64 hexadecimal characters"
                    .to_string(),
            );
        }
    }

    let path_part = if let Some((scheme, rest)) = base_ref.split_once("://") {
        if scheme.is_empty()
            || !scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err("spec.storage.loraAdapterRef has an invalid URI scheme".to_string());
        }
        rest
    } else {
        base_ref
    };

    if path_part.is_empty() || path_part.starts_with('/') || path_part.ends_with('/') {
        return Err(
            "spec.storage.loraAdapterRef must be a non-empty artifact reference".to_string(),
        );
    }

    let segments: Vec<&str> = path_part.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(
                "spec.storage.loraAdapterRef must not contain empty or relative path segments"
                    .to_string(),
            );
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        {
            return Err("spec.storage.loraAdapterRef contains unsupported characters".to_string());
        }
        if let Some((left, right)) = seg.split_once(':') {
            let allowed_colon_pos = idx == 0 || idx + 1 == segments.len();
            if !allowed_colon_pos || left.is_empty() || right.is_empty() || right.contains(':') {
                return Err(
                    "spec.storage.loraAdapterRef has an invalid ':' tag or port qualifier"
                        .to_string(),
                );
            }
        }
    }

    Ok(())
}

fn validate_cmek_key_uri(cmek_uri: &str) -> Result<(), String> {
    if cmek_uri.trim().is_empty() {
        return Err("spec.storage.cmekKeyUri must not be empty or whitespace".to_string());
    }
    if cmek_uri
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(
            "spec.storage.cmekKeyUri must not contain whitespace or control characters".to_string(),
        );
    }
    if cmek_uri.len() > MAX_CMEK_KEY_URI_LEN {
        return Err(format!(
            "spec.storage.cmekKeyUri must not exceed {MAX_CMEK_KEY_URI_LEN} characters"
        ));
    }
    if is_valid_hierarchical_kms_uri(cmek_uri)
        || is_valid_arn_kms_uri(cmek_uri)
        || is_valid_kms_scheme_uri(cmek_uri)
    {
        return Ok(());
    }
    Err(
        "spec.storage.cmekKeyUri must be a valid KMS key URI ('projects/.../locations/.../keyRings/.../cryptoKeys/...', 'arn:aws:kms:...', or 'kms://...')"
            .to_string(),
    )
}

/// Validate declarative storage fields before reconciling against the remote Forward API.
pub fn validate_storage_spec(storage: &ModelStorageSpec) -> Result<(), String> {
    if let Some(lora_ref) = storage.lora_adapter_ref.as_deref() {
        validate_lora_adapter_ref(lora_ref)?;
    }
    if let Some(cmek_uri) = storage.cmek_key_uri.as_deref() {
        validate_cmek_key_uri(cmek_uri)?;
    }
    Ok(())
}

/// Effective remote label set merging user labels with operator ownership metadata.
///
/// Reserved `fwdi.ai/*` storage and serving-intent label keys are unconditionally stripped so
/// user-supplied `spec.labels` cannot bypass typed validation even when declarative spec fields
/// are `None`. Declarative storage settings are transmitted exclusively via the typed `storage`
/// field, while serving-intent annotations are compiled deterministically via
/// [`effective_labels_for_spec`].
pub fn effective_labels(
    user_labels: &BTreeMap<String, String>,
    namespace: &str,
    name: &str,
) -> BTreeMap<String, String> {
    let mut out = user_labels.clone();
    for reserved_key in RESERVED_STORAGE_LABEL_KEYS {
        out.remove(reserved_key);
    }
    for reserved_key in RESERVED_SERVING_INTENT_LABEL_KEYS {
        out.remove(reserved_key);
    }
    out.insert(
        MANAGED_BY_LABEL_KEY.to_string(),
        MANAGED_BY_LABEL_VAL.to_string(),
    );
    out.insert("k8s-namespace".to_string(), namespace.to_string());
    out.insert("k8s-name".to_string(), name.to_string());
    out
}

/// Effective remote label set combining sanitized user labels, operator ownership metadata, and
/// compiled vendor-neutral serving-intent annotations (`sla`, `servingTopology`,
/// `sessionAffinity`, `fastStart`).
pub fn effective_labels_for_spec(
    spec: &ModelDeploymentSpec,
    namespace: &str,
    name: &str,
) -> BTreeMap<String, String> {
    let mut out = effective_labels(&spec.labels, namespace, name);
    out.extend(compile_deployment_annotations(spec));
    out
}

/// Build the typed `CreateDeploymentRequest` for a `ModelDeployment` reconciliation.
pub fn build_create_request(
    spec: &ModelDeploymentSpec,
    external_id: &str,
    target_labels: BTreeMap<String, String>,
    target_storage: Option<fwdi_client::ModelStorageSpec>,
) -> CreateDeploymentRequest {
    CreateDeploymentRequest {
        name: spec.name.clone(),
        model_id: spec.model_id.clone(),
        tier: spec.tier.clone(),
        gpu_count: Some(spec.gpu_count),
        tensor_parallel_size: Some(spec.tensor_parallel_size),
        max_model_len: spec.max_model_len,
        min_replicas: spec.min_replicas,
        max_replicas: spec.max_replicas,
        external_id: Some(external_id.to_string()),
        labels: target_labels,
        cluster_id: spec.cluster_id.clone(),
        placement: spec.placement.as_ref().map(to_client_placement),
        objective: spec.objective.as_ref().map(to_client_objective),
        storage: target_storage,
    }
}

/// Build the typed `UpdateDeploymentRequest` for reconciling deployment drift.
pub fn build_update_request(
    spec: &ModelDeploymentSpec,
    target_labels: BTreeMap<String, String>,
    target_storage: Option<fwdi_client::ModelStorageSpec>,
) -> UpdateDeploymentRequest {
    UpdateDeploymentRequest {
        gpu_count: Some(spec.gpu_count),
        tensor_parallel_size: Some(spec.tensor_parallel_size),
        max_model_len: spec.max_model_len,
        min_replicas: spec.min_replicas,
        max_replicas: spec.max_replicas,
        labels: Some(target_labels),
        storage: target_storage,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Synced {
        status: ModelDeploymentStatus,
        requeue_after: Duration,
    },
    Deleted {
        remote_deleted: bool,
    },
    ConflictRetry {
        requeue_after: Duration,
        reason: String,
    },
    Degraded {
        status: ModelDeploymentStatus,
        requeue_after: Duration,
    },
}

fn make_status(
    dep: &DeploymentRecord,
    external_id: &str,
    reason: &str,
    msg: &str,
) -> ModelDeploymentStatus {
    let is_ready = dep.status.eq_ignore_ascii_case("running");
    ModelDeploymentStatus {
        deployment_id: Some(dep.id.clone()),
        external_id: Some(external_id.to_string()),
        etag: dep.etag.clone(),
        observed_state: Some(dep.status.clone()),
        desired_generation: Some(dep.desired_generation),
        observed_generation: dep.observed_generation,
        conditions: vec![
            Condition {
                r#type: "Synced".to_string(),
                status: "True".to_string(),
                reason: reason.to_string(),
                message: msg.to_string(),
                last_transition_time: Some(dep.updated_at.clone()),
            },
            Condition {
                r#type: "Ready".to_string(),
                status: if is_ready { "True" } else { "False" }.to_string(),
                reason: dep.status.clone(),
                message: format!("Observed Forward deployment status: {}", dep.status),
                last_transition_time: Some(dep.updated_at.clone()),
            },
        ],
    }
}

fn is_default_storage(storage: &fwdi_client::ModelStorageSpec) -> bool {
    *storage == fwdi_client::ModelStorageSpec::default()
}

fn storage_differs(
    existing: Option<&fwdi_client::ModelStorageSpec>,
    target: Option<&fwdi_client::ModelStorageSpec>,
) -> bool {
    match (existing, target) {
        (None, None) => false,
        (Some(e), None) => !is_default_storage(e),
        (None, Some(t)) => !is_default_storage(t),
        (Some(e), Some(t)) => e != t,
    }
}

/// Determine whether a remote `DeploymentRecord` has drifted from the desired CR spec.
pub fn needs_patch(
    existing: &DeploymentRecord,
    spec: &ModelDeploymentSpec,
    target_labels: &BTreeMap<String, String>,
    target_storage: Option<&fwdi_client::ModelStorageSpec>,
) -> bool {
    existing.gpu_count != spec.gpu_count
        || existing.tensor_parallel_size != spec.tensor_parallel_size
        || existing.labels != *target_labels
        || existing.max_model_len != spec.max_model_len
        || existing.min_replicas != spec.min_replicas
        || existing.max_replicas != spec.max_replicas
        || storage_differs(existing.storage.as_ref(), target_storage)
}

/// Pure, deterministic reconciliation step for one `ModelDeployment` against `ForwardClient`.
pub async fn reconcile_model_deployment(
    client: &ForwardClient,
    cluster_uid: &str,
    namespace: &str,
    cr_name: &str,
    spec: &ModelDeploymentSpec,
    prior_status: Option<&ModelDeploymentStatus>,
    is_deleting: bool,
) -> ReconcileOutcome {
    let external_id = build_external_id(cluster_uid, namespace, cr_name);

    if is_deleting {
        if spec.deletion_policy == DeletionPolicy::Retain {
            return ReconcileOutcome::Deleted {
                remote_deleted: false,
            };
        }
        // Always resolve the live deployment and fresh ETag before deleting so stale
        // prior_status ETags cannot trap deletion in an infinite 412 loop, and never
        // swallow transient lookup errors as "already deleted".
        let live_dep = match client
            .list_deployments(Some(&external_id), &BTreeMap::new(), Some(10), None)
            .await
        {
            Ok(list) => list
                .deployments
                .into_iter()
                .find(|d| !d.status.eq_ignore_ascii_case("deleted")),
            Err(err) => {
                return degraded_outcome(prior_status, &external_id, "DeleteLookupFailed", err);
            }
        };

        if let Some(dep) = live_dep {
            match client.delete_deployment(&dep.id, dep.etag.clone()).await {
                Ok(_) => {
                    return ReconcileOutcome::Deleted {
                        remote_deleted: true,
                    };
                }
                Err(ClientError::Api(api)) if api.status_code == 404 => {
                    return ReconcileOutcome::Deleted {
                        remote_deleted: false,
                    };
                }
                Err(ClientError::Api(api)) if api.status_code == 412 => {
                    return ReconcileOutcome::ConflictRetry {
                        requeue_after: Duration::from_secs(2),
                        reason: format!("PRECONDITION_FAILED on delete: {}", api.message),
                    };
                }
                Err(err) => {
                    let mut outcome =
                        degraded_outcome(prior_status, &external_id, "DeleteFailed", err);
                    if let ReconcileOutcome::Degraded { ref mut status, .. } = outcome {
                        status.deployment_id = Some(dep.id);
                    }
                    return outcome;
                }
            }
        }
        return ReconcileOutcome::Deleted {
            remote_deleted: false,
        };
    }

    if spec.paused {
        let mut status = prior_status.cloned().unwrap_or_default();
        status.external_id = Some(external_id);
        status.conditions = vec![Condition {
            r#type: "Paused".to_string(),
            status: "True".to_string(),
            reason: "ReconciliationPaused".to_string(),
            message: "spec.paused is true; remote deployment not mutated.".to_string(),
            last_transition_time: None,
        }];
        return ReconcileOutcome::Synced {
            status,
            requeue_after: Duration::from_secs(60),
        };
    }

    if let Err(err) = validate_deployment_spec(namespace, cr_name, spec) {
        let mut status = prior_status.cloned().unwrap_or_default();
        status.external_id = Some(external_id);
        status.conditions = vec![Condition {
            r#type: "Degraded".to_string(),
            status: "True".to_string(),
            reason: err.reason.to_string(),
            message: err.message,
            last_transition_time: None,
        }];
        return ReconcileOutcome::Degraded {
            status,
            requeue_after: Duration::from_secs(60),
        };
    }

    let target_labels = effective_labels_for_spec(spec, namespace, cr_name);
    let target_storage = spec.storage.as_ref().map(to_client_storage_spec);

    // 1. Discover existing deployment by externalId (idempotent across controller restarts).
    let existing = match client
        .list_deployments(Some(&external_id), &BTreeMap::new(), Some(10), None)
        .await
    {
        Ok(list) => list
            .deployments
            .into_iter()
            .find(|d| !d.status.eq_ignore_ascii_case("deleted")),
        Err(err) => {
            return degraded_outcome(prior_status, &external_id, "ListFailed", err);
        }
    };

    match existing {
        None => {
            let create_req =
                build_create_request(spec, &external_id, target_labels, target_storage);
            let idem_key = format!("op-create-{external_id}");
            match client.create_deployment(&create_req, Some(idem_key)).await {
                Ok(created) => {
                    let requeue = if created.status.eq_ignore_ascii_case("running") {
                        Duration::from_secs(60)
                    } else {
                        Duration::from_secs(5)
                    };
                    ReconcileOutcome::Synced {
                        status: make_status(
                            &created,
                            &external_id,
                            "Created",
                            "Created Forward deployment.",
                        ),
                        requeue_after: requeue,
                    }
                }
                Err(err) => degraded_outcome(prior_status, &external_id, "CreateFailed", err),
            }
        }
        Some(dep) => {
            if needs_patch(&dep, spec, &target_labels, target_storage.as_ref()) {
                // If user explicitly removed a previously non-default spec.storage, send
                // an explicit default ModelStorageSpec so the server resets back to auto.
                let patch_storage = target_storage.or_else(|| {
                    dep.storage
                        .as_ref()
                        .filter(|s| !is_default_storage(s))
                        .map(|_| fwdi_client::ModelStorageSpec::default())
                });
                let patch_req = build_update_request(spec, target_labels, patch_storage);
                match client
                    .update_deployment(&dep.id, &patch_req, dep.etag.clone())
                    .await
                {
                    Ok(updated) => ReconcileOutcome::Synced {
                        status: make_status(
                            &updated,
                            &external_id,
                            "Updated",
                            "Reconciled deployment drift.",
                        ),
                        requeue_after: Duration::from_secs(5),
                    },
                    Err(ClientError::Api(api)) if api.status_code == 412 => {
                        ReconcileOutcome::ConflictRetry {
                            requeue_after: Duration::from_secs(2),
                            reason: format!("ETag conflict on {}: {}", dep.id, api.message),
                        }
                    }
                    Err(err) => degraded_outcome(prior_status, &external_id, "UpdateFailed", err),
                }
            } else {
                let requeue = if dep.status.eq_ignore_ascii_case("running") {
                    Duration::from_secs(60)
                } else {
                    Duration::from_secs(5)
                };
                ReconcileOutcome::Synced {
                    status: make_status(
                        &dep,
                        &external_id,
                        "InSync",
                        "Remote deployment matches desired spec.",
                    ),
                    requeue_after: requeue,
                }
            }
        }
    }
}

fn degraded_outcome(
    prior: Option<&ModelDeploymentStatus>,
    external_id: &str,
    reason: &str,
    err: ClientError,
) -> ReconcileOutcome {
    let (code_reason, requeue) = match &err {
        ClientError::Api(api) if api.status_code == 429 || api.status_code == 503 => (
            api.code.clone(),
            Duration::from_secs_f64(api.retry_after_seconds.unwrap_or(10.0).max(1.0)),
        ),
        ClientError::Api(api) if api.status_code == 401 || api.status_code == 403 => {
            (api.code.clone(), Duration::from_secs(60))
        }
        _ => (reason.to_string(), Duration::from_secs(15)),
    };
    let mut status = prior.cloned().unwrap_or_default();
    status.external_id = Some(external_id.to_string());
    status.conditions = vec![Condition {
        r#type: "Degraded".to_string(),
        status: "True".to_string(),
        reason: code_reason,
        message: err.to_string(),
        last_transition_time: None,
    }];
    ReconcileOutcome::Degraded {
        status,
        requeue_after: requeue,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::{
        STORAGE_CMEK_KEY_URI_LABEL_KEY, STORAGE_KV_OFFLOAD_TIER_LABEL_KEY,
        STORAGE_LORA_ADAPTER_REF_LABEL_KEY, STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY,
    };

    const LONG_HIERARCHICAL_CMEK_URI: &str = "projects/prod-inference-platform-01/locations/us-central1/keyRings/inference-model-weights-keyring-primary/cryptoKeys/deployment-cmek-key-primary-v1/cryptoKeyVersions/42";
    const PINNED_LORA_REF: &str = "registry.example.internal/org/domain-adapter@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_spec(storage: Option<ModelStorageSpec>) -> ModelDeploymentSpec {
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
            cluster_id: Some("clu_prod_1".to_string()),
            labels: BTreeMap::from([("env".to_string(), "prod".to_string())]),
            deletion_policy: DeletionPolicy::Retain,
            paused: false,
            storage,
            placement: None,
            objective: None,
            sla: None,
            serving_topology: None,
            session_affinity: None,
            fast_start: None,
        }
    }

    fn sample_existing_record(
        spec: &ModelDeploymentSpec,
        labels: BTreeMap<String, String>,
        storage: Option<fwdi_client::ModelStorageSpec>,
    ) -> DeploymentRecord {
        DeploymentRecord {
            id: "dep_1".to_string(),
            tenant_id: "org_1".to_string(),
            name: spec.name.clone(),
            model_id: spec.model_id.clone(),
            tier: spec.tier.clone(),
            status: "running".to_string(),
            gpu_count: spec.gpu_count,
            tensor_parallel_size: spec.tensor_parallel_size,
            max_model_len: spec.max_model_len,
            min_replicas: spec.min_replicas,
            max_replicas: spec.max_replicas,
            storage,
            alias: "qwen-prod".to_string(),
            desired_generation: 1,
            observed_generation: Some(1),
            external_id: Some("k8s:clu1:ml:qwen".to_string()),
            labels,
            desired_state: Some("running".to_string()),
            observed_state: Some("running".to_string()),
            etag: Some("\"etag_v1\"".to_string()),
            cluster_id: spec.cluster_id.clone(),
            created_at: "2026-12-30T00:00:00Z".to_string(),
            updated_at: "2026-12-30T00:00:00Z".to_string(),
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn effective_labels_unconditionally_strips_reserved_storage_labels() {
        let user = BTreeMap::from([
            ("env".to_string(), "prod".to_string()),
            ("team".to_string(), "inference".to_string()),
            (
                STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY.to_string(),
                "extreme".to_string(),
            ),
            (
                STORAGE_KV_OFFLOAD_TIER_LABEL_KEY.to_string(),
                "extreme".to_string(),
            ),
            (
                STORAGE_LORA_ADAPTER_REF_LABEL_KEY.to_string(),
                "spoofed/adapter".to_string(),
            ),
            (
                STORAGE_CMEK_KEY_URI_LABEL_KEY.to_string(),
                "kms://spoofed/key".to_string(),
            ),
            (MANAGED_BY_LABEL_KEY.to_string(), "someone-else".to_string()),
        ]);
        let labels = effective_labels(&user, "ml", "qwen");

        assert_eq!(
            labels,
            BTreeMap::from([
                ("env".to_string(), "prod".to_string()),
                ("k8s-name".to_string(), "qwen".to_string()),
                ("k8s-namespace".to_string(), "ml".to_string()),
                (
                    MANAGED_BY_LABEL_KEY.to_string(),
                    MANAGED_BY_LABEL_VAL.to_string(),
                ),
                ("team".to_string(), "inference".to_string()),
            ])
        );
        for reserved in RESERVED_STORAGE_LABEL_KEYS {
            assert!(!labels.contains_key(reserved));
        }
        assert!(labels.keys().all(|k| !k.starts_with("fwdi.ai/")));
    }

    #[test]
    fn to_client_storage_spec_maps_all_tiers_and_optional_refs() {
        assert_eq!(
            fwdi_client::WeightCacheTier::from(WeightCacheTier::Auto),
            fwdi_client::WeightCacheTier::Auto
        );
        assert_eq!(
            fwdi_client::WeightCacheTier::from(WeightCacheTier::Standard),
            fwdi_client::WeightCacheTier::Standard
        );
        assert_eq!(
            fwdi_client::WeightCacheTier::from(WeightCacheTier::Performance),
            fwdi_client::WeightCacheTier::Performance
        );
        assert_eq!(
            fwdi_client::WeightCacheTier::from(WeightCacheTier::Extreme),
            fwdi_client::WeightCacheTier::Extreme
        );

        assert_eq!(
            fwdi_client::KvOffloadTier::from(KvOffloadTier::Auto),
            fwdi_client::KvOffloadTier::Auto
        );
        assert_eq!(
            fwdi_client::KvOffloadTier::from(KvOffloadTier::None),
            fwdi_client::KvOffloadTier::None
        );
        assert_eq!(
            fwdi_client::KvOffloadTier::from(KvOffloadTier::Extreme),
            fwdi_client::KvOffloadTier::Extreme
        );

        let crd_storage = ModelStorageSpec {
            weight_cache_tier: WeightCacheTier::Performance,
            kv_offload_tier: KvOffloadTier::Extreme,
            lora_adapter_ref: Some(PINNED_LORA_REF.to_string()),
            cmek_key_uri: Some(LONG_HIERARCHICAL_CMEK_URI.to_string()),
        };
        let converted = to_client_storage_spec(&crd_storage);
        assert_eq!(
            converted,
            fwdi_client::ModelStorageSpec {
                weight_cache_tier: fwdi_client::WeightCacheTier::Performance,
                kv_offload_tier: fwdi_client::KvOffloadTier::Extreme,
                lora_adapter_ref: Some(PINNED_LORA_REF.to_string()),
                cmek_key_uri: Some(LONG_HIERARCHICAL_CMEK_URI.to_string()),
            }
        );
    }

    #[test]
    fn validate_storage_spec_accepts_long_kms_uris_and_sha256_lora_refs() {
        assert!(LONG_HIERARCHICAL_CMEK_URI.len() > 128);
        assert!(validate_storage_spec(&ModelStorageSpec::default()).is_ok());

        let long_hierarchical_no_version = "projects/prod-inference-platform-01/locations/europe-west4/keyRings/inference-model-weights-keyring-primary/cryptoKeys/deployment-cmek-key-primary-v1";
        assert!(long_hierarchical_no_version.len() > 128);

        let long_arn_alias = "arn:aws:kms:us-west-2:123456789012:alias/forward-intelligence/production/inference-model-weights/customer-managed-encryption-key-primary-v1";
        assert!(long_arn_alias.len() > 128);

        let long_kms_scheme = "kms://tenants/org-prod-01/locations/us-central1/keyRings/inference-model-weights-keyring-primary/cryptoKeys/deployment-cmek-key-v1/cryptoKeyVersions/42";
        assert!(long_kms_scheme.len() > 128);

        for valid_cmek in [
            LONG_HIERARCHICAL_CMEK_URI,
            long_hierarchical_no_version,
            "projects/p1/locations/us-central1/keyRings/ring-1/cryptoKeys/key-1",
            "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "arn:aws:kms:eu-west-1:123456789012:key/mrk-0123456789abcdef0123456789abcdef",
            "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            long_arn_alias,
            "kms://keys/prod-model-key",
            long_kms_scheme,
        ] {
            let spec = ModelStorageSpec {
                weight_cache_tier: WeightCacheTier::Extreme,
                kv_offload_tier: KvOffloadTier::None,
                lora_adapter_ref: None,
                cmek_key_uri: Some(valid_cmek.to_string()),
            };
            assert!(
                validate_storage_spec(&spec).is_ok(),
                "expected valid cmekKeyUri: {valid_cmek}"
            );
        }

        for valid_lora in [
            "org/lora-adapter-v1",
            "org/lora-adapter:v2.1",
            PINNED_LORA_REF,
            "org/support-lora@sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            "registry.example.internal:5000/org/domain-adapter:v1@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "oci://registry.example.internal/org/domain-adapter@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "hf://org/lora-adapter",
        ] {
            let spec = ModelStorageSpec {
                lora_adapter_ref: Some(valid_lora.to_string()),
                ..Default::default()
            };
            assert!(
                validate_storage_spec(&spec).is_ok(),
                "expected valid loraAdapterRef: {valid_lora}"
            );
        }
    }

    #[test]
    fn validate_storage_spec_rejects_malformed_cmek_uris_and_lora_refs() {
        let too_long_cmek = format!("kms://keys/{}", "a".repeat(MAX_CMEK_KEY_URI_LEN));
        for invalid_cmek in [
            "",
            "   ",
            "\t\n",
            "not-a-kms-uri",
            "https://example.com/keys/prod",
            "file:///etc/passwd",
            "projects/p1/locations/us-central1",
            "projects/p1/locations/us-central1/keyRings/ring-1/cryptoKeys/",
            "projects/p1/locations/us-central1/keyRings/../cryptoKeys/k1",
            "projects/p1/locations/us-central1/keyRings/ring-1/cryptoKeys/k1/extra",
            "projects/p1/locations/us-central1/keyRings/ring 1/cryptoKeys/k1",
            "arn:aws:s3:::my-bucket",
            "arn:aws:kms::123456789012:key/abc",
            "arn:aws:kms:us-east-1:12345:key/abc",
            "arn:aws:kms:us-east-1:123456789012:key/",
            "arn:aws:kms:us-east-1:123456789012:key/a/b",
            "arn:aws:kms:us-east-1:123456789012:alias/",
            "arn:aws:kms:us-east-1:123456789012:secret/abc",
            "kms://",
            "kms:///leading",
            "kms://keys/trailing/",
            "kms://keys//empty",
            "kms://keys/../escape",
            "kms://keys/prod key",
            "kms://keys/prod\nkey",
            too_long_cmek.as_str(),
        ] {
            let bad = ModelStorageSpec {
                cmek_key_uri: Some(invalid_cmek.to_string()),
                ..Default::default()
            };
            assert!(
                validate_storage_spec(&bad).is_err(),
                "expected invalid cmekKeyUri to fail: {invalid_cmek:?}"
            );
        }

        let too_long_lora = format!("org/{}", "a".repeat(MAX_LORA_ADAPTER_REF_LEN));
        let non_hex_64 = format!("org/adapter@sha256:{}", "z".repeat(64));
        for invalid_lora in [
            "",
            "   ",
            "\t\n",
            "org/adapter v1",
            "org/adapter\n",
            "org/adapter\x00",
            "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "org/adapter@",
            "org/adapter@sha256:short",
            non_hex_64.as_str(),
            "org/adapter@md5:0123456789abcdef0123456789abcdef",
            "org/../secret",
            "org/./adapter",
            "org//adapter",
            "/org/adapter",
            "org/adapter/",
            "org/adapter:",
            "org:bad/mid:bad/adapter",
            "oci://",
            "1bad://org/adapter",
            "org/adapter;id",
            too_long_lora.as_str(),
        ] {
            let bad = ModelStorageSpec {
                lora_adapter_ref: Some(invalid_lora.to_string()),
                ..Default::default()
            };
            assert!(
                validate_storage_spec(&bad).is_err(),
                "expected invalid loraAdapterRef to fail: {invalid_lora:?}"
            );
        }
    }

    #[test]
    fn create_and_update_requests_emit_typed_storage_without_storage_labels() {
        let mut spec = sample_spec(Some(ModelStorageSpec {
            weight_cache_tier: WeightCacheTier::Extreme,
            kv_offload_tier: KvOffloadTier::Extreme,
            lora_adapter_ref: Some(PINNED_LORA_REF.to_string()),
            cmek_key_uri: Some(LONG_HIERARCHICAL_CMEK_URI.to_string()),
        }));
        spec.labels.insert(
            STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY.to_string(),
            "standard".to_string(),
        );
        spec.labels.insert(
            STORAGE_CMEK_KEY_URI_LABEL_KEY.to_string(),
            "kms://stale/key".to_string(),
        );

        let target_labels = effective_labels(&spec.labels, "ml", "qwen");
        let target_storage = spec.storage.as_ref().map(to_client_storage_spec);

        let create_req = build_create_request(
            &spec,
            "k8s:clu1:ml:qwen",
            target_labels.clone(),
            target_storage.clone(),
        );
        let create_json = serde_json::to_value(&create_req).unwrap();
        assert_eq!(
            create_json["storage"],
            serde_json::json!({
                "weightCacheTier": "extreme",
                "kvOffloadTier": "extreme",
                "loraAdapterRef": PINNED_LORA_REF,
                "cmekKeyUri": LONG_HIERARCHICAL_CMEK_URI,
            })
        );
        let create_labels = create_json["labels"].as_object().unwrap();
        assert_eq!(create_labels.get("env"), Some(&serde_json::json!("prod")));
        assert!(create_labels.keys().all(|k| !k.starts_with("fwdi.ai/")));

        let update_req = build_update_request(&spec, target_labels, target_storage);
        let update_json = serde_json::to_value(&update_req).unwrap();
        assert_eq!(
            update_json["storage"],
            serde_json::json!({
                "weightCacheTier": "extreme",
                "kvOffloadTier": "extreme",
                "loraAdapterRef": PINNED_LORA_REF,
                "cmekKeyUri": LONG_HIERARCHICAL_CMEK_URI,
            })
        );
        let update_labels = update_json["labels"].as_object().unwrap();
        assert_eq!(update_labels.get("env"), Some(&serde_json::json!("prod")));
        assert!(update_labels.keys().all(|k| !k.starts_with("fwdi.ai/")));

        // When spec.storage is None, storage is omitted and reserved labels remain stripped.
        spec.storage = None;
        let none_labels = effective_labels(&spec.labels, "ml", "qwen");
        let create_none =
            build_create_request(&spec, "k8s:clu1:ml:qwen", none_labels.clone(), None);
        let create_none_json = serde_json::to_value(&create_none).unwrap();
        assert!(create_none_json.get("storage").is_none());
        assert!(
            create_none_json["labels"]
                .as_object()
                .unwrap()
                .keys()
                .all(|k| !k.starts_with("fwdi.ai/"))
        );

        let update_none = build_update_request(&spec, none_labels, None);
        let update_none_json = serde_json::to_value(&update_none).unwrap();
        assert!(update_none_json.get("storage").is_none());
        assert!(
            update_none_json["labels"]
                .as_object()
                .unwrap()
                .keys()
                .all(|k| !k.starts_with("fwdi.ai/"))
        );
    }

    #[test]
    fn needs_patch_detects_gpu_tp_labels_context_replicas_and_storage_drift() {
        let base_storage = ModelStorageSpec {
            weight_cache_tier: WeightCacheTier::Performance,
            kv_offload_tier: KvOffloadTier::Extreme,
            lora_adapter_ref: Some(PINNED_LORA_REF.to_string()),
            cmek_key_uri: Some(LONG_HIERARCHICAL_CMEK_URI.to_string()),
        };
        let base_spec = sample_spec(Some(base_storage.clone()));
        let target_labels = effective_labels(&base_spec.labels, "ml", "qwen");
        let target_storage = base_spec.storage.as_ref().map(to_client_storage_spec);
        let existing =
            sample_existing_record(&base_spec, target_labels.clone(), target_storage.clone());

        assert!(!needs_patch(
            &existing,
            &base_spec,
            &target_labels,
            target_storage.as_ref()
        ));

        // 1. gpu_count drift
        let mut drifted = base_spec.clone();
        drifted.gpu_count = 8;
        assert!(needs_patch(
            &existing,
            &drifted,
            &target_labels,
            target_storage.as_ref()
        ));

        // 2. tensor_parallel_size drift
        let mut drifted = base_spec.clone();
        drifted.tensor_parallel_size = 8;
        assert!(needs_patch(
            &existing,
            &drifted,
            &target_labels,
            target_storage.as_ref()
        ));

        // 3. labels drift
        let mut other_labels = target_labels.clone();
        other_labels.insert("tier-tag".to_string(), "canary".to_string());
        assert!(needs_patch(
            &existing,
            &base_spec,
            &other_labels,
            target_storage.as_ref()
        ));

        // 4. max_model_len drift (value change and None)
        let mut drifted = base_spec.clone();
        drifted.max_model_len = Some(65536);
        assert!(needs_patch(
            &existing,
            &drifted,
            &target_labels,
            target_storage.as_ref()
        ));
        drifted.max_model_len = None;
        assert!(needs_patch(
            &existing,
            &drifted,
            &target_labels,
            target_storage.as_ref()
        ));

        // 5. min_replicas drift (value change and None)
        let mut drifted = base_spec.clone();
        drifted.min_replicas = Some(2);
        assert!(needs_patch(
            &existing,
            &drifted,
            &target_labels,
            target_storage.as_ref()
        ));
        drifted.min_replicas = None;
        assert!(needs_patch(
            &existing,
            &drifted,
            &target_labels,
            target_storage.as_ref()
        ));

        // 6. max_replicas drift (value change and None)
        let mut drifted = base_spec.clone();
        drifted.max_replicas = Some(8);
        assert!(needs_patch(
            &existing,
            &drifted,
            &target_labels,
            target_storage.as_ref()
        ));
        drifted.max_replicas = None;
        assert!(needs_patch(
            &existing,
            &drifted,
            &target_labels,
            target_storage.as_ref()
        ));

        // 7. storage drift (tier change, lora change, cmek change, Some->None, None->Some)
        let mut tier_drifted = target_storage.clone().unwrap();
        tier_drifted.weight_cache_tier = fwdi_client::WeightCacheTier::Extreme;
        assert!(needs_patch(
            &existing,
            &base_spec,
            &target_labels,
            Some(&tier_drifted)
        ));

        let mut kv_drifted = target_storage.clone().unwrap();
        kv_drifted.kv_offload_tier = fwdi_client::KvOffloadTier::None;
        assert!(needs_patch(
            &existing,
            &base_spec,
            &target_labels,
            Some(&kv_drifted)
        ));

        let mut lora_drifted = target_storage.clone().unwrap();
        lora_drifted.lora_adapter_ref = Some("org/other-adapter".to_string());
        assert!(needs_patch(
            &existing,
            &base_spec,
            &target_labels,
            Some(&lora_drifted)
        ));

        let mut cmek_drifted = target_storage.clone().unwrap();
        cmek_drifted.cmek_key_uri = Some("kms://keys/rotated-v2".to_string());
        assert!(needs_patch(
            &existing,
            &base_spec,
            &target_labels,
            Some(&cmek_drifted)
        ));

        // Some -> None
        assert!(needs_patch(&existing, &base_spec, &target_labels, None));

        // None -> Some
        let mut existing_no_storage = existing.clone();
        existing_no_storage.storage = None;
        assert!(needs_patch(
            &existing_no_storage,
            &base_spec,
            &target_labels,
            target_storage.as_ref()
        ));
        // Server-defaulted storage (`auto`/`auto`, no LoRA/CMEK) with omitted spec.storage must NOT
        // trigger an infinite PATCH loop.
        let mut existing_default_storage = existing.clone();
        existing_default_storage.storage = Some(fwdi_client::ModelStorageSpec::default());
        assert!(!needs_patch(
            &existing_default_storage,
            &base_spec,
            &target_labels,
            None
        ));
        let default_target = fwdi_client::ModelStorageSpec::default();
        assert!(!needs_patch(
            &existing_no_storage,
            &base_spec,
            &target_labels,
            Some(&default_target)
        ));
    }

    #[test]
    fn create_request_propagates_placement_objective_and_compiled_serving_intent_annotations() {
        use crate::crd::{
            DGDR_API_VERSION_LABEL_KEY, DRR_QUANTUM_LABEL_KEY, DRR_QUEUE_LABEL_KEY,
            FAST_START_LABEL_KEY, FastStartMode, ModelObjectiveSpec, ModelPlacementSpec,
            ObjectiveMode, ParetoTarget, PlacementCloud, ResidencyFence,
            SERVING_TOPOLOGY_LABEL_KEY, SESSION_AFFINITY_LABEL_KEY, SESSION_AFFINITY_TTL_LABEL_KEY,
            SLA_CLASS_LABEL_KEY, SLA_ITL_MS_LABEL_KEY, SLA_TTFT_MS_LABEL_KEY, ServingSlaSpec,
            ServingTopology, SessionAffinityMode, SessionAffinitySpec, SlaClass,
            SovereignIsolationClass,
        };

        let mut spec = sample_spec(None);
        spec.labels.insert(
            FAST_START_LABEL_KEY.to_string(),
            "spoofed-value".to_string(),
        );
        spec.labels
            .insert(SLA_CLASS_LABEL_KEY.to_string(), "flywheel_p3".to_string());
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
            pareto_target: Some(ParetoTarget::ThroughputPerUser),
        });
        spec.sla = Some(ServingSlaSpec {
            class: SlaClass::InteractiveP0,
            ttft_ms: Some(150),
            itl_ms: Some(20),
        });
        spec.serving_topology = Some(ServingTopology::DisaggregatedPd);
        spec.session_affinity = Some(SessionAffinitySpec {
            mode: SessionAffinityMode::Soft24h,
            ttl_seconds: None,
        });
        spec.fast_start = Some(FastStartMode::Gms);

        let target_labels = effective_labels_for_spec(&spec, "ml", "qwen");
        let create_req = build_create_request(&spec, "k8s:clu1:ml:qwen", target_labels, None);
        let json = serde_json::to_value(&create_req).unwrap();

        assert_eq!(
            json["placement"],
            serde_json::json!({
                "cloud": "aws",
                "region": "us-west-2",
                "cell": "fwdi-usw2-prod",
                "residencyFence": "us_strict",
                "sovereignIsolationClass": "dedicated_p0a",
                "allowSpot": false,
            })
        );
        assert_eq!(json["objective"], "pareto:throughput_per_user");

        let labels = json["labels"].as_object().unwrap();
        assert_eq!(
            labels.get(DGDR_API_VERSION_LABEL_KEY),
            Some(&serde_json::json!("nvidia.com/v1beta2"))
        );
        assert_eq!(
            labels.get(SLA_CLASS_LABEL_KEY),
            Some(&serde_json::json!("interactive_p0"))
        );
        assert_eq!(
            labels.get(DRR_QUEUE_LABEL_KEY),
            Some(&serde_json::json!("P0_interactive"))
        );
        assert_eq!(
            labels.get(DRR_QUANTUM_LABEL_KEY),
            Some(&serde_json::json!("4096"))
        );
        assert_eq!(
            labels.get(SLA_TTFT_MS_LABEL_KEY),
            Some(&serde_json::json!("150"))
        );
        assert_eq!(
            labels.get(SLA_ITL_MS_LABEL_KEY),
            Some(&serde_json::json!("20"))
        );
        assert_eq!(
            labels.get(SERVING_TOPOLOGY_LABEL_KEY),
            Some(&serde_json::json!("disaggregated_pd"))
        );
        assert_eq!(
            labels.get(SESSION_AFFINITY_LABEL_KEY),
            Some(&serde_json::json!("soft_24h"))
        );
        assert_eq!(
            labels.get(SESSION_AFFINITY_TTL_LABEL_KEY),
            Some(&serde_json::json!("86400"))
        );
        assert_eq!(
            labels.get(FAST_START_LABEL_KEY),
            Some(&serde_json::json!("gms"))
        );
    }

    #[test]
    fn effective_labels_strips_spoofed_serving_intent_keys_when_intents_are_unset() {
        let mut user = BTreeMap::from([("env".to_string(), "prod".to_string())]);
        for key in RESERVED_SERVING_INTENT_LABEL_KEYS {
            user.insert(key.to_string(), "spoofed".to_string());
        }
        let labels = effective_labels(&user, "ml", "qwen");
        for key in RESERVED_SERVING_INTENT_LABEL_KEYS {
            assert!(
                !labels.contains_key(key),
                "expected reserved intent label {key} to be stripped"
            );
        }
        assert!(labels.keys().all(|k| !k.starts_with("fwdi.ai/")));
    }
}
