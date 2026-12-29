use crate::crd::{
    Condition, DeletionPolicy, MANAGED_BY_LABEL_KEY, MANAGED_BY_LABEL_VAL, ModelDeploymentSpec,
    ModelDeploymentStatus,
};
use fwdi_client::{
    ClientError, CreateDeploymentRequest, DeploymentRecord, ForwardClient, UpdateDeploymentRequest,
};
use std::collections::BTreeMap;
use std::time::Duration;

/// Deterministic externalId binding a Kubernetes CR to its remote Forward deployment.
pub fn build_external_id(cluster_uid: &str, namespace: &str, name: &str) -> String {
    format!("k8s:{cluster_uid}:{namespace}:{name}")
}

/// Effective remote label set merging user labels with operator ownership metadata.
pub fn effective_labels(
    user_labels: &BTreeMap<String, String>,
    namespace: &str,
    name: &str,
) -> BTreeMap<String, String> {
    let mut out = user_labels.clone();
    out.insert(
        MANAGED_BY_LABEL_KEY.to_string(),
        MANAGED_BY_LABEL_VAL.to_string(),
    );
    out.insert("k8s-namespace".to_string(), namespace.to_string());
    out.insert("k8s-name".to_string(), name.to_string());
    out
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

fn needs_patch(
    existing: &DeploymentRecord,
    spec: &ModelDeploymentSpec,
    target_labels: &BTreeMap<String, String>,
) -> bool {
    existing.gpu_count != spec.gpu_count
        || existing.tensor_parallel_size != spec.tensor_parallel_size
        || existing.labels != *target_labels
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
        let target_id = prior_status.and_then(|s| s.deployment_id.clone());
        let resolved_id = match target_id {
            Some(id) => Some(id),
            None => client
                .list_deployments(Some(&external_id), &BTreeMap::new(), Some(10), None)
                .await
                .ok()
                .and_then(|list| list.deployments.into_iter().find(|d| d.status != "deleted"))
                .map(|d| d.id),
        };
        if let Some(dep_id) = resolved_id {
            let etag = prior_status.and_then(|s| s.etag.clone());
            match client.delete_deployment(&dep_id, etag).await {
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
                    return ReconcileOutcome::Degraded {
                        status: ModelDeploymentStatus {
                            deployment_id: Some(dep_id),
                            external_id: Some(external_id),
                            conditions: vec![Condition {
                                r#type: "Degraded".to_string(),
                                status: "True".to_string(),
                                reason: "DeleteFailed".to_string(),
                                message: err.to_string(),
                                last_transition_time: None,
                            }],
                            ..Default::default()
                        },
                        requeue_after: Duration::from_secs(15),
                    };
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

    let target_labels = effective_labels(&spec.labels, namespace, cr_name);

    // 1. Discover existing deployment by externalId (idempotent across controller restarts).
    let existing = match client
        .list_deployments(Some(&external_id), &BTreeMap::new(), Some(10), None)
        .await
    {
        Ok(list) => list.deployments.into_iter().find(|d| d.status != "deleted"),
        Err(err) => {
            return degraded_outcome(prior_status, &external_id, "ListFailed", err);
        }
    };

    match existing {
        None => {
            let create_req = CreateDeploymentRequest {
                name: spec.name.clone(),
                model_id: spec.model_id.clone(),
                tier: spec.tier.clone(),
                gpu_count: Some(spec.gpu_count),
                tensor_parallel_size: Some(spec.tensor_parallel_size),
                max_model_len: spec.max_model_len,
                min_replicas: spec.min_replicas,
                max_replicas: spec.max_replicas,
                external_id: Some(external_id.clone()),
                labels: target_labels,
                cluster_id: spec.cluster_id.clone(),
                placement: None,
                objective: None,
            };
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
            if needs_patch(&dep, spec, &target_labels) {
                let patch_req = UpdateDeploymentRequest {
                    gpu_count: Some(spec.gpu_count),
                    tensor_parallel_size: Some(spec.tensor_parallel_size),
                    max_model_len: spec.max_model_len,
                    min_replicas: spec.min_replicas,
                    max_replicas: spec.max_replicas,
                    labels: Some(target_labels),
                };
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
