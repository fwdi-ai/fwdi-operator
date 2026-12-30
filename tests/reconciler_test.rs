use fwdi_client::{AuthMode, ForwardClient, ForwardClientConfig};
use fwdi_deployments_operator::crd::{
    DeletionPolicy, ForwardConnection, KvOffloadTier, ModelDeployment, ModelDeploymentSpec,
    ModelStorageSpec, STORAGE_CMEK_KEY_URI_LABEL_KEY, STORAGE_KV_OFFLOAD_TIER_LABEL_KEY,
    STORAGE_LORA_ADAPTER_REF_LABEL_KEY, STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY, WeightCacheTier,
};
use fwdi_deployments_operator::reconciler::{ReconcileOutcome, reconcile_model_deployment};
use kube::CustomResourceExt;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn crds_serialize_valid_kubernetes_v1_schemas() {
    let conn_crd = ForwardConnection::crd();
    let dep_crd = ModelDeployment::crd();
    assert_eq!(conn_crd.spec.group, "forward.fwdi.ai");
    assert_eq!(conn_crd.spec.scope, "Namespaced");
    assert_eq!(dep_crd.spec.group, "forward.fwdi.ai");
    assert_eq!(dep_crd.spec.scope, "Namespaced");
    let yaml = serde_yaml::to_string(&dep_crd).unwrap();
    assert!(yaml.contains("modeldeployments"));
    assert!(yaml.contains("deletionPolicy"));
    assert!(yaml.contains("weightCacheTier"));
    assert!(yaml.contains("kvOffloadTier"));
    assert!(yaml.contains("loraAdapterRef"));
    assert!(yaml.contains("cmekKeyUri"));
}

#[tokio::test]
async fn kube_client_constructs_rustls_transport_without_provider_ambiguity() {
    let config = kube::Config::new("https://127.0.0.1:6443".parse().unwrap());
    let _client = kube::Client::try_from(config)
        .expect("kube::Client must initialize rustls with a single unambiguous CryptoProvider");
}

#[test]
fn helm_chart_crds_yaml_matches_generated_crds_with_keep_policy() {
    let chart_yaml = include_str!("../charts/fwdi-deployments-operator/crds/crds.yaml");
    let mut parsed_docs: Vec<serde_json::Value> = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(chart_yaml) {
        let val = serde_json::Value::deserialize(doc).unwrap();
        if !val.is_null() {
            parsed_docs.push(val);
        }
    }
    assert_eq!(parsed_docs.len(), 2);

    let expected = [
        serde_json::to_value(ForwardConnection::crd()).unwrap(),
        serde_json::to_value(ModelDeployment::crd()).unwrap(),
    ];

    for (mut chart_doc, expected_doc) in parsed_docs.into_iter().zip(expected) {
        let meta = chart_doc["metadata"].as_object_mut().unwrap();
        let annotations = meta.remove("annotations").unwrap();
        assert_eq!(
            annotations,
            serde_json::json!({ "helm.sh/resource-policy": "keep" })
        );
        assert_eq!(chart_doc, expected_doc);
    }
}

#[tokio::test]
async fn reconciler_handles_create_drift_patch_412_conflict_retain_and_delete() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    #[derive(Default)]
    struct State {
        created: Option<serde_json::Value>,
        patch_count: usize,
        delete_count: usize,
        inject_412_once: bool,
    }
    let state = Arc::new(Mutex::new(State {
        inject_412_once: true,
        ..Default::default()
    }));
    let state_bg = state.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let first_line = head.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let path = parts.next().unwrap_or("/");

            let (status, resp_json) = {
                let mut st = state_bg.lock().unwrap();
                if method == "GET" && path.starts_with("/v1/deployments") {
                    let deps: Vec<_> = st.created.iter().cloned().collect();
                    (
                        200,
                        serde_json::json!({ "deployments": deps, "hasMore": false }),
                    )
                } else if method == "POST" && path == "/v1/deployments" {
                    let req: serde_json::Value = serde_json::from_str(body).unwrap();
                    let dep = serde_json::json!({
                        "id": "dep_op_1",
                        "tenantId": "org_op",
                        "name": req["name"],
                        "modelId": req["modelId"],
                        "tier": req["tier"],
                        "status": "running",
                        "gpuCount": req["gpuCount"],
                        "tensorParallelSize": req["tensorParallelSize"],
                        "alias": "op-alias",
                        "desiredGeneration": 1,
                        "observedGeneration": 1,
                        "externalId": req["externalId"],
                        "labels": req["labels"],
                        "etag": "\"etag_v1\"",
                        "createdAt": "2026-12-22T00:00:00Z",
                        "updatedAt": "2026-12-22T00:00:00Z"
                    });
                    st.created = Some(dep.clone());
                    (200, dep)
                } else if method == "PATCH" && path == "/v1/deployments/dep_op_1" {
                    if st.inject_412_once {
                        st.inject_412_once = false;
                        (
                            412,
                            serde_json::json!({
                                "code": "PRECONDITION_FAILED",
                                "message": "ETag mismatch",
                                "requestId": "req_412",
                                "retryable": false
                            }),
                        )
                    } else {
                        st.patch_count += 1;
                        let req: serde_json::Value = serde_json::from_str(body).unwrap();
                        let dep = st.created.as_mut().unwrap();
                        dep["gpuCount"] = req["gpuCount"].clone();
                        dep["etag"] = serde_json::json!("\"etag_v2\"");
                        dep["desiredGeneration"] = serde_json::json!(2);
                        (200, dep.clone())
                    }
                } else if method == "DELETE" && path == "/v1/deployments/dep_op_1" {
                    st.delete_count += 1;
                    st.created = None;
                    (200, serde_json::json!({ "status": "deleted" }))
                } else {
                    (
                        404,
                        serde_json::json!({ "code": "NOT_FOUND", "message": "not found" }),
                    )
                }
            };

            let json = serde_json::to_string(&resp_json).unwrap();
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json.len(),
                json
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    let url = format!("http://{addr}");
    let client = ForwardClient::new(ForwardClientConfig {
        grid_base_url: url.clone(),
        api_base_url: url.clone(),
        auth_url: url,
        auth: AuthMode::ApiKey("fwk_test_token".to_string()),
        skip_real_sleep: true,
        ..Default::default()
    })
    .unwrap();

    let mut spec = ModelDeploymentSpec {
        connection_ref: "prod-conn".to_string(),
        name: "qwen-prod".to_string(),
        model_id: "open/qwen3.8-flash".to_string(),
        tier: "serverless".to_string(),
        gpu_count: 1,
        tensor_parallel_size: 1,
        max_model_len: Some(8192),
        min_replicas: None,
        max_replicas: None,
        cluster_id: None,
        labels: BTreeMap::from([("env".to_string(), "prod".to_string())]),
        deletion_policy: DeletionPolicy::Retain,
        paused: false,
        storage: None,
    };

    // 1. Create
    let out1 = reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, None, false).await;
    let status1 = match out1 {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced on create, got {other:?}"),
    };
    assert_eq!(status1.deployment_id.as_deref(), Some("dep_op_1"));
    assert_eq!(status1.etag.as_deref(), Some("\"etag_v1\""));
    {
        let st = state.lock().unwrap();
        let labels = st.created.as_ref().unwrap()["labels"].as_object().unwrap();
        assert!(labels.keys().all(|k| !k.starts_with("fwdi.ai/")));
    }

    // 2. Drift triggers PATCH -> simulated 412 conflict returns ConflictRetry cleanly
    spec.gpu_count = 2;
    let out_conflict =
        reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, Some(&status1), false)
            .await;
    assert!(matches!(
        out_conflict,
        ReconcileOutcome::ConflictRetry { .. }
    ));

    // 3. Reconcile retry succeeds with PATCH -> updated ETag
    let out_patch =
        reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, Some(&status1), false)
            .await;
    let status2 = match out_patch {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced after retry PATCH, got {other:?}"),
    };
    assert_eq!(status2.etag.as_deref(), Some("\"etag_v2\""));
    assert_eq!(state.lock().unwrap().patch_count, 1);

    // 4. Default deletionPolicy: Retain detaches WITHOUT deleting remote deployment!
    let out_retain =
        reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, Some(&status2), true)
            .await;
    assert_eq!(
        out_retain,
        ReconcileOutcome::Deleted {
            remote_deleted: false
        }
    );
    assert_eq!(state.lock().unwrap().delete_count, 0);

    // 5. Explicit deletionPolicy: Delete removes the remote deployment!
    spec.deletion_policy = DeletionPolicy::Delete;
    let out_del =
        reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, Some(&status2), true)
            .await;
    assert_eq!(
        out_del,
        ReconcileOutcome::Deleted {
            remote_deleted: true
        }
    );
    assert_eq!(state.lock().unwrap().delete_count, 1);
}

#[tokio::test]
async fn reconciler_propagates_storage_labels_and_detects_storage_drift() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    #[derive(Default)]
    struct State {
        created: Option<serde_json::Value>,
        patch_count: usize,
        generation: i64,
    }
    let state = Arc::new(Mutex::new(State::default()));
    let state_bg = state.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let first_line = head.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let path = parts.next().unwrap_or("/");

            let (status, resp_json) = {
                let mut st = state_bg.lock().unwrap();
                if method == "GET" && path.starts_with("/v1/deployments") {
                    let deps: Vec<_> = st.created.iter().cloned().collect();
                    (
                        200,
                        serde_json::json!({ "deployments": deps, "hasMore": false }),
                    )
                } else if method == "POST" && path == "/v1/deployments" {
                    let req: serde_json::Value = serde_json::from_str(body).unwrap();
                    st.generation = 1;
                    let dep = serde_json::json!({
                        "id": "dep_storage_1",
                        "tenantId": "org_op",
                        "name": req["name"],
                        "modelId": req["modelId"],
                        "tier": req["tier"],
                        "status": "running",
                        "gpuCount": req["gpuCount"],
                        "tensorParallelSize": req["tensorParallelSize"],
                        "alias": "op-alias",
                        "desiredGeneration": st.generation,
                        "observedGeneration": st.generation,
                        "externalId": req["externalId"],
                        "labels": req["labels"],
                        "etag": "\"etag_v1\"",
                        "createdAt": "2026-12-30T00:00:00Z",
                        "updatedAt": "2026-12-30T00:00:00Z"
                    });
                    st.created = Some(dep.clone());
                    (200, dep)
                } else if method == "PATCH" && path == "/v1/deployments/dep_storage_1" {
                    st.patch_count += 1;
                    st.generation += 1;
                    let next_gen = st.generation;
                    let req: serde_json::Value = serde_json::from_str(body).unwrap();
                    let dep = st.created.as_mut().unwrap();
                    if let Some(labels) = req.get("labels") {
                        dep["labels"] = labels.clone();
                    }
                    dep["etag"] = serde_json::json!(format!("\"etag_v{next_gen}\""));
                    dep["desiredGeneration"] = serde_json::json!(next_gen);
                    dep["observedGeneration"] = serde_json::json!(next_gen);
                    (200, dep.clone())
                } else {
                    (
                        404,
                        serde_json::json!({ "code": "NOT_FOUND", "message": "not found" }),
                    )
                }
            };

            let json = serde_json::to_string(&resp_json).unwrap();
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json.len(),
                json
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    let url = format!("http://{addr}");
    let client = ForwardClient::new(ForwardClientConfig {
        grid_base_url: url.clone(),
        api_base_url: url.clone(),
        auth_url: url,
        auth: AuthMode::ApiKey("fwk_test_token".to_string()),
        skip_real_sleep: true,
        ..Default::default()
    })
    .unwrap();

    let mut spec = ModelDeploymentSpec {
        connection_ref: "prod-conn".to_string(),
        name: "qwen-storage".to_string(),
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
    };

    // 1. Create without storage -> zero fwdi.ai/* labels.
    let status1 =
        match reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, None, false).await {
            ReconcileOutcome::Synced { status, .. } => status,
            other => panic!("expected Synced on create, got {other:?}"),
        };
    assert_eq!(state.lock().unwrap().patch_count, 0);
    {
        let st = state.lock().unwrap();
        let labels = st.created.as_ref().unwrap()["labels"].as_object().unwrap();
        assert!(labels.keys().all(|k| !k.starts_with("fwdi.ai/")));
    }

    // Reconcile again with storage: None -> InSync, zero PATCHes.
    let status1_again = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen",
        &spec,
        Some(&status1),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced InSync, got {other:?}"),
    };
    assert_eq!(status1_again.conditions[0].reason, "InSync");
    assert_eq!(state.lock().unwrap().patch_count, 0);

    // 2. Add declarative storage -> triggers PATCH with canonical vendor-neutral labels.
    spec.storage = Some(ModelStorageSpec {
        weight_cache_tier: WeightCacheTier::Performance,
        kv_offload_tier: KvOffloadTier::Extreme,
        lora_adapter_ref: Some("org/lora-v1".to_string()),
        cmek_key_uri: None,
    });
    let status2 = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen",
        &spec,
        Some(&status1_again),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced on storage add, got {other:?}"),
    };
    assert_eq!(status2.conditions[0].reason, "Updated");
    assert_eq!(state.lock().unwrap().patch_count, 1);
    {
        let st = state.lock().unwrap();
        let labels = st.created.as_ref().unwrap()["labels"].as_object().unwrap();
        assert_eq!(
            labels.get(STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY),
            Some(&serde_json::json!("performance"))
        );
        assert_eq!(
            labels.get(STORAGE_KV_OFFLOAD_TIER_LABEL_KEY),
            Some(&serde_json::json!("extreme"))
        );
        assert_eq!(
            labels.get(STORAGE_LORA_ADAPTER_REF_LABEL_KEY),
            Some(&serde_json::json!("org/lora-v1"))
        );
        assert!(!labels.contains_key(STORAGE_CMEK_KEY_URI_LABEL_KEY));
    }

    // 3. Reconcile unchanged storage -> InSync, zero additional PATCHes.
    let status2_sync = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen",
        &spec,
        Some(&status2),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced InSync after storage update, got {other:?}"),
    };
    assert_eq!(status2_sync.conditions[0].reason, "InSync");
    assert_eq!(state.lock().unwrap().patch_count, 1);

    // 4. Mutate tiers + swap lora_adapter_ref for cmek_key_uri -> triggers PATCH.
    spec.storage = Some(ModelStorageSpec {
        weight_cache_tier: WeightCacheTier::Extreme,
        kv_offload_tier: KvOffloadTier::None,
        lora_adapter_ref: None,
        cmek_key_uri: Some("kms://keys/prod-1".to_string()),
    });
    let status3 = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen",
        &spec,
        Some(&status2_sync),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced on storage mutation, got {other:?}"),
    };
    assert_eq!(status3.conditions[0].reason, "Updated");
    assert_eq!(state.lock().unwrap().patch_count, 2);
    {
        let st = state.lock().unwrap();
        let labels = st.created.as_ref().unwrap()["labels"].as_object().unwrap();
        assert_eq!(
            labels.get(STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY),
            Some(&serde_json::json!("extreme"))
        );
        assert_eq!(
            labels.get(STORAGE_KV_OFFLOAD_TIER_LABEL_KEY),
            Some(&serde_json::json!("none"))
        );
        assert!(!labels.contains_key(STORAGE_LORA_ADAPTER_REF_LABEL_KEY));
        assert_eq!(
            labels.get(STORAGE_CMEK_KEY_URI_LABEL_KEY),
            Some(&serde_json::json!("kms://keys/prod-1"))
        );
    }

    // 5. Remove storage block -> triggers PATCH clearing fwdi.ai/* storage labels.
    spec.storage = None;
    let status4 = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen",
        &spec,
        Some(&status3),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced on storage removal, got {other:?}"),
    };
    assert_eq!(status4.conditions[0].reason, "Updated");
    assert_eq!(state.lock().unwrap().patch_count, 3);
    {
        let st = state.lock().unwrap();
        let labels = st.created.as_ref().unwrap()["labels"].as_object().unwrap();
        assert!(labels.keys().all(|k| !k.starts_with("fwdi.ai/")));
        assert_eq!(labels.get("env"), Some(&serde_json::json!("prod")));
    }
}

#[tokio::test]
async fn reconciler_rejects_invalid_storage_spec_with_degraded_condition_and_no_api_calls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let request_count = Arc::new(Mutex::new(0usize));
    let request_count_bg = request_count.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            *request_count_bg.lock().unwrap() += 1;
            let _ = socket
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = socket.shutdown().await;
        }
    });

    let url = format!("http://{addr}");
    let client = ForwardClient::new(ForwardClientConfig {
        grid_base_url: url.clone(),
        api_base_url: url.clone(),
        auth_url: url,
        auth: AuthMode::ApiKey("fwk_test_token".to_string()),
        skip_real_sleep: true,
        ..Default::default()
    })
    .unwrap();

    let mut spec = ModelDeploymentSpec {
        connection_ref: "prod-conn".to_string(),
        name: "qwen-invalid".to_string(),
        model_id: "open/qwen3.8-flash".to_string(),
        tier: "serverless".to_string(),
        gpu_count: 1,
        tensor_parallel_size: 1,
        max_model_len: None,
        min_replicas: None,
        max_replicas: None,
        cluster_id: None,
        labels: BTreeMap::new(),
        deletion_policy: DeletionPolicy::Retain,
        paused: false,
        storage: Some(ModelStorageSpec {
            cmek_key_uri: Some("   ".to_string()),
            ..Default::default()
        }),
    };

    let out_cmek =
        reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, None, false).await;
    match out_cmek {
        ReconcileOutcome::Degraded { status, .. } => {
            assert_eq!(status.external_id.as_deref(), Some("k8s:clu1:ml:qwen"));
            assert_eq!(status.conditions.len(), 1);
            assert_eq!(status.conditions[0].r#type, "Degraded");
            assert_eq!(status.conditions[0].status, "True");
            assert_eq!(status.conditions[0].reason, "InvalidStorageSpec");
            assert!(status.conditions[0].message.contains("cmekKeyUri"));
        }
        other => panic!("expected Degraded(InvalidStorageSpec) for cmekKeyUri, got {other:?}"),
    }

    spec.storage = Some(ModelStorageSpec {
        lora_adapter_ref: Some(String::new()),
        ..Default::default()
    });
    let out_lora =
        reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, None, false).await;
    match out_lora {
        ReconcileOutcome::Degraded { status, .. } => {
            assert_eq!(status.conditions.len(), 1);
            assert_eq!(status.conditions[0].r#type, "Degraded");
            assert_eq!(status.conditions[0].status, "True");
            assert_eq!(status.conditions[0].reason, "InvalidStorageSpec");
            assert!(status.conditions[0].message.contains("loraAdapterRef"));
        }
        other => panic!("expected Degraded(InvalidStorageSpec) for loraAdapterRef, got {other:?}"),
    }

    // Deleting a CR with an invalid storage spec must still finalize cleanly without blocking.
    let out_delete =
        reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, None, true).await;
    assert_eq!(
        out_delete,
        ReconcileOutcome::Deleted {
            remote_deleted: false
        }
    );

    assert_eq!(*request_count.lock().unwrap(), 0);
}
