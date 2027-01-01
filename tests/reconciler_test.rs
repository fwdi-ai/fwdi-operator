use fwdi_client::{AuthMode, ForwardClient, ForwardClientConfig};
use fwdi_deployments_operator::crd::{
    DGDR_API_VERSION_LABEL_KEY, DRR_QUANTUM_LABEL_KEY, DRR_QUEUE_LABEL_KEY, DeletionPolicy,
    FAST_START_LABEL_KEY, FastStartMode, ForwardConnection, KvOffloadTier, ModelDeployment,
    ModelDeploymentSpec, ModelObjectiveSpec, ModelPlacementSpec, ModelStorageSpec, ObjectiveMode,
    ParetoTarget, PlacementCloud, RESERVED_STORAGE_LABEL_KEYS, ResidencyFence,
    SERVING_TOPOLOGY_LABEL_KEY, SESSION_AFFINITY_LABEL_KEY, SESSION_AFFINITY_TTL_LABEL_KEY,
    SLA_CLASS_LABEL_KEY, SLA_ITL_MS_LABEL_KEY, SLA_TTFT_MS_LABEL_KEY,
    STORAGE_CMEK_KEY_URI_LABEL_KEY, STORAGE_KV_OFFLOAD_TIER_LABEL_KEY,
    STORAGE_LORA_ADAPTER_REF_LABEL_KEY, STORAGE_WEIGHT_CACHE_TIER_LABEL_KEY, ServingSlaSpec,
    ServingTopology, SessionAffinityMode, SessionAffinitySpec, SlaClass, SovereignIsolationClass,
    WeightCacheTier,
};
use fwdi_deployments_operator::dynamo::compile_dgdr_v1beta2;
use fwdi_deployments_operator::reconciler::{ReconcileOutcome, reconcile_model_deployment};
use kube::CustomResourceExt;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const LONG_HIERARCHICAL_CMEK_URI: &str = "projects/prod-inference-platform-01/locations/us-central1/keyRings/inference-model-weights-keyring-primary/cryptoKeys/deployment-cmek-key-primary-v1/cryptoKeyVersions/42";
const ARN_CMEK_URI: &str =
    "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const PINNED_LORA_REF: &str = "registry.example.internal/org/domain-adapter@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn apply_optional_fields(dep: &mut serde_json::Value, req: &serde_json::Value) {
    for field in [
        "gpuCount",
        "tensorParallelSize",
        "maxModelLen",
        "minReplicas",
        "maxReplicas",
        "labels",
        "storage",
        "placement",
        "objective",
    ] {
        if let Some(val) = req.get(field) {
            dep[field] = val.clone();
        }
    }
}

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
    assert!(yaml.contains("placement"));
    assert!(yaml.contains("residencyFence"));
    assert!(yaml.contains("sovereignIsolationClass"));
    assert!(yaml.contains("objective"));
    assert!(yaml.contains("paretoTarget"));
    assert!(yaml.contains("sla"));
    assert!(yaml.contains("servingTopology"));
    assert!(yaml.contains("sessionAffinity"));
    assert!(yaml.contains("fastStart"));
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
                    let mut dep = serde_json::json!({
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
                    apply_optional_fields(&mut dep, &req);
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
                        apply_optional_fields(dep, &req);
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
        placement: None,
        objective: None,
        sla: None,
        serving_topology: None,
        session_affinity: None,
        fast_start: None,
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
async fn reconciler_propagates_typed_storage_strips_reserved_labels_and_detects_all_drift() {
    assert!(LONG_HIERARCHICAL_CMEK_URI.len() > 128);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    #[derive(Default)]
    struct State {
        created: Option<serde_json::Value>,
        post_bodies: Vec<serde_json::Value>,
        patch_bodies: Vec<serde_json::Value>,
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
                    st.post_bodies.push(req.clone());
                    st.generation = 1;
                    let mut dep = serde_json::json!({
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
                    apply_optional_fields(&mut dep, &req);
                    st.created = Some(dep.clone());
                    (200, dep)
                } else if method == "PATCH" && path == "/v1/deployments/dep_storage_1" {
                    st.generation += 1;
                    let next_gen = st.generation;
                    let req: serde_json::Value = serde_json::from_str(body).unwrap();
                    st.patch_bodies.push(req.clone());
                    let dep = st.created.as_mut().unwrap();
                    apply_optional_fields(dep, &req);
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

    // User labels intentionally attempt to smuggle all 4 reserved storage keys while storage is None.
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
        labels: BTreeMap::from([
            ("env".to_string(), "prod".to_string()),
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
                "unvalidated/ref".to_string(),
            ),
            (
                STORAGE_CMEK_KEY_URI_LABEL_KEY.to_string(),
                "not-a-kms-uri".to_string(),
            ),
        ]),
        deletion_policy: DeletionPolicy::Retain,
        paused: false,
        storage: None,
        placement: None,
        objective: None,
        sla: None,
        serving_topology: None,
        session_affinity: None,
        fast_start: None,
    };

    // 1. Create without storage -> storage omitted AND all reserved fwdi.ai/* storage labels stripped.
    let status1 =
        match reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, None, false).await {
            ReconcileOutcome::Synced { status, .. } => status,
            other => panic!("expected Synced on create, got {other:?}"),
        };
    {
        let st = state.lock().unwrap();
        assert_eq!(st.post_bodies.len(), 1);
        assert_eq!(st.patch_bodies.len(), 0);
        let post = &st.post_bodies[0];
        assert!(post.get("storage").is_none());
        let labels = post["labels"].as_object().unwrap();
        assert_eq!(labels.get("env"), Some(&serde_json::json!("prod")));
        for reserved in RESERVED_STORAGE_LABEL_KEYS {
            assert!(!labels.contains_key(reserved));
        }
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
    assert_eq!(state.lock().unwrap().patch_bodies.len(), 0);

    // 2. Add declarative storage with >128-char KMS CMEK URI and @sha256: LoRA ref ->
    //    triggers PATCH sending typed `storage` (never fwdi.ai/* labels).
    spec.storage = Some(ModelStorageSpec {
        weight_cache_tier: WeightCacheTier::Performance,
        kv_offload_tier: KvOffloadTier::Extreme,
        lora_adapter_ref: Some(PINNED_LORA_REF.to_string()),
        cmek_key_uri: Some(LONG_HIERARCHICAL_CMEK_URI.to_string()),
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
    {
        let st = state.lock().unwrap();
        assert_eq!(st.patch_bodies.len(), 1);
        let patch = &st.patch_bodies[0];
        assert_eq!(
            patch["storage"],
            serde_json::json!({
                "weightCacheTier": "performance",
                "kvOffloadTier": "extreme",
                "loraAdapterRef": PINNED_LORA_REF,
                "cmekKeyUri": LONG_HIERARCHICAL_CMEK_URI,
            })
        );
        let labels = patch["labels"].as_object().unwrap();
        assert!(labels.keys().all(|k| !k.starts_with("fwdi.ai/")));
        assert_eq!(labels.get("env"), Some(&serde_json::json!("prod")));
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
    assert_eq!(state.lock().unwrap().patch_bodies.len(), 1);

    // 4. Mutate storage tiers & swap CMEK URI to ARN KMS URI -> triggers typed PATCH.
    spec.storage = Some(ModelStorageSpec {
        weight_cache_tier: WeightCacheTier::Extreme,
        kv_offload_tier: KvOffloadTier::None,
        lora_adapter_ref: None,
        cmek_key_uri: Some(ARN_CMEK_URI.to_string()),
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
    {
        let st = state.lock().unwrap();
        assert_eq!(st.patch_bodies.len(), 2);
        let patch = &st.patch_bodies[1];
        assert_eq!(
            patch["storage"],
            serde_json::json!({
                "weightCacheTier": "extreme",
                "kvOffloadTier": "none",
                "cmekKeyUri": ARN_CMEK_URI,
            })
        );
        assert!(patch["storage"].get("loraAdapterRef").is_none());
        let labels = patch["labels"].as_object().unwrap();
        assert!(labels.keys().all(|k| !k.starts_with("fwdi.ai/")));
    }

    // 5. Mutate maxModelLen -> triggers PATCH and converges to InSync.
    spec.max_model_len = Some(65536);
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
        other => panic!("expected Synced on maxModelLen drift, got {other:?}"),
    };
    assert_eq!(status4.conditions[0].reason, "Updated");
    assert_eq!(state.lock().unwrap().patch_bodies.len(), 3);
    assert_eq!(
        state.lock().unwrap().patch_bodies[2]["maxModelLen"],
        serde_json::json!(65536)
    );

    // 6. Mutate minReplicas -> triggers PATCH.
    spec.min_replicas = Some(2);
    let status5 = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen",
        &spec,
        Some(&status4),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced on minReplicas drift, got {other:?}"),
    };
    assert_eq!(status5.conditions[0].reason, "Updated");
    assert_eq!(state.lock().unwrap().patch_bodies.len(), 4);
    assert_eq!(
        state.lock().unwrap().patch_bodies[3]["minReplicas"],
        serde_json::json!(2)
    );

    // 7. Mutate maxReplicas -> triggers PATCH and subsequent reconcile reaches InSync.
    spec.max_replicas = Some(8);
    let status6 = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen",
        &spec,
        Some(&status5),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced on maxReplicas drift, got {other:?}"),
    };
    assert_eq!(status6.conditions[0].reason, "Updated");
    assert_eq!(state.lock().unwrap().patch_bodies.len(), 5);
    assert_eq!(
        state.lock().unwrap().patch_bodies[4]["maxReplicas"],
        serde_json::json!(8)
    );

    let status6_sync = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen",
        &spec,
        Some(&status6),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced InSync after replica/context updates, got {other:?}"),
    };
    assert_eq!(status6_sync.conditions[0].reason, "InSync");
    assert_eq!(state.lock().unwrap().patch_bodies.len(), 5);
}

#[tokio::test]
async fn reconciler_creates_deployment_directly_with_typed_storage_and_zero_storage_labels() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let captured_post: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
    let captured_post_bg = captured_post.clone();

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

            let (status, resp_json) = if method == "GET" && path.starts_with("/v1/deployments") {
                (
                    200,
                    serde_json::json!({ "deployments": [], "hasMore": false }),
                )
            } else if method == "POST" && path == "/v1/deployments" {
                let req: serde_json::Value = serde_json::from_str(body).unwrap();
                *captured_post_bg.lock().unwrap() = Some(req.clone());
                let mut dep = serde_json::json!({
                    "id": "dep_create_storage_1",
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
                    "createdAt": "2026-12-30T00:00:00Z",
                    "updatedAt": "2026-12-30T00:00:00Z"
                });
                apply_optional_fields(&mut dep, &req);
                (200, dep)
            } else {
                (
                    404,
                    serde_json::json!({ "code": "NOT_FOUND", "message": "not found" }),
                )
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

    let spec = ModelDeploymentSpec {
        connection_ref: "prod-conn".to_string(),
        name: "qwen-cmek".to_string(),
        model_id: "open/qwen3.8-flash".to_string(),
        tier: "dedicated".to_string(),
        gpu_count: 8,
        tensor_parallel_size: 8,
        max_model_len: Some(131072),
        min_replicas: Some(2),
        max_replicas: Some(12),
        cluster_id: None,
        labels: BTreeMap::from([
            ("env".to_string(), "prod".to_string()),
            (
                STORAGE_CMEK_KEY_URI_LABEL_KEY.to_string(),
                "kms://ignored/legacy".to_string(),
            ),
        ]),
        deletion_policy: DeletionPolicy::Retain,
        paused: false,
        storage: Some(ModelStorageSpec {
            weight_cache_tier: WeightCacheTier::Extreme,
            kv_offload_tier: KvOffloadTier::Extreme,
            lora_adapter_ref: Some(PINNED_LORA_REF.to_string()),
            cmek_key_uri: Some(LONG_HIERARCHICAL_CMEK_URI.to_string()),
        }),
        placement: None,
        objective: None,
        sla: None,
        serving_topology: None,
        session_affinity: None,
        fast_start: None,
    };

    let out = reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, None, false).await;
    assert!(matches!(out, ReconcileOutcome::Synced { .. }));

    let post = captured_post.lock().unwrap().clone().unwrap();
    assert_eq!(
        post["storage"],
        serde_json::json!({
            "weightCacheTier": "extreme",
            "kvOffloadTier": "extreme",
            "loraAdapterRef": PINNED_LORA_REF,
            "cmekKeyUri": LONG_HIERARCHICAL_CMEK_URI,
        })
    );
    let labels = post["labels"].as_object().unwrap();
    assert_eq!(labels.get("env"), Some(&serde_json::json!("prod")));
    assert!(labels.keys().all(|k| !k.starts_with("fwdi.ai/")));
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
        placement: None,
        objective: None,
        sla: None,
        serving_topology: None,
        session_affinity: None,
        fast_start: None,
    };

    for invalid_cmek in ["   ", "not-a-kms-uri", "https://example.com/key"] {
        spec.storage = Some(ModelStorageSpec {
            cmek_key_uri: Some(invalid_cmek.to_string()),
            ..Default::default()
        });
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
            other => {
                panic!("expected Degraded(InvalidStorageSpec) for {invalid_cmek:?}, got {other:?}")
            }
        }
    }

    for invalid_lora in ["", "org/adapter v1", "org/adapter@sha256:bad"] {
        spec.storage = Some(ModelStorageSpec {
            lora_adapter_ref: Some(invalid_lora.to_string()),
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
            other => {
                panic!("expected Degraded(InvalidStorageSpec) for {invalid_lora:?}, got {other:?}")
            }
        }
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

#[tokio::test]
async fn reconciler_delete_refreshes_stale_etag_and_never_swallows_lookup_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    #[derive(Default)]
    struct State {
        fail_list: bool,
        live_etag: String,
        seen_if_match: Vec<String>,
        deleted: bool,
    }
    let state = Arc::new(Mutex::new(State {
        fail_list: true,
        live_etag: "\"etag_fresh_v9\"".to_string(),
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
            let (head, _) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let first_line = head.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let path = parts.next().unwrap_or("/");
            let if_match = head
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("if-match")
                        .then(|| v.trim().to_string())
                })
                .unwrap_or_default();

            let (status, resp_json) = {
                let mut st = state_bg.lock().unwrap();
                if method == "GET" && path.starts_with("/v1/deployments") {
                    if st.fail_list {
                        (
                            500,
                            serde_json::json!({
                                "code": "INTERNAL_ERROR",
                                "message": "transient control-plane error"
                            }),
                        )
                    } else if st.deleted {
                        (
                            200,
                            serde_json::json!({ "deployments": [], "hasMore": false }),
                        )
                    } else {
                        (
                            200,
                            serde_json::json!({
                                "deployments": [{
                                    "id": "dep_del_1",
                                    "tenantId": "org_op",
                                    "name": "qwen-del",
                                    "modelId": "open/qwen3.8-flash",
                                    "tier": "serverless",
                                    "status": "running",
                                    "gpuCount": 1,
                                    "tensorParallelSize": 1,
                                    "alias": "qwen-del",
                                    "desiredGeneration": 9,
                                    "observedGeneration": 9,
                                    "externalId": "k8s:clu1:ml:qwen-del",
                                    "labels": {},
                                    "etag": st.live_etag,
                                    "createdAt": "2026-12-30T00:00:00Z",
                                    "updatedAt": "2026-12-30T00:00:00Z"
                                }],
                                "hasMore": false
                            }),
                        )
                    }
                } else if method == "DELETE" && path == "/v1/deployments/dep_del_1" {
                    st.seen_if_match.push(if_match.clone());
                    if if_match == st.live_etag {
                        st.deleted = true;
                        (200, serde_json::json!({ "status": "deleted" }))
                    } else {
                        (
                            412,
                            serde_json::json!({
                                "code": "PRECONDITION_FAILED",
                                "message": "stale ETag",
                                "retryable": false
                            }),
                        )
                    }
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

    let spec = ModelDeploymentSpec {
        connection_ref: "prod-conn".to_string(),
        name: "qwen-del".to_string(),
        model_id: "open/qwen3.8-flash".to_string(),
        tier: "serverless".to_string(),
        gpu_count: 1,
        tensor_parallel_size: 1,
        max_model_len: None,
        min_replicas: None,
        max_replicas: None,
        cluster_id: None,
        labels: BTreeMap::new(),
        deletion_policy: DeletionPolicy::Delete,
        paused: false,
        storage: None,
        placement: None,
        objective: None,
        sla: None,
        serving_topology: None,
        session_affinity: None,
        fast_start: None,
    };

    let stale_status = fwdi_deployments_operator::crd::ModelDeploymentStatus {
        deployment_id: Some("dep_del_1".to_string()),
        etag: Some("\"etag_stale_v1\"".to_string()),
        ..Default::default()
    };

    // 1. Transient lookup failure during delete MUST return Degraded (never silently Deleted).
    let out_err = reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen-del",
        &spec,
        Some(&stale_status),
        true,
    )
    .await;
    match out_err {
        ReconcileOutcome::Degraded { status, .. } => {
            assert_eq!(status.conditions[0].reason, "DeleteLookupFailed");
        }
        other => panic!("expected Degraded(DeleteLookupFailed), got {other:?}"),
    }

    // 2. Once list succeeds, reconciler uses the FRESH ETag from the live record instead of
    //    looping forever on stale prior_status.etag.
    state.lock().unwrap().fail_list = false;
    let out_ok = reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen-del",
        &spec,
        Some(&stale_status),
        true,
    )
    .await;
    assert_eq!(
        out_ok,
        ReconcileOutcome::Deleted {
            remote_deleted: true
        }
    );
    let st = state.lock().unwrap();
    assert!(st.deleted);
    assert_eq!(st.seen_if_match, vec!["\"etag_fresh_v9\"".to_string()]);
}

#[test]
fn helm_chart_deployment_includes_datadog_ust_labels_env_and_json_log_annotation() {
    let values_yaml = include_str!("../charts/fwdi-deployments-operator/values.yaml");
    let values: serde_json::Value = serde_yaml::from_str(values_yaml).expect("valid values.yaml");
    assert_eq!(values["datadog"]["enabled"], serde_json::json!(true));
    assert_eq!(
        values["datadog"]["service"],
        serde_json::json!("fwdi-deployments-operator")
    );
    assert_eq!(values["datadog"]["env"], serde_json::json!("prod"));

    let chart_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("charts")
        .join("fwdi-deployments-operator");
    let output = match std::process::Command::new("helm")
        .args(["template", "fwdi-op"])
        .arg(&chart_dir)
        .output()
    {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => panic!("failed invoking helm template: {err}"),
    };
    assert!(
        output.status.success(),
        "helm template failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rendered = String::from_utf8(output.stdout).expect("utf-8 helm output");
    let mut deploy: Option<serde_json::Value> = None;
    for doc in serde_yaml::Deserializer::from_str(&rendered) {
        let val = serde_json::Value::deserialize(doc).expect("valid YAML doc");
        if val.get("kind").and_then(|v| v.as_str()) == Some("Deployment") {
            deploy = Some(val);
            break;
        }
    }
    let dep = deploy.expect("rendered Deployment");
    let pod_meta = &dep["spec"]["template"]["metadata"];
    assert_eq!(
        pod_meta["labels"]["tags.datadoghq.com/service"],
        serde_json::json!("fwdi-deployments-operator")
    );
    assert_eq!(
        pod_meta["labels"]["tags.datadoghq.com/env"],
        serde_json::json!("prod")
    );
    assert!(
        pod_meta["labels"]["tags.datadoghq.com/version"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
    );
    assert_eq!(
        pod_meta["annotations"]["ad.datadoghq.com/operator.logs"],
        serde_json::json!(r#"[{"source":"rust","service":"fwdi-deployments-operator"}]"#)
    );
    let env_list = dep["spec"]["template"]["spec"]["containers"][0]["env"]
        .as_array()
        .expect("container env list");
    let env_val = |name: &str| {
        env_list
            .iter()
            .find(|e| e.get("name").and_then(|v| v.as_str()) == Some(name))
            .and_then(|e| e.get("value"))
            .and_then(|v| v.as_str())
    };
    assert_eq!(env_val("DD_SERVICE"), Some("fwdi-deployments-operator"));
    assert_eq!(env_val("DD_ENV"), Some("prod"));
    assert!(env_val("DD_VERSION").is_some_and(|v| !v.is_empty()));
}

#[tokio::test]
async fn reconciler_propagates_placement_objective_and_reconciles_serving_intent_drift() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    #[derive(Default)]
    struct State {
        created: Option<serde_json::Value>,
        post_bodies: Vec<serde_json::Value>,
        patch_bodies: Vec<serde_json::Value>,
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
                    st.post_bodies.push(req.clone());
                    st.generation = 1;
                    let mut dep = serde_json::json!({
                        "id": "dep_intent_1",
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
                        "createdAt": "2026-12-31T00:00:00Z",
                        "updatedAt": "2026-12-31T00:00:00Z"
                    });
                    apply_optional_fields(&mut dep, &req);
                    st.created = Some(dep.clone());
                    (200, dep)
                } else if method == "PATCH" && path == "/v1/deployments/dep_intent_1" {
                    st.generation += 1;
                    let next_gen = st.generation;
                    let req: serde_json::Value = serde_json::from_str(body).unwrap();
                    st.patch_bodies.push(req.clone());
                    let dep = st.created.as_mut().unwrap();
                    apply_optional_fields(dep, &req);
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
        name: "qwen-dynamo".to_string(),
        model_id: "open/qwen3.8-flash".to_string(),
        tier: "dedicated".to_string(),
        gpu_count: 8,
        tensor_parallel_size: 8,
        max_model_len: Some(65536),
        min_replicas: Some(1),
        max_replicas: Some(8),
        cluster_id: None,
        labels: BTreeMap::from([("env".to_string(), "prod".to_string())]),
        deletion_policy: DeletionPolicy::Retain,
        paused: false,
        storage: None,
        placement: Some(ModelPlacementSpec {
            cloud: Some(PlacementCloud::Aws),
            region: Some("us-west-2".to_string()),
            cell: Some("fwdi-usw2-prod".to_string()),
            residency_fence: Some(ResidencyFence::UsStrict),
            sovereign_isolation_class: Some(SovereignIsolationClass::DedicatedP0a),
            allow_spot: Some(false),
        }),
        objective: Some(ModelObjectiveSpec {
            mode: ObjectiveMode::Pareto,
            pareto_target: Some(ParetoTarget::ThroughputPerGpu),
        }),
        sla: Some(ServingSlaSpec {
            class: SlaClass::InteractiveP0,
            ttft_ms: Some(180),
            itl_ms: Some(25),
        }),
        serving_topology: Some(ServingTopology::ConditionalDisagg),
        session_affinity: Some(SessionAffinitySpec {
            mode: SessionAffinityMode::Soft24h,
            ttl_seconds: None,
        }),
        fast_start: Some(FastStartMode::ModelExpress),
    };

    // Confirm DGDR v1beta2 compiles cleanly for the same spec.
    let dgdr = compile_dgdr_v1beta2("ml", "qwen-dynamo", &spec).unwrap();
    assert_eq!(dgdr.api_version, "nvidia.com/v1beta2");

    // 1. Create sends non-null placement & objective + compiled serving-intent annotations.
    let status1 =
        match reconcile_model_deployment(&client, "clu1", "ml", "qwen-dynamo", &spec, None, false)
            .await
        {
            ReconcileOutcome::Synced { status, .. } => status,
            other => panic!("expected Synced on create, got {other:?}"),
        };
    {
        let st = state.lock().unwrap();
        assert_eq!(st.post_bodies.len(), 1);
        let post = &st.post_bodies[0];
        assert_eq!(
            post["placement"],
            serde_json::json!({
                "cloud": "aws",
                "region": "us-west-2",
                "cell": "fwdi-usw2-prod",
                "residencyFence": "us_strict",
                "sovereignIsolationClass": "dedicated_p0a",
                "allowSpot": false,
            })
        );
        assert_eq!(post["objective"], "pareto:throughput_per_gpu");
        let labels = post["labels"].as_object().unwrap();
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
            Some(&serde_json::json!("180"))
        );
        assert_eq!(
            labels.get(SLA_ITL_MS_LABEL_KEY),
            Some(&serde_json::json!("25"))
        );
        assert_eq!(
            labels.get(SERVING_TOPOLOGY_LABEL_KEY),
            Some(&serde_json::json!("conditional_disagg"))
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
            Some(&serde_json::json!("modelexpress"))
        );
    }

    // 2. Second reconcile with unchanged intents is InSync (zero PATCHes).
    let status_insync = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen-dynamo",
        &spec,
        Some(&status1),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected InSync, got {other:?}"),
    };
    assert_eq!(status_insync.conditions[0].reason, "InSync");
    assert_eq!(state.lock().unwrap().patch_bodies.len(), 0);

    // 3. Mutate serving intents -> triggers PATCH and converges cleanly to InSync.
    spec.sla = Some(ServingSlaSpec {
        class: SlaClass::BatchP2,
        ttft_ms: None,
        itl_ms: None,
    });
    spec.serving_topology = Some(ServingTopology::Aggregated);
    spec.session_affinity = Some(SessionAffinitySpec {
        mode: SessionAffinityMode::None,
        ttl_seconds: None,
    });
    spec.fast_start = Some(FastStartMode::Snapshot);

    let status2 = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen-dynamo",
        &spec,
        Some(&status_insync),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Updated after serving intent drift, got {other:?}"),
    };
    assert_eq!(status2.conditions[0].reason, "Updated");
    {
        let st = state.lock().unwrap();
        assert_eq!(st.patch_bodies.len(), 1);
        let patch_labels = st.patch_bodies[0]["labels"].as_object().unwrap();
        assert_eq!(
            patch_labels.get(SLA_CLASS_LABEL_KEY),
            Some(&serde_json::json!("batch_p2"))
        );
        assert_eq!(
            patch_labels.get(DRR_QUEUE_LABEL_KEY),
            Some(&serde_json::json!("P2_batch"))
        );
        assert_eq!(
            patch_labels.get(DRR_QUANTUM_LABEL_KEY),
            Some(&serde_json::json!("512"))
        );
        assert!(patch_labels.get(SLA_TTFT_MS_LABEL_KEY).is_none());
        assert!(patch_labels.get(SLA_ITL_MS_LABEL_KEY).is_none());
        assert_eq!(
            patch_labels.get(SERVING_TOPOLOGY_LABEL_KEY),
            Some(&serde_json::json!("aggregated"))
        );
        assert_eq!(
            patch_labels.get(SESSION_AFFINITY_LABEL_KEY),
            Some(&serde_json::json!("none"))
        );
        assert!(patch_labels.get(SESSION_AFFINITY_TTL_LABEL_KEY).is_none());
        assert_eq!(
            patch_labels.get(FAST_START_LABEL_KEY),
            Some(&serde_json::json!("snapshot"))
        );
    }

    let status3 = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen-dynamo",
        &spec,
        Some(&status2),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected InSync after drift PATCH, got {other:?}"),
    };
    assert_eq!(status3.conditions[0].reason, "InSync");
    assert_eq!(state.lock().unwrap().patch_bodies.len(), 1);

    // 4. Clearing all serving intents removes compiled fwdi.ai/* annotations cleanly.
    spec.sla = None;
    spec.serving_topology = None;
    spec.session_affinity = None;
    spec.fast_start = None;
    let status4 = match reconcile_model_deployment(
        &client,
        "clu1",
        "ml",
        "qwen-dynamo",
        &spec,
        Some(&status3),
        false,
    )
    .await
    {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Updated after clearing serving intents, got {other:?}"),
    };
    assert_eq!(status4.conditions[0].reason, "Updated");
    {
        let st = state.lock().unwrap();
        assert_eq!(st.patch_bodies.len(), 2);
        let cleared_labels = st.patch_bodies[1]["labels"].as_object().unwrap();
        assert!(cleared_labels.keys().all(|k| !k.starts_with("fwdi.ai/")));
        assert_eq!(cleared_labels.get("env"), Some(&serde_json::json!("prod")));
    }
}

#[tokio::test]
async fn reconciler_fail_closed_rejects_excluded_estates_and_sovereign_p0b_shared_spot_with_zero_api_calls()
 {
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

    let base_spec = ModelDeploymentSpec {
        connection_ref: "prod-conn".to_string(),
        name: "qwen-guarded".to_string(),
        model_id: "open/qwen3.8-flash".to_string(),
        tier: "dedicated".to_string(),
        gpu_count: 4,
        tensor_parallel_size: 4,
        max_model_len: None,
        min_replicas: None,
        max_replicas: None,
        cluster_id: None,
        labels: BTreeMap::new(),
        deletion_policy: DeletionPolicy::Retain,
        paused: false,
        storage: None,
        placement: None,
        objective: None,
        sla: None,
        serving_topology: None,
        session_affinity: None,
        fast_start: None,
    };

    // 1. Excluded sovereign estates: ent-c050, 213598696081, lc-private-v2
    for excluded in ["ent-c050", "213598696081", "lc-private-v2"] {
        let mut spec = base_spec.clone();
        spec.placement = Some(ModelPlacementSpec {
            cell: Some(format!("cell-{excluded}")),
            ..Default::default()
        });
        match reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, None, false).await {
            ReconcileOutcome::Degraded { status, .. } => {
                assert_eq!(status.conditions[0].reason, "SovereignPolicyViolation");
            }
            other => {
                panic!("expected SovereignPolicyViolation for {excluded}, got {other:?}")
            }
        }
    }

    // 2. Sovereign P0b requesting serverless (shared) tier
    let mut p0b_shared = base_spec.clone();
    p0b_shared.tier = "serverless".to_string();
    p0b_shared.placement = Some(ModelPlacementSpec {
        region: Some("europe-west4".to_string()),
        residency_fence: Some(ResidencyFence::EuStrict),
        sovereign_isolation_class: Some(SovereignIsolationClass::SovereignP0b),
        allow_spot: Some(false),
        ..Default::default()
    });
    match reconcile_model_deployment(&client, "clu1", "ml", "qwen", &p0b_shared, None, false).await
    {
        ReconcileOutcome::Degraded { status, .. } => {
            assert_eq!(status.conditions[0].reason, "SovereignPolicyViolation");
        }
        other => panic!("expected SovereignPolicyViolation for P0b serverless, got {other:?}"),
    }

    // 3. Sovereign P0b requesting Spot capacity
    let mut p0b_spot = base_spec.clone();
    p0b_spot.tier = "private".to_string();
    p0b_spot.placement = Some(ModelPlacementSpec {
        region: Some("europe-west4".to_string()),
        residency_fence: Some(ResidencyFence::EuStrict),
        sovereign_isolation_class: Some(SovereignIsolationClass::SovereignP0b),
        allow_spot: Some(true),
        ..Default::default()
    });
    match reconcile_model_deployment(&client, "clu1", "ml", "qwen", &p0b_spot, None, false).await {
        ReconcileOutcome::Degraded { status, .. } => {
            assert_eq!(status.conditions[0].reason, "SovereignPolicyViolation");
        }
        other => panic!("expected SovereignPolicyViolation for P0b allowSpot, got {other:?}"),
    }

    // 4. Sovereign P0b requesting shared Spot encoder topology (epd)
    let mut p0b_epd = base_spec.clone();
    p0b_epd.tier = "private".to_string();
    p0b_epd.placement = Some(ModelPlacementSpec {
        region: Some("europe-west4".to_string()),
        residency_fence: Some(ResidencyFence::EuStrict),
        sovereign_isolation_class: Some(SovereignIsolationClass::SovereignP0b),
        allow_spot: Some(false),
        ..Default::default()
    });
    p0b_epd.serving_topology = Some(ServingTopology::Epd);
    match reconcile_model_deployment(&client, "clu1", "ml", "qwen", &p0b_epd, None, false).await {
        ReconcileOutcome::Degraded { status, .. } => {
            assert_eq!(status.conditions[0].reason, "SovereignPolicyViolation");
        }
        other => panic!("expected SovereignPolicyViolation for P0b epd, got {other:?}"),
    }

    // 5. Deleting a policy-rejected CR with Retain still finalizes cleanly without API calls.
    let out_del =
        reconcile_model_deployment(&client, "clu1", "ml", "qwen", &p0b_epd, None, true).await;
    assert_eq!(
        out_del,
        ReconcileOutcome::Deleted {
            remote_deleted: false
        }
    );

    assert_eq!(*request_count.lock().unwrap(), 0);
}
