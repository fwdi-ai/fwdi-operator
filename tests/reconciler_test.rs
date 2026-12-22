use fwdi_client::{AuthMode, ForwardClient, ForwardClientConfig};
use fwdi_deployments_operator::crd::{
    DeletionPolicy, ForwardConnection, ModelDeployment, ModelDeploymentSpec,
};
use fwdi_deployments_operator::reconciler::{ReconcileOutcome, reconcile_model_deployment};
use kube::CustomResourceExt;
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
    };

    // 1. Create
    let out1 = reconcile_model_deployment(&client, "clu1", "ml", "qwen", &spec, None, false).await;
    let status1 = match out1 {
        ReconcileOutcome::Synced { status, .. } => status,
        other => panic!("expected Synced on create, got {other:?}"),
    };
    assert_eq!(status1.deployment_id.as_deref(), Some("dep_op_1"));
    assert_eq!(status1.etag.as_deref(), Some("\"etag_v1\""));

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
