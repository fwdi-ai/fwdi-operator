use futures::StreamExt;
use fwdi_deployments_operator::crd::{
    ConnectionAuthMode, FINALIZER_NAME, ForwardConnection, ModelDeployment,
};
use fwdi_deployments_operator::reconciler::{ReconcileOutcome, reconcile_model_deployment};
use k8s_openapi::api::core::v1::Secret;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::finalizer::{Event as FinalizerEvent, finalizer};
use kube::runtime::watcher::Config as WatcherConfig;
use kube::{Client, CustomResourceExt, ResourceExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

#[derive(Debug, thiserror::Error)]
enum OperatorError {
    #[error("kubernetes error: {0}")]
    Kube(#[from] kube::Error),
    #[error("client config error: {0}")]
    Config(String),
}

struct Context {
    kube: Client,
    cluster_uid: String,
}

async fn resolve_forward_client(
    kube: &Client,
    namespace: &str,
    conn_name: &str,
) -> Result<fwdi_client::ForwardClient, OperatorError> {
    let conns: Api<ForwardConnection> = Api::namespaced(kube.clone(), namespace);
    let conn = conns.get(conn_name).await?;
    let spec = &conn.spec;

    let auth = match spec.auth_mode {
        ConnectionAuthMode::KeylessKubernetesOidc => fwdi_client::AuthMode::FederatedOidc {
            client_id: spec.client_id.clone(),
            provider: fwdi_client::OidcProvider::Kubernetes {
                token_path: PathBuf::from(&spec.projected_token_path),
            },
            auth_url: spec.auth_url.clone(),
            scopes: spec.scopes.clone(),
        },
        ConnectionAuthMode::ClientSecretRef => {
            let sref = spec.client_secret_ref.as_ref().ok_or_else(|| {
                OperatorError::Config(
                    "clientSecretRef is required for clientSecretRef authMode".to_string(),
                )
            })?;
            // Strictly same-namespace Secret lookup — never cross-namespace!
            let secrets: Api<Secret> = Api::namespaced(kube.clone(), namespace);
            let sec = secrets.get(&sref.name).await?;
            let raw = sec
                .data
                .and_then(|d| d.get(&sref.key).cloned())
                .ok_or_else(|| {
                    OperatorError::Config(format!("Secret {} missing key {}", sref.name, sref.key))
                })?;
            let secret_val = String::from_utf8(raw.0)
                .map_err(|e| OperatorError::Config(format!("Invalid UTF-8 secret: {e}")))?;
            fwdi_client::AuthMode::ClientCredentials {
                client_id: spec.client_id.clone(),
                client_secret: secret_val.trim().to_string(),
                auth_url: spec.auth_url.clone(),
                scopes: spec.scopes.clone(),
            }
        }
    };

    fwdi_client::ForwardClient::new(fwdi_client::ForwardClientConfig {
        grid_base_url: spec.grid_url.clone(),
        auth_url: spec.auth_url.clone(),
        org_id: spec.org_id.clone(),
        auth,
        ..Default::default()
    })
    .map_err(|e| OperatorError::Config(e.to_string()))
}

async fn patch_status(
    api: &Api<ModelDeployment>,
    name: &str,
    status: &fwdi_deployments_operator::crd::ModelDeploymentStatus,
) -> Result<(), kube::Error> {
    let body = serde_json::json!({ "status": status });
    api.patch_status(
        name,
        &PatchParams::apply("fwdi-deployments-operator"),
        &Patch::Merge(&body),
    )
    .await?;
    Ok(())
}

async fn reconcile(obj: Arc<ModelDeployment>, ctx: Arc<Context>) -> Result<Action, OperatorError> {
    let ns = obj.namespace().unwrap_or_else(|| "default".to_string());
    let name = obj.name_any();
    let api: Api<ModelDeployment> = Api::namespaced(ctx.kube.clone(), &ns);

    let api_for_fin = api.clone();
    finalizer(&api_for_fin, FINALIZER_NAME, obj, |event| async move {
        let res: Result<Action, OperatorError> = match event {
            FinalizerEvent::Apply(md) => {
                let fw_client = resolve_forward_client(&ctx.kube, &ns, &md.spec.connection_ref).await?;
                match reconcile_model_deployment(
                    &fw_client,
                    &ctx.cluster_uid,
                    &ns,
                    &name,
                    &md.spec,
                    md.status.as_ref(),
                    false,
                )
                .await
                {
                    ReconcileOutcome::Synced { status, requeue_after }
                    | ReconcileOutcome::Degraded { status, requeue_after } => {
                        patch_status(&api, &name, &status).await?;
                        Ok(Action::requeue(requeue_after))
                    }
                    ReconcileOutcome::ConflictRetry { requeue_after, reason } => {
                        warn!(namespace = %ns, name = %name, reason = %reason, "ETag conflict; requeuing");
                        Ok(Action::requeue(requeue_after))
                    }
                    ReconcileOutcome::Deleted { .. } => Ok(Action::await_change()),
                }
            }
            FinalizerEvent::Cleanup(md) => {
                let fw_client = resolve_forward_client(&ctx.kube, &ns, &md.spec.connection_ref).await?;
                match reconcile_model_deployment(
                    &fw_client,
                    &ctx.cluster_uid,
                    &ns,
                    &name,
                    &md.spec,
                    md.status.as_ref(),
                    true,
                )
                .await
                {
                    ReconcileOutcome::Deleted { remote_deleted } => {
                        info!(namespace = %ns, name = %name, remote_deleted, "Finalized ModelDeployment");
                        Ok(Action::await_change())
                    }
                    ReconcileOutcome::ConflictRetry { requeue_after, .. }
                    | ReconcileOutcome::Degraded { requeue_after, .. }
                    | ReconcileOutcome::Synced { requeue_after, .. } => Ok(Action::requeue(requeue_after)),
                }
            }
        };
        res
    })
    .await
    .map_err(|e| OperatorError::Config(format!("finalizer error: {e}")))
}

fn error_policy(_obj: Arc<ModelDeployment>, err: &OperatorError, _ctx: Arc<Context>) -> Action {
    error!(error = %err, "Reconcile error; requeuing with backoff");
    Action::requeue(Duration::from_secs(15))
}

async fn run_health_and_metrics_server(bind_addr: String) {
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(bind = %bind_addr, error = %e, "Failed binding health/metrics listener");
            return;
        }
    };
    info!(bind = %bind_addr, "Operator health & metrics server listening");
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("GET /metrics") {
                "# HELP fwdi_operator_up Operator liveness gauge\n# TYPE fwdi_operator_up gauge\nfwdi_operator_up 1\n"
            } else {
                "{\"status\":\"ok\"}\n"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
    }
}

#[tokio::main]
async fn main() {
    if std::env::args().any(|a| a == "--print-crds") {
        println!("---");
        println!(
            "{}",
            serde_yaml::to_string(&ForwardConnection::crd()).unwrap()
        );
        println!("---");
        println!(
            "{}",
            serde_yaml::to_string(&ModelDeployment::crd()).unwrap()
        );
        return;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    let bind_addr =
        std::env::var("FWDI_OPERATOR_BIND").unwrap_or_else(|_| "0.0.0.0:8081".to_string());
    tokio::spawn(run_health_and_metrics_server(bind_addr));

    let kube = Client::try_default()
        .await
        .expect("failed creating Kubernetes client");
    let cluster_uid =
        std::env::var("FWDI_CLUSTER_UID").unwrap_or_else(|_| "k8s-default".to_string());
    let watch_ns = std::env::var("FWDI_WATCH_NAMESPACE")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let api: Api<ModelDeployment> = match watch_ns {
        Some(ref ns) => Api::namespaced(kube.clone(), ns),
        None => Api::all(kube.clone()),
    };

    let ctx = Arc::new(Context { kube, cluster_uid });
    info!("Starting fwdi-deployments-operator controller loop");

    Controller::new(api, WatcherConfig::default())
        .run(reconcile, error_policy, ctx)
        .for_each(|res| async move {
            if let Err(err) = res {
                error!(error = %err, "Controller stream error");
            }
        })
        .await;
}
