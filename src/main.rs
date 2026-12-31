use futures::StreamExt;
use fwdi_deployments_operator::crd::{
    Condition, ConnectionAuthMode, DeletionPolicy, FINALIZER_NAME, ForwardConnection,
    ModelDeployment, ModelDeploymentStatus,
};
use fwdi_deployments_operator::reconciler::{
    ReconcileOutcome, build_external_id, reconcile_model_deployment,
};
use k8s_openapi::api::core::v1::Secret;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::finalizer::{Event as FinalizerEvent, finalizer};
use kube::runtime::watcher::Config as WatcherConfig;
use kube::{Client, CustomResourceExt, ResourceExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

const ALLOWED_PROJECTED_TOKEN_PREFIX: &str = "/var/run/secrets/fwdi.ai";
const PROBE_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
enum OperatorError {
    #[error("kubernetes error: {0}")]
    Kube(#[from] kube::Error),
    #[error("client config error: {0}")]
    Config(String),
    #[error("cleanup deferred ({reason}); keeping finalizer for retry")]
    RetryAfter {
        requeue_after: Duration,
        reason: String,
    },
}

#[derive(Default)]
struct OperatorMetrics {
    ready: AtomicBool,
    reconciles_synced: AtomicU64,
    reconciles_degraded: AtomicU64,
    reconciles_conflict_retry: AtomicU64,
    reconciles_deleted: AtomicU64,
    reconciles_error: AtomicU64,
}

impl OperatorMetrics {
    fn render_prometheus(&self) -> String {
        let ready_val = u8::from(self.ready.load(Ordering::Relaxed));
        format!(
            concat!(
                "# HELP fwdi_operator_up Operator liveness gauge\n",
                "# TYPE fwdi_operator_up gauge\n",
                "fwdi_operator_up 1\n",
                "# HELP fwdi_operator_ready Operator readiness gauge (1 once Kubernetes client & controller are initialized)\n",
                "# TYPE fwdi_operator_ready gauge\n",
                "fwdi_operator_ready {ready_val}\n",
                "# HELP fwdi_operator_reconciles_total Total ModelDeployment reconciliation outcomes\n",
                "# TYPE fwdi_operator_reconciles_total counter\n",
                "fwdi_operator_reconciles_total{{result=\"synced\"}} {synced}\n",
                "fwdi_operator_reconciles_total{{result=\"degraded\"}} {degraded}\n",
                "fwdi_operator_reconciles_total{{result=\"conflict_retry\"}} {conflict}\n",
                "fwdi_operator_reconciles_total{{result=\"deleted\"}} {deleted}\n",
                "fwdi_operator_reconciles_total{{result=\"error\"}} {errors}\n",
            ),
            ready_val = ready_val,
            synced = self.reconciles_synced.load(Ordering::Relaxed),
            degraded = self.reconciles_degraded.load(Ordering::Relaxed),
            conflict = self.reconciles_conflict_retry.load(Ordering::Relaxed),
            deleted = self.reconciles_deleted.load(Ordering::Relaxed),
            errors = self.reconciles_error.load(Ordering::Relaxed),
        )
    }
}

struct Context {
    kube: Client,
    cluster_uid: String,
    metrics: Arc<OperatorMetrics>,
}

/// Validate that a `ForwardConnection.spec.projectedTokenPath` stays strictly inside the
/// operator's dedicated Forward OIDC projected token mount (`/var/run/secrets/fwdi.ai/`),
/// preventing multi-tenant CRs from reading the operator's own Kubernetes API ServiceAccount
/// token (`/var/run/secrets/kubernetes.io/serviceaccount/token`) or arbitrary files.
fn validate_projected_token_path(raw: &str) -> Result<PathBuf, OperatorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OperatorError::Config(
            "projectedTokenPath must not be empty".to_string(),
        ));
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(OperatorError::Config(format!(
            "projectedTokenPath must be an absolute path under {ALLOWED_PROJECTED_TOKEN_PREFIX}/"
        )));
    }
    if trimmed.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(OperatorError::Config(
            "projectedTokenPath must not contain relative path components ('.' or '..')"
                .to_string(),
        ));
    }
    let allowed_root = Path::new(ALLOWED_PROJECTED_TOKEN_PREFIX);
    if !path.starts_with(allowed_root) || path == allowed_root {
        return Err(OperatorError::Config(format!(
            "projectedTokenPath must reside under {ALLOWED_PROJECTED_TOKEN_PREFIX}/"
        )));
    }
    Ok(path.to_path_buf())
}

fn validate_https_endpoint(field: &str, url: &str) -> Result<String, OperatorError> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://") || trimmed.len() <= "https://".len() {
        return Err(OperatorError::Config(format!(
            "ForwardConnection.spec.{field} must be a valid https:// URL"
        )));
    }
    Ok(trimmed.to_string())
}

async fn resolve_forward_client(
    kube: &Client,
    namespace: &str,
    conn_name: &str,
) -> Result<fwdi_client::ForwardClient, OperatorError> {
    let conns: Api<ForwardConnection> = Api::namespaced(kube.clone(), namespace);
    let conn = conns.get(conn_name).await?;
    let spec = &conn.spec;

    let client_id = spec.client_id.trim();
    if client_id.is_empty() {
        return Err(OperatorError::Config(
            "ForwardConnection.spec.clientId must not be empty".to_string(),
        ));
    }
    let grid_url = validate_https_endpoint("gridUrl", &spec.grid_url)?;
    let auth_url = validate_https_endpoint("authUrl", &spec.auth_url)?;

    let auth = match spec.auth_mode {
        ConnectionAuthMode::KeylessKubernetesOidc => {
            let token_path = validate_projected_token_path(&spec.projected_token_path)?;
            fwdi_client::AuthMode::FederatedOidc {
                client_id: client_id.to_string(),
                provider: fwdi_client::OidcProvider::Kubernetes { token_path },
                auth_url: auth_url.clone(),
                scopes: spec.scopes.clone(),
            }
        }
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
            let trimmed_secret = secret_val.trim();
            if trimmed_secret.is_empty() {
                return Err(OperatorError::Config(format!(
                    "Secret {} key {} is empty",
                    sref.name, sref.key
                )));
            }
            fwdi_client::AuthMode::ClientCredentials {
                client_id: client_id.to_string(),
                client_secret: trimmed_secret.to_string(),
                auth_url: auth_url.clone(),
                scopes: spec.scopes.clone(),
            }
        }
    };

    fwdi_client::ForwardClient::new(fwdi_client::ForwardClientConfig {
        grid_base_url: grid_url,
        auth_url,
        org_id: spec.org_id.clone(),
        auth,
        ..Default::default()
    })
    .map_err(|e| OperatorError::Config(e.to_string()))
}

async fn patch_status(
    api: &Api<ModelDeployment>,
    name: &str,
    status: &ModelDeploymentStatus,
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

async fn patch_connection_error_status(
    api: &Api<ModelDeployment>,
    name: &str,
    external_id: String,
    prior_status: Option<&ModelDeploymentStatus>,
    err: &OperatorError,
) {
    let mut status = prior_status.cloned().unwrap_or_default();
    status.external_id = Some(external_id);
    status.conditions = vec![Condition {
        r#type: "Degraded".to_string(),
        status: "True".to_string(),
        reason: "ConnectionResolveFailed".to_string(),
        message: err.to_string(),
        last_transition_time: None,
    }];
    if let Err(patch_err) = patch_status(api, name, &status).await {
        warn!(name = %name, error = %patch_err, "Failed patching ConnectionResolveFailed status");
    }
}

async fn reconcile(obj: Arc<ModelDeployment>, ctx: Arc<Context>) -> Result<Action, OperatorError> {
    let ns = obj.namespace().unwrap_or_else(|| "default".to_string());
    let name = obj.name_any();
    let api: Api<ModelDeployment> = Api::namespaced(ctx.kube.clone(), &ns);

    let api_for_fin = api.clone();
    let metrics = ctx.metrics.clone();
    finalizer(&api_for_fin, FINALIZER_NAME, obj, |event| async move {
        match event {
            FinalizerEvent::Apply(md) => {
                let fw_client = match resolve_forward_client(&ctx.kube, &ns, &md.spec.connection_ref)
                    .await
                {
                    Ok(c) => c,
                    Err(err) => {
                        let external_id = build_external_id(&ctx.cluster_uid, &ns, &name);
                        patch_connection_error_status(
                            &api,
                            &name,
                            external_id,
                            md.status.as_ref(),
                            &err,
                        )
                        .await;
                        return Err(err);
                    }
                };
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
                    ReconcileOutcome::Synced {
                        status,
                        requeue_after,
                    } => {
                        patch_status(&api, &name, &status).await?;
                        metrics.reconciles_synced.fetch_add(1, Ordering::Relaxed);
                        Ok(Action::requeue(requeue_after))
                    }
                    ReconcileOutcome::Degraded {
                        status,
                        requeue_after,
                    } => {
                        patch_status(&api, &name, &status).await?;
                        metrics.reconciles_degraded.fetch_add(1, Ordering::Relaxed);
                        Ok(Action::requeue(requeue_after))
                    }
                    ReconcileOutcome::ConflictRetry {
                        requeue_after,
                        reason,
                    } => {
                        metrics
                            .reconciles_conflict_retry
                            .fetch_add(1, Ordering::Relaxed);
                        warn!(namespace = %ns, name = %name, reason = %reason, "ETag conflict; requeuing");
                        Ok(Action::requeue(requeue_after))
                    }
                    ReconcileOutcome::Deleted { .. } => {
                        metrics.reconciles_deleted.fetch_add(1, Ordering::Relaxed);
                        Ok(Action::await_change())
                    }
                }
            }
            FinalizerEvent::Cleanup(md) => {
                // Short-circuit `Retain` before fetching ForwardConnection so namespace or
                // batch deletion never deadlocks if ForwardConnection was deleted first.
                if md.spec.deletion_policy == DeletionPolicy::Retain {
                    info!(
                        namespace = %ns,
                        name = %name,
                        remote_deleted = false,
                        "Finalized ModelDeployment (deletionPolicy: Retain)"
                    );
                    metrics.reconciles_deleted.fetch_add(1, Ordering::Relaxed);
                    return Ok(Action::await_change());
                }

                let fw_client = match resolve_forward_client(&ctx.kube, &ns, &md.spec.connection_ref)
                    .await
                {
                    Ok(c) => c,
                    Err(err) => {
                        let external_id = build_external_id(&ctx.cluster_uid, &ns, &name);
                        patch_connection_error_status(
                            &api,
                            &name,
                            external_id,
                            md.status.as_ref(),
                            &err,
                        )
                        .await;
                        return Err(err);
                    }
                };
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
                        metrics.reconciles_deleted.fetch_add(1, Ordering::Relaxed);
                        Ok(Action::await_change())
                    }
                    // Returning Err keeps the Kubernetes finalizer attached until remote
                    // deletion confirms success or 404 (returning Ok here would strip the
                    // finalizer and orphan the paid remote deployment!).
                    ReconcileOutcome::ConflictRetry {
                        requeue_after,
                        reason,
                    } => {
                        metrics
                            .reconciles_conflict_retry
                            .fetch_add(1, Ordering::Relaxed);
                        warn!(namespace = %ns, name = %name, reason = %reason, "ETag conflict during delete; keeping finalizer");
                        Err(OperatorError::RetryAfter {
                            requeue_after,
                            reason,
                        })
                    }
                    ReconcileOutcome::Degraded {
                        status,
                        requeue_after,
                    } => {
                        if let Err(patch_err) = patch_status(&api, &name, &status).await {
                            warn!(namespace = %ns, name = %name, error = %patch_err, "Failed patching delete-degraded status");
                        }
                        metrics.reconciles_degraded.fetch_add(1, Ordering::Relaxed);
                        let reason = status
                            .conditions
                            .first()
                            .map(|c| format!("{}: {}", c.reason, c.message))
                            .unwrap_or_else(|| "remote delete failed".to_string());
                        Err(OperatorError::RetryAfter {
                            requeue_after,
                            reason,
                        })
                    }
                    ReconcileOutcome::Synced { requeue_after, .. } => {
                        Err(OperatorError::RetryAfter {
                            requeue_after,
                            reason: "unexpected Synced outcome during cleanup".to_string(),
                        })
                    }
                }
            }
        }
    })
    .await
    .map_err(|e| match e {
        kube::runtime::finalizer::Error::ApplyFailed(inner)
        | kube::runtime::finalizer::Error::CleanupFailed(inner) => inner,
        other => OperatorError::Config(format!("finalizer error: {other}")),
    })
}

fn error_policy(_obj: Arc<ModelDeployment>, err: &OperatorError, ctx: Arc<Context>) -> Action {
    ctx.metrics.reconciles_error.fetch_add(1, Ordering::Relaxed);
    match err {
        OperatorError::RetryAfter {
            requeue_after,
            reason,
        } => {
            warn!(reason = %reason, requeue_secs = requeue_after.as_secs(), "Reconcile cleanup deferred; requeuing");
            Action::requeue(*requeue_after)
        }
        other => {
            error!(error = %other, "Reconcile error; requeuing with backoff");
            Action::requeue(Duration::from_secs(15))
        }
    }
}

fn build_http_response(req: &str, metrics: &OperatorMetrics) -> String {
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or("");

    let is_head = method == "HEAD";
    if method != "GET" && !is_head {
        let body = "{\"error\":\"method_not_allowed\"}\n";
        let resp_body = if is_head { "" } else { body };
        return format!(
            "HTTP/1.1 405 Method Not Allowed\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            resp_body
        );
    }

    let (status_line, content_type, body) = match path {
        "/healthz" => (
            "200 OK",
            "application/json",
            "{\"status\":\"ok\"}\n".to_string(),
        ),
        "/readyz" => {
            if metrics.ready.load(Ordering::Relaxed) {
                (
                    "200 OK",
                    "application/json",
                    "{\"status\":\"ok\"}\n".to_string(),
                )
            } else {
                (
                    "503 Service Unavailable",
                    "application/json",
                    "{\"status\":\"starting\"}\n".to_string(),
                )
            }
        }
        "/metrics" => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            metrics.render_prometheus(),
        ),
        _ => (
            "404 Not Found",
            "application/json",
            "{\"error\":\"not_found\"}\n".to_string(),
        ),
    };

    let content_len = body.len();
    let resp_body = if is_head { String::new() } else { body };
    format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {content_len}\r\nConnection: close\r\n\r\n{resp_body}"
    )
}

async fn run_health_and_metrics_server(bind_addr: String, metrics: Arc<OperatorMetrics>) {
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(bind = %bind_addr, error = %e, "Failed binding health/metrics listener");
            return;
        }
    };
    info!(bind = %bind_addr, "Operator health & metrics server listening");
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                warn!(error = %err, "Transient accept error on health/metrics listener");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let Ok(Ok(n)) = tokio::time::timeout(PROBE_IO_TIMEOUT, stream.read(&mut buf)).await
            else {
                return;
            };
            if n == 0 {
                return;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp = build_http_response(&req, &metrics);
            let _ = tokio::time::timeout(PROBE_IO_TIMEOUT, stream.write_all(resp.as_bytes())).await;
        });
    }
}

async fn shutdown_signal(metrics: Arc<OperatorMetrics>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("Received SIGINT; initiating graceful operator shutdown"),
        _ = terminate => info!("Received SIGTERM; initiating graceful operator shutdown"),
    }
    metrics.ready.store(false, Ordering::Relaxed);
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

    let metrics = Arc::new(OperatorMetrics::default());
    let bind_addr =
        std::env::var("FWDI_OPERATOR_BIND").unwrap_or_else(|_| "0.0.0.0:8081".to_string());
    tokio::spawn(run_health_and_metrics_server(bind_addr, metrics.clone()));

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

    metrics.ready.store(true, Ordering::Relaxed);
    let ctx = Arc::new(Context {
        kube,
        cluster_uid,
        metrics: metrics.clone(),
    });
    info!("Starting fwdi-deployments-operator controller loop");

    Controller::new(api, WatcherConfig::default())
        .graceful_shutdown_on(shutdown_signal(metrics))
        .run(reconcile, error_policy, ctx)
        .for_each(|res| async move {
            if let Err(err) = res {
                error!(error = %err, "Controller stream error");
            }
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projected_token_path_allows_only_dedicated_fwdi_mount() {
        assert_eq!(
            validate_projected_token_path("/var/run/secrets/fwdi.ai/serviceaccount/token").unwrap(),
            PathBuf::from("/var/run/secrets/fwdi.ai/serviceaccount/token")
        );
        for forbidden in [
            "",
            "   ",
            "relative/token",
            "/var/run/secrets/fwdi.ai",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/var/run/secrets/fwdi.ai/serviceaccount/../../kubernetes.io/serviceaccount/token",
            "/var/run/secrets/fwdi.ai/./token",
            "/etc/passwd",
        ] {
            assert!(
                validate_projected_token_path(forbidden).is_err(),
                "expected forbidden projectedTokenPath to fail: {forbidden:?}"
            );
        }
    }

    #[test]
    fn https_endpoint_validation_rejects_plaintext_or_empty_urls() {
        assert_eq!(
            validate_https_endpoint("authUrl", "https://auth.fwdi.ai").unwrap(),
            "https://auth.fwdi.ai"
        );
        for bad in ["", "http://auth.fwdi.ai", "https://", "ftp://example.com"] {
            assert!(
                validate_https_endpoint("authUrl", bad).is_err(),
                "expected invalid endpoint to fail: {bad:?}"
            );
        }
    }

    #[test]
    fn probe_http_responses_enforce_readiness_content_types_and_routes() {
        let metrics = OperatorMetrics::default();
        let readyz_not_ready = build_http_response("GET /readyz HTTP/1.1\r\n\r\n", &metrics);
        assert!(readyz_not_ready.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(readyz_not_ready.contains("Content-Type: application/json\r\n"));

        metrics.ready.store(true, Ordering::Relaxed);
        metrics.reconciles_synced.fetch_add(3, Ordering::Relaxed);

        let healthz = build_http_response("GET /healthz HTTP/1.1\r\n\r\n", &metrics);
        assert!(healthz.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(healthz.contains("\"ok\""));

        let readyz = build_http_response("GET /readyz HTTP/1.1\r\n\r\n", &metrics);
        assert!(readyz.starts_with("HTTP/1.1 200 OK\r\n"));

        let prom = build_http_response("GET /metrics HTTP/1.1\r\n\r\n", &metrics);
        assert!(prom.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(prom.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"));
        assert!(prom.contains("fwdi_operator_up 1\n"));
        assert!(prom.contains("fwdi_operator_ready 1\n"));
        assert!(prom.contains("fwdi_operator_reconciles_total{result=\"synced\"} 3\n"));

        let missing = build_http_response("GET /unknown HTTP/1.1\r\n\r\n", &metrics);
        assert!(missing.starts_with("HTTP/1.1 404 Not Found\r\n"));

        let post = build_http_response("POST /healthz HTTP/1.1\r\n\r\n", &metrics);
        assert!(post.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    }
}
