use fwdi_client::{AuthMode, ForwardClient, ForwardClientConfig, OidcProvider};
use fwdi_deployments_operator::connection::{
    JWT_TOKEN_TYPE_URI, LIVE_TEST_AUTH_URL, LIVE_TEST_GRID_URL, OAUTH_TOKEN_EXCHANGE_GRANT,
    build_keyless_client_config, build_keyless_token_exchange_payload,
    validate_live_test_endpoints,
};
use fwdi_deployments_operator::crd::{ConnectionAuthMode, ForwardConnectionSpec};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

/// Build a synthetic compact JWT dynamically at runtime for mock HTTP tests (never a real secret).
fn build_synthetic_jwt(header: &serde_json::Value, claims: &serde_json::Value) -> String {
    let h = b64url_encode(serde_json::to_string(header).unwrap().as_bytes());
    let p = b64url_encode(serde_json::to_string(claims).unwrap().as_bytes());
    let sig = b64url_encode(b"mock-rs256-signature-bytes-for-unit-test");
    format!("{h}.{p}.{sig}")
}

fn make_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fwdi-op-{label}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn list_dir_entries(dir: &Path) -> Vec<String> {
    let mut entries: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    entries
}

fn script_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("verify-live-test-oidc.sh")
}

#[test]
fn forward_connection_keyless_test_urls_and_payload_contract() {
    let yaml = r#"
clientId: svc_01oidctest00000000000000
orgId: org_01oidctest00000000000000
authMode: keylessKubernetesOidc
gridUrl: https://bff.test.fwdi.ai
authUrl: https://auth.test.fwdi.ai
scopes:
  - deployments:read
"#;
    let spec: ForwardConnectionSpec = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(spec.auth_mode, ConnectionAuthMode::KeylessKubernetesOidc);
    assert!(spec.client_secret_ref.is_none());

    let (auth_url, grid_url) =
        validate_live_test_endpoints(&spec.auth_url, &spec.grid_url).unwrap();
    assert_eq!(auth_url, LIVE_TEST_AUTH_URL);
    assert_eq!(grid_url, LIVE_TEST_GRID_URL);

    let cfg = build_keyless_client_config(&spec).unwrap();
    assert_eq!(cfg.auth_url, LIVE_TEST_AUTH_URL);
    assert_eq!(cfg.grid_base_url, LIVE_TEST_GRID_URL);
    assert!(matches!(
        cfg.auth,
        AuthMode::FederatedOidc {
            provider: OidcProvider::Kubernetes { .. },
            ..
        }
    ));

    let payload = build_keyless_token_exchange_payload(&spec, "mock-subject-jwt").unwrap();
    assert_eq!(payload["grant_type"], OAUTH_TOKEN_EXCHANGE_GRANT);
    assert_eq!(payload["client_id"], "svc_01oidctest00000000000000");
    assert_eq!(payload["subject_token"], "mock-subject-jwt");
    assert_eq!(payload["subject_token_type"], JWT_TOKEN_TYPE_URI);
    assert_eq!(payload["resource"], LIVE_TEST_GRID_URL);
    assert_eq!(payload["scope"], "deployments:read");
    assert!(payload.get("client_secret").is_none());

    // Canonical PROD URLs must be rejected by the TEST-only endpoint guard.
    assert!(validate_live_test_endpoints("https://auth.fwdi.ai", "https://bff.fwdi.ai").is_err());
    assert!(
        validate_live_test_endpoints("https://auth.fwdi.ai", "https://bff.test.fwdi.ai").is_err()
    );
    assert!(
        validate_live_test_endpoints("https://auth.test.fwdi.ai", "https://bff.fwdi.ai").is_err()
    );
}

#[tokio::test]
async fn keyless_oidc_token_exchange_and_readonly_grid_reconcile_persists_zero_secrets() {
    let tmp_dir = make_temp_dir("oidc-exchange");
    let token_path = tmp_dir.join("token");

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let projected_sa_jwt = build_synthetic_jwt(
        &serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": "k8s-sa-key-1" }),
        &serde_json::json!({
            "iss": "https://kubernetes.default.svc.cluster.local",
            "sub": "system:serviceaccount:fwdi-oidc-smoke:default",
            "aud": [LIVE_TEST_AUTH_URL],
            "iat": now,
            "exp": now + 600,
        }),
    );
    std::fs::write(&token_path, format!("{projected_sa_jwt}\n")).unwrap();
    let entries_before = list_dir_entries(&tmp_dir);

    let exchanged_jwt = build_synthetic_jwt(
        &serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": "test-auth-rsa-key-1" }),
        &serde_json::json!({
            "iss": LIVE_TEST_AUTH_URL,
            "sub": "svc_01oidctest00000000000000",
            "aud": LIVE_TEST_GRID_URL,
            "scope": "deployments:read",
            "iat": now,
            "exp": now + 900,
        }),
    );

    // 1. Mock Auth server (`POST /v1/oauth/token`)
    #[derive(Default)]
    struct AuthCapture {
        requests: Vec<(String, String, Option<String>, serde_json::Value)>,
    }
    let auth_capture = Arc::new(Mutex::new(AuthCapture::default()));
    let auth_capture_bg = auth_capture.clone();
    let exchanged_jwt_bg = exchanged_jwt.clone();
    let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = auth_listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let first_line = head.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let auth_hdr = head.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("authorization")
                    .then(|| v.trim().to_string())
            });
            let json_body: serde_json::Value =
                serde_json::from_str(body).unwrap_or_else(|_| serde_json::json!({}));
            auth_capture_bg
                .lock()
                .unwrap()
                .requests
                .push((method, path, auth_hdr, json_body));

            let resp_json = serde_json::json!({
                "access_token": exchanged_jwt_bg,
                "token_type": "Bearer",
                "expires_in": 900,
                "scope": "deployments:read"
            });
            let serialized = serde_json::to_string(&resp_json).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                serialized.len(),
                serialized
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    // 2. Mock Grid server (`GET /v1/deployments`)
    #[derive(Default)]
    struct GridCapture {
        requests: Vec<(String, String, Option<String>, Option<String>)>,
    }
    let grid_capture = Arc::new(Mutex::new(GridCapture::default()));
    let grid_capture_bg = grid_capture.clone();
    let grid_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grid_addr = grid_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = grid_listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let (head, _) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let first_line = head.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let auth_hdr = head.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("authorization")
                    .then(|| v.trim().to_string())
            });
            let org_hdr = head.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("x-organization-id")
                    .then(|| v.trim().to_string())
            });
            grid_capture_bg
                .lock()
                .unwrap()
                .requests
                .push((method, path, auth_hdr, org_hdr));

            let resp_json = serde_json::json!({ "deployments": [], "hasMore": false });
            let serialized = serde_json::to_string(&resp_json).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                serialized.len(),
                serialized
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    let auth_url = format!("http://{auth_addr}");
    let grid_url = format!("http://{grid_addr}");
    let client = ForwardClient::new(ForwardClientConfig {
        grid_base_url: grid_url.clone(),
        api_base_url: grid_url.clone(),
        auth_url: auth_url.clone(),
        org_id: Some("org_01oidctest00000000000000".to_string()),
        auth: AuthMode::FederatedOidc {
            client_id: "svc_01oidctest00000000000000".to_string(),
            provider: OidcProvider::Kubernetes {
                token_path: token_path.clone(),
            },
            auth_url: auth_url.clone(),
            scopes: vec!["deployments:read".to_string()],
        },
        skip_real_sleep: true,
        ..Default::default()
    })
    .unwrap();

    // First read-only reconciliation lookup triggers token exchange against auth_url.
    let list1 = client
        .list_deployments(
            Some("k8s:oidc-smoke:fwdi-oidc-smoke:oidc-smoke-conn"),
            &BTreeMap::new(),
            Some(1),
            None,
        )
        .await
        .unwrap();
    assert!(list1.deployments.is_empty());

    // Second read-only lookup reuses the in-memory cached RS256 token without re-exchanging.
    let list2 = client
        .list_deployments(
            Some("k8s:oidc-smoke:fwdi-oidc-smoke:oidc-smoke-conn"),
            &BTreeMap::new(),
            Some(1),
            None,
        )
        .await
        .unwrap();
    assert!(list2.deployments.is_empty());

    {
        let cap = auth_capture.lock().unwrap();
        assert_eq!(
            cap.requests.len(),
            1,
            "expected exactly one RFC 8693 token exchange (subsequent calls use in-memory cache)"
        );
        let (method, path, auth_hdr, body) = &cap.requests[0];
        assert_eq!(method, "POST");
        assert_eq!(path, "/v1/oauth/token");
        assert!(
            auth_hdr.is_none(),
            "keyless token exchange must not transmit Basic or static Bearer Authorization header"
        );
        assert_eq!(body["grant_type"], OAUTH_TOKEN_EXCHANGE_GRANT);
        assert_eq!(body["client_id"], "svc_01oidctest00000000000000");
        assert_eq!(body["subject_token"], projected_sa_jwt);
        assert_eq!(body["subject_token_type"], JWT_TOKEN_TYPE_URI);
        assert_eq!(body["resource"], grid_url);
        assert_eq!(body["scope"], "deployments:read");
        assert!(
            body.get("client_secret").is_none(),
            "keyless token exchange payload must never include client_secret"
        );
    }

    {
        let cap = grid_capture.lock().unwrap();
        assert_eq!(cap.requests.len(), 2);
        for (method, path, auth_hdr, org_hdr) in &cap.requests {
            assert_eq!(method, "GET", "reconciliation proof must stay read-only");
            assert!(path.starts_with("/v1/deployments?"));
            assert_eq!(
                auth_hdr.as_deref(),
                Some(format!("Bearer {exchanged_jwt}").as_str()),
                "Grid must receive exchanged RS256 Bearer token, never raw projected SA JWT"
            );
            assert_eq!(org_hdr.as_deref(), Some("org_01oidctest00000000000000"));
        }
    }

    // Zero secret or exchanged-token files may be persisted on disk.
    let entries_after = list_dir_entries(&tmp_dir);
    assert_eq!(entries_before, entries_after);
    assert_eq!(entries_after, vec!["token".to_string()]);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn verify_live_test_oidc_script_dry_run_passes_offline() {
    let syntax = Command::new("bash")
        .arg("-n")
        .arg(script_path())
        .output()
        .expect("failed running bash -n on verify-live-test-oidc.sh");
    assert!(
        syntax.status.success(),
        "bash -n failed:\n{}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    let output = Command::new("bash")
        .arg(script_path())
        .arg("--dry-run")
        .output()
        .expect("failed executing verify-live-test-oidc.sh --dry-run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected --dry-run to succeed; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("keylessKubernetesOidc"));
    assert!(stdout.contains("https://auth.test.fwdi.ai"));
    assert!(stdout.contains("https://bff.test.fwdi.ai"));
    assert!(stdout.contains("DRY-RUN PASSED"));
}

#[test]
fn verify_live_test_oidc_script_refuses_prod_and_non_test_urls() {
    let forbidden_cases = [
        ("https://auth.fwdi.ai", "https://bff.fwdi.ai"),
        ("https://auth.fwdi.ai", "https://bff.test.fwdi.ai"),
        ("https://auth.test.fwdi.ai", "https://bff.fwdi.ai"),
        ("https://auth.test.fwdi.ai", "https://eu.bff.fwdi.ai"),
        ("https://auth.test.fwdi.ai", "https://eu.bff.test.fwdi.ai"),
        ("http://auth.test.fwdi.ai", "https://bff.test.fwdi.ai"),
        ("https://auth.test.fwdi.ai", "http://bff.test.fwdi.ai"),
        ("https://auth.test.fwdi.ai:8443", "https://bff.test.fwdi.ai"),
        (
            "https://auth.test.fwdi.ai.evil.example",
            "https://bff.test.fwdi.ai",
        ),
    ];

    for (auth_url, grid_url) in forbidden_cases {
        let output = Command::new("bash")
            .arg(script_path())
            .args(["--dry-run", "--auth-url", auth_url, "--grid-url", grid_url])
            .output()
            .expect("failed executing verify-live-test-oidc.sh");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "expected non-zero exit for non-TEST URLs ({auth_url}, {grid_url}), got success"
        );
        assert!(
            stderr.contains("Refusing non-TEST"),
            "expected fail-closed refusal message on stderr for ({auth_url}, {grid_url}), got:\n{stderr}"
        );
    }
}

#[test]
fn verify_live_test_oidc_script_refuses_protected_namespaces_unsafe_paths_and_static_secrets() {
    for protected_ns in ["default", "kube-system", "fwdi-system"] {
        let output = Command::new("bash")
            .arg(script_path())
            .args(["--dry-run", "--namespace", protected_ns])
            .output()
            .expect("failed executing verify-live-test-oidc.sh");
        assert!(
            !output.status.success(),
            "expected non-zero exit for protected namespace {protected_ns}"
        );
    }

    for unsafe_path in [
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "/var/run/secrets/fwdi.ai/../kubernetes.io/serviceaccount/token",
        "/var/run/secrets/fwdi.ai",
        "/etc/passwd",
    ] {
        let output = Command::new("bash")
            .arg(script_path())
            .args(["--dry-run", "--projected-token-path", unsafe_path])
            .output()
            .expect("failed executing verify-live-test-oidc.sh");
        assert!(
            !output.status.success(),
            "expected non-zero exit for unsafe projectedTokenPath {unsafe_path}"
        );
    }

    let static_secret_out = Command::new("bash")
        .arg(script_path())
        .args(["--dry-run", "--client-secret", "forbidden-static-secret"])
        .output()
        .expect("failed executing verify-live-test-oidc.sh");
    assert!(
        !static_secret_out.status.success(),
        "expected non-zero exit when static --client-secret is supplied"
    );
}
