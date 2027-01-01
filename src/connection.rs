use crate::crd::{ConnectionAuthMode, ForwardConnectionSpec};
use fwdi_client::{AuthMode, ForwardClientConfig, OidcProvider};
use std::path::{Component, Path, PathBuf};

/// Dedicated mount prefix for projected Forward OIDC ServiceAccount tokens.
pub const ALLOWED_PROJECTED_TOKEN_PREFIX: &str = "/var/run/secrets/fwdi.ai";

/// Canonical Forward TEST Auth / OAuth 2.1 token exchange URL permitted for live TEST proofs.
pub const LIVE_TEST_AUTH_URL: &str = "https://auth.test.fwdi.ai";

/// Canonical Forward TEST Control Plane base URL permitted for live TEST proofs.
pub const LIVE_TEST_GRID_URL: &str = "https://bff.test.fwdi.ai";

/// RFC 8693 OAuth 2.0 Token Exchange grant type URI.
pub const OAUTH_TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// RFC 8693 JWT subject token type URI.
pub const JWT_TOKEN_TYPE_URI: &str = "urn:ietf:params:oauth:token-type:jwt";

/// Fail-closed configuration error produced while validating a `ForwardConnectionSpec`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConnectionConfigError(pub String);

/// Validate that a `ForwardConnection.spec.projectedTokenPath` stays strictly inside the
/// operator's dedicated Forward OIDC projected token mount (`/var/run/secrets/fwdi.ai/`),
/// preventing multi-tenant CRs from reading the operator's own Kubernetes API ServiceAccount
/// token (`/var/run/secrets/kubernetes.io/serviceaccount/token`) or arbitrary files.
pub fn validate_projected_token_path(raw: &str) -> Result<PathBuf, ConnectionConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectionConfigError(
            "projectedTokenPath must not be empty".to_string(),
        ));
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(ConnectionConfigError(format!(
            "projectedTokenPath must be an absolute path under {ALLOWED_PROJECTED_TOKEN_PREFIX}/"
        )));
    }
    if trimmed.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(ConnectionConfigError(
            "projectedTokenPath must not contain relative path components ('.' or '..')"
                .to_string(),
        ));
    }
    let allowed_root = Path::new(ALLOWED_PROJECTED_TOKEN_PREFIX);
    if !path.starts_with(allowed_root) || path == allowed_root {
        return Err(ConnectionConfigError(format!(
            "projectedTokenPath must reside under {ALLOWED_PROJECTED_TOKEN_PREFIX}/"
        )));
    }
    Ok(path.to_path_buf())
}

/// Validate that a `ForwardConnection` URL (`authUrl` or `gridUrl`) is a well-formed `https://` endpoint.
pub fn validate_https_endpoint(field: &str, url: &str) -> Result<String, ConnectionConfigError> {
    let trimmed = url.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(ConnectionConfigError(format!(
            "ForwardConnection.spec.{field} must be a valid https:// URL"
        )));
    };
    if rest.is_empty()
        || rest.starts_with('/')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ConnectionConfigError(format!(
            "ForwardConnection.spec.{field} must be a valid https:// URL"
        )));
    }
    Ok(trimmed.to_string())
}

/// Fail-closed guard permitting strictly canonical Forward TEST endpoints
/// (`https://auth.test.fwdi.ai` and `https://bff.test.fwdi.ai`) for live TEST OIDC proofs.
pub fn validate_live_test_endpoints(
    auth_url: &str,
    grid_url: &str,
) -> Result<(String, String), ConnectionConfigError> {
    let norm_auth = auth_url.trim().strip_suffix('/').unwrap_or(auth_url.trim());
    let norm_grid = grid_url.trim().strip_suffix('/').unwrap_or(grid_url.trim());

    if norm_auth != LIVE_TEST_AUTH_URL {
        return Err(ConnectionConfigError(format!(
            "Refusing non-TEST authUrl {auth_url:?}; only {LIVE_TEST_AUTH_URL} is permitted"
        )));
    }
    if norm_grid != LIVE_TEST_GRID_URL {
        return Err(ConnectionConfigError(format!(
            "Refusing non-TEST gridUrl {grid_url:?}; only {LIVE_TEST_GRID_URL} is permitted"
        )));
    }
    Ok((norm_auth.to_string(), norm_grid.to_string()))
}

/// Build a validated `ForwardClientConfig` from a `ForwardConnectionSpec`.
///
/// For `keylessKubernetesOidc`, no static client secret or `clientSecretRef` may be supplied;
/// authentication uses projected Kubernetes ServiceAccount JWT exchange against `authUrl`.
pub fn build_forward_client_config(
    spec: &ForwardConnectionSpec,
    resolved_client_secret: Option<&str>,
) -> Result<ForwardClientConfig, ConnectionConfigError> {
    let client_id = spec.client_id.trim();
    if client_id.is_empty() {
        return Err(ConnectionConfigError(
            "ForwardConnection.spec.clientId must not be empty".to_string(),
        ));
    }
    let grid_url = validate_https_endpoint("gridUrl", &spec.grid_url)?;
    let auth_url = validate_https_endpoint("authUrl", &spec.auth_url)?;

    let auth = match spec.auth_mode {
        ConnectionAuthMode::KeylessKubernetesOidc => {
            if spec.client_secret_ref.is_some() || resolved_client_secret.is_some() {
                return Err(ConnectionConfigError(
                    "clientSecretRef and static client secrets are forbidden when authMode is keylessKubernetesOidc"
                        .to_string(),
                ));
            }
            let token_path = validate_projected_token_path(&spec.projected_token_path)?;
            AuthMode::FederatedOidc {
                client_id: client_id.to_string(),
                provider: OidcProvider::Kubernetes { token_path },
                auth_url: auth_url.clone(),
                scopes: spec.scopes.clone(),
            }
        }
        ConnectionAuthMode::ClientSecretRef => {
            if spec.client_secret_ref.is_none() {
                return Err(ConnectionConfigError(
                    "clientSecretRef is required for clientSecretRef authMode".to_string(),
                ));
            }
            let trimmed_secret = resolved_client_secret
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ConnectionConfigError(
                        "resolved client secret must not be empty for clientSecretRef authMode"
                            .to_string(),
                    )
                })?;
            AuthMode::ClientCredentials {
                client_id: client_id.to_string(),
                client_secret: trimmed_secret.to_string(),
                auth_url: auth_url.clone(),
                scopes: spec.scopes.clone(),
            }
        }
    };

    Ok(ForwardClientConfig {
        grid_base_url: grid_url,
        auth_url,
        org_id: spec.org_id.clone(),
        auth,
        ..Default::default()
    })
}

/// Build a validated `ForwardClientConfig` strictly enforcing `authMode: keylessKubernetesOidc`.
pub fn build_keyless_client_config(
    spec: &ForwardConnectionSpec,
) -> Result<ForwardClientConfig, ConnectionConfigError> {
    if spec.auth_mode != ConnectionAuthMode::KeylessKubernetesOidc {
        return Err(ConnectionConfigError(
            "expected ForwardConnection.spec.authMode == keylessKubernetesOidc".to_string(),
        ));
    }
    build_forward_client_config(spec, None)
}

/// Construct the canonical RFC 8693 keyless OIDC token-exchange request payload for a
/// `ForwardConnectionSpec` with `authMode: keylessKubernetesOidc` (zero `client_secret`).
pub fn build_keyless_token_exchange_payload(
    spec: &ForwardConnectionSpec,
    subject_token: &str,
) -> Result<serde_json::Value, ConnectionConfigError> {
    let cfg = build_keyless_client_config(spec)?;
    let subject = subject_token.trim();
    if subject.is_empty() {
        return Err(ConnectionConfigError(
            "subject_token must not be empty for keyless OIDC token exchange".to_string(),
        ));
    }
    let resource = cfg.grid_base_url.trim_end_matches('/');
    let mut payload = serde_json::json!({
        "grant_type": OAUTH_TOKEN_EXCHANGE_GRANT,
        "client_id": spec.client_id.trim(),
        "subject_token": subject,
        "subject_token_type": JWT_TOKEN_TYPE_URI,
        "resource": resource,
    });
    if !spec.scopes.is_empty() {
        payload["scope"] = serde_json::Value::String(spec.scopes.join(" "));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::SecretKeyRef;

    fn sample_test_keyless_spec() -> ForwardConnectionSpec {
        serde_yaml::from_str(
            r#"
clientId: svc_01testoidc00000000000000
orgId: org_01test000000000000000000
authMode: keylessKubernetesOidc
gridUrl: https://bff.test.fwdi.ai
authUrl: https://auth.test.fwdi.ai
scopes:
  - deployments:read
"#,
        )
        .expect("valid ForwardConnectionSpec YAML")
    }

    #[test]
    fn keyless_kubernetes_oidc_config_uses_canonical_test_urls_and_zero_static_secrets() {
        let spec = sample_test_keyless_spec();
        assert_eq!(spec.auth_mode, ConnectionAuthMode::KeylessKubernetesOidc);
        assert!(spec.client_secret_ref.is_none());
        assert_eq!(
            spec.projected_token_path,
            "/var/run/secrets/fwdi.ai/serviceaccount/token"
        );

        let (auth_url, grid_url) =
            validate_live_test_endpoints(&spec.auth_url, &spec.grid_url).unwrap();
        assert_eq!(auth_url, LIVE_TEST_AUTH_URL);
        assert_eq!(grid_url, LIVE_TEST_GRID_URL);

        let cfg = build_keyless_client_config(&spec).unwrap();
        assert_eq!(cfg.auth_url, LIVE_TEST_AUTH_URL);
        assert_eq!(cfg.grid_base_url, LIVE_TEST_GRID_URL);
        assert_eq!(cfg.org_id.as_deref(), Some("org_01test000000000000000000"));

        match &cfg.auth {
            AuthMode::FederatedOidc {
                client_id,
                provider,
                auth_url,
                scopes,
            } => {
                assert_eq!(client_id, "svc_01testoidc00000000000000");
                assert_eq!(auth_url, LIVE_TEST_AUTH_URL);
                assert_eq!(scopes, &vec!["deployments:read".to_string()]);
                match provider {
                    OidcProvider::Kubernetes { token_path } => {
                        assert_eq!(
                            token_path,
                            &PathBuf::from("/var/run/secrets/fwdi.ai/serviceaccount/token")
                        );
                    }
                    other => panic!("expected OidcProvider::Kubernetes, got {other:?}"),
                }
            }
            other => panic!("expected AuthMode::FederatedOidc, got {other:?}"),
        }

        // Serialized CR must never carry secret references or static secret keys.
        let spec_json = serde_json::to_value(&spec).unwrap();
        assert!(spec_json.get("clientSecretRef").is_none());
        assert!(spec_json.get("clientSecret").is_none());
        assert!(spec_json.get("client_secret").is_none());

        // ForwardClient construction succeeds purely in memory.
        let client = fwdi_client::ForwardClient::new(cfg).unwrap();
        assert_eq!(client.auth_url(), LIVE_TEST_AUTH_URL);
        assert_eq!(client.grid_base_url(), LIVE_TEST_GRID_URL);
    }

    #[test]
    fn keyless_kubernetes_oidc_rejects_client_secret_ref_and_forbidden_token_paths() {
        let mut with_secret_ref = sample_test_keyless_spec();
        with_secret_ref.client_secret_ref = Some(SecretKeyRef {
            name: "unexpected-secret".to_string(),
            key: "client_secret".to_string(),
        });
        assert!(build_keyless_client_config(&with_secret_ref).is_err());

        let clean = sample_test_keyless_spec();
        assert!(build_forward_client_config(&clean, Some("unexpected-static-value")).is_err());

        for bad_path in [
            "",
            "   ",
            "relative/token",
            "/var/run/secrets/fwdi.ai",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/var/run/secrets/fwdi.ai/serviceaccount/../../kubernetes.io/serviceaccount/token",
            "/var/run/secrets/fwdi.ai/./token",
            "/etc/passwd",
        ] {
            let mut spec = sample_test_keyless_spec();
            spec.projected_token_path = bad_path.to_string();
            assert!(
                build_keyless_client_config(&spec).is_err(),
                "expected forbidden projectedTokenPath to fail: {bad_path:?}"
            );
        }
    }

    #[test]
    fn live_test_endpoint_guard_accepts_only_canonical_test_urls_and_rejects_prod() {
        assert_eq!(
            validate_live_test_endpoints("https://auth.test.fwdi.ai", "https://bff.test.fwdi.ai")
                .unwrap(),
            (
                "https://auth.test.fwdi.ai".to_string(),
                "https://bff.test.fwdi.ai".to_string()
            )
        );
        assert_eq!(
            validate_live_test_endpoints("https://auth.test.fwdi.ai/", "https://bff.test.fwdi.ai/")
                .unwrap(),
            (
                "https://auth.test.fwdi.ai".to_string(),
                "https://bff.test.fwdi.ai".to_string()
            )
        );

        for (bad_auth, bad_grid) in [
            ("https://auth.fwdi.ai", "https://bff.fwdi.ai"),
            ("https://auth.fwdi.ai", "https://bff.test.fwdi.ai"),
            ("https://auth.test.fwdi.ai", "https://bff.fwdi.ai"),
            ("https://auth.test.fwdi.ai", "https://eu.bff.fwdi.ai"),
            ("https://auth.test.fwdi.ai", "https://eu.bff.test.fwdi.ai"),
            ("http://auth.test.fwdi.ai", "https://bff.test.fwdi.ai"),
            ("https://auth.test.fwdi.ai", "http://bff.test.fwdi.ai"),
            ("https://auth.test.fwdi.ai:8443", "https://bff.test.fwdi.ai"),
            ("https://auth.test.fwdi.ai/v1", "https://bff.test.fwdi.ai"),
            (
                "https://auth.test.fwdi.ai.evil.example",
                "https://bff.test.fwdi.ai",
            ),
            ("", "https://bff.test.fwdi.ai"),
            ("https://auth.test.fwdi.ai", ""),
        ] {
            assert!(
                validate_live_test_endpoints(bad_auth, bad_grid).is_err(),
                "expected non-TEST URL pair ({bad_auth:?}, {bad_grid:?}) to fail closed"
            );
        }
    }

    #[test]
    fn keyless_token_exchange_payload_matches_rfc8693_shape_without_client_secret() {
        let mut spec = sample_test_keyless_spec();
        spec.grid_url = "https://bff.test.fwdi.ai/".to_string();

        let payload =
            build_keyless_token_exchange_payload(&spec, "synthetic-projected-sa-jwt").unwrap();
        assert_eq!(payload["grant_type"], OAUTH_TOKEN_EXCHANGE_GRANT);
        assert_eq!(payload["client_id"], "svc_01testoidc00000000000000");
        assert_eq!(payload["subject_token"], "synthetic-projected-sa-jwt");
        assert_eq!(payload["subject_token_type"], JWT_TOKEN_TYPE_URI);
        assert_eq!(payload["resource"], LIVE_TEST_GRID_URL);
        assert_eq!(payload["scope"], "deployments:read");
        assert!(payload.get("client_secret").is_none());

        // When scopes are omitted, the optional `scope` field is omitted cleanly.
        spec.scopes.clear();
        let payload_no_scope =
            build_keyless_token_exchange_payload(&spec, "synthetic-projected-sa-jwt").unwrap();
        assert!(payload_no_scope.get("scope").is_none());
        assert!(payload_no_scope.get("client_secret").is_none());

        // Empty subject token fails closed.
        assert!(build_keyless_token_exchange_payload(&spec, "   ").is_err());
    }
}
