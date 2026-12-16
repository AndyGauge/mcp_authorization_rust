//! `OAuthConfig::with_verifier`: opaque tokens validated by the application.

#![cfg(feature = "oauth-verify")]

use std::convert::Infallible;

use bytes::Bytes;
use http::{header, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use mcp_authorization::oauth::{
    BoxFuture, OAuthConfig, OAuthLayer, TokenError, TokenVerifier, Verified,
};
use mcp_authorization::AuthContext;
use tower::{service_fn, ServiceExt};

/// Who is calling, as the application knows it.
#[derive(Clone, Debug, PartialEq)]
struct UserId(u32);

/// Opaque tokens looked up in "the database".
struct Lookup;

impl TokenVerifier for Lookup {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Verified, TokenError>> {
        Box::pin(async move {
            match token {
                "tok-alice" => Ok(Verified::new(["read_own", "write_own"])
                    .with_scopes(["mcp"])
                    .with_extension(UserId(1))),
                "tok-no-scope" => Ok(Verified::new(["read_own"]).with_extension(UserId(2))),
                // A verifier must not be able to forge the AuthContext.
                "tok-smuggle" => Ok(Verified::new(["read_own"])
                    .with_scopes(["mcp"])
                    .with_extension(AuthContext::new(["admin"]))),
                "tok-db-down" => Err(TokenError::Unavailable("database locked".into())),
                _ => Err(TokenError::invalid_because("unknown or expired token")),
            }
        })
    }
}

fn config() -> OAuthConfig {
    OAuthConfig::with_verifier("https://pray.test", "https://pray.test/mcp", Lookup)
}

async fn send(config: OAuthConfig, auth: Option<&str>) -> (StatusCode, String, String) {
    let inner = service_fn(|request: Request<Full<Bytes>>| async move {
        let caps = request.extensions().get::<AuthContext>().map(|a| {
            let mut caps: Vec<_> = a.capability_names().iter().cloned().collect();
            caps.sort();
            caps.join(",")
        });
        let user = request.extensions().get::<UserId>().map(|u| u.0);
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
            "{caps:?} {user:?}"
        )))))
    });
    let mut request = Request::post("/mcp").body(Full::default()).unwrap();
    if let Some(auth) = auth {
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, auth.parse().unwrap());
    }
    let response = OAuthLayer::new(config)
        .layer(inner)
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let challenge = response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, challenge, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn verified_token_sets_capabilities_and_extensions() {
    let (status, _, body) = send(config(), Some("Bearer tok-alice")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"Some("read_own,write_own") Some(1)"#);
    // The scheme is case-insensitive.
    let (status, _, _) = send(config(), Some("bearer tok-alice")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn unknown_token_is_invalid() {
    let (status, challenge, _) = send(config(), Some("Bearer nope")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        challenge,
        "Bearer resource_metadata=\"https://pray.test/.well-known/oauth-protected-resource/mcp\", \
         error=\"invalid_token\", error_description=\"unknown or expired token\""
    );
}

#[tokio::test]
async fn unavailable_backend_is_a_503() {
    let (status, challenge, _) = send(config(), Some("Bearer tok-db-down")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(challenge.is_empty());
}

#[tokio::test]
async fn anonymous_and_required_scopes() {
    let (status, _, body) = send(config().allow_anonymous(true), None).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "None None"));

    let (status, challenge, _) = send(
        config().require_scopes(["mcp"]),
        Some("Bearer tok-no-scope"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(challenge.contains("insufficient_scope"));
}

#[tokio::test]
async fn verifier_cannot_forge_the_auth_context() {
    let (_, _, body) = send(config(), Some("Bearer tok-smuggle")).await;
    assert_eq!(body, r#"Some("read_own") None"#);
}

#[test]
fn challenge_helpers() {
    let config = config().metadata_url("https://pray.test/.well-known/oauth-protected-resource");
    assert_eq!(
        config.resource_metadata_url(),
        "https://pray.test/.well-known/oauth-protected-resource"
    );
    assert_eq!(
        config.www_authenticate(),
        "Bearer resource_metadata=\"https://pray.test/.well-known/oauth-protected-resource\""
    );
}
