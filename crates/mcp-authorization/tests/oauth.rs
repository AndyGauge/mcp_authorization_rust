//! Bearer-token validation, challenges and metadata.

#![cfg(feature = "oauth")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{header, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mcp_authorization::oauth::{
    Claims, MetadataService, OAuthConfig, OAuthLayer, RemoteJwks, StaticKeys,
};
use mcp_authorization::AuthContext;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::EncodePrivateKey;
use serde_json::{json, Value};
use tower::{service_fn, ServiceExt};

const ISSUER: &str = "https://auth.example.com";
const RESOURCE: &str = "https://mcp.example.com/mcp";
const METADATA: &str = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";

/// A deterministic test-only signing key (derived at runtime; no key material
/// is committed).
struct TestKey {
    kid: &'static str,
    encoding: EncodingKey,
    jwk: Value,
}

impl TestKey {
    fn new(kid: &'static str, seed: u8) -> Self {
        let secret = p256::SecretKey::from_slice(&[seed; 32]).unwrap();
        let der = secret.to_pkcs8_der().unwrap();
        let point = secret.public_key().to_sec1_point(false);
        let b64 = |b: &[u8]| base64url(b);
        Self {
            kid,
            encoding: EncodingKey::from_ec_der(der.as_bytes()),
            jwk: json!({
                "kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
                "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap()),
            }),
        }
    }

    fn sign(&self, claims: Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.into());
        jsonwebtoken::encode(&header, &claims, &self.encoding).unwrap()
    }
}

fn base64url(bytes: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

fn jwks(keys: &[&TestKey]) -> String {
    json!({ "keys": keys.iter().map(|k| k.jwk.clone()).collect::<Vec<_>>() }).to_string()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claims(scope: &str) -> Value {
    json!({ "iss": ISSUER, "aud": RESOURCE, "sub": "user-1", "exp": now() + 300, "scope": scope })
}

fn config(key: &TestKey) -> OAuthConfig {
    OAuthConfig::new(
        ISSUER,
        RESOURCE,
        StaticKeys::from_json(&jwks(&[key])).unwrap(),
    )
}

/// Send a request through the layer to an inner service that reports the
/// `AuthContext` it received.
async fn send(config: OAuthConfig, token: Option<&str>) -> (StatusCode, String, String) {
    let inner = service_fn(|request: Request<Full<Bytes>>| async move {
        let caps = match request.extensions().get::<AuthContext>() {
            Some(auth) => {
                let mut caps: Vec<_> = auth.capability_names().iter().cloned().collect();
                caps.sort();
                let sub = request
                    .extensions()
                    .get::<Claims>()
                    .and_then(|c| c.sub.clone());
                format!("{} sub={}", caps.join(","), sub.unwrap_or_default())
            }
            None => "anonymous".to_owned(),
        };
        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(caps))))
    });
    let mut request = Request::get("/mcp").body(Full::default()).unwrap();
    if let Some(token) = token {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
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
async fn valid_token_becomes_the_auth_context() {
    let key = TestKey::new("k1", 7);
    let (status, _, body) = send(config(&key), Some(&key.sign(claims("manage audit")))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "audit,manage sub=user-1");
}

#[tokio::test]
async fn missing_token_is_challenged_with_the_metadata_url() {
    let key = TestKey::new("k1", 7);
    let (status, challenge, _) = send(config(&key), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        challenge,
        format!("Bearer resource_metadata=\"{METADATA}\"")
    );
}

#[tokio::test]
async fn invalid_tokens_are_rejected() {
    let key = TestKey::new("k1", 7);
    let other = TestKey::new("k1", 9); // same kid, different key: forged
    let unknown = TestKey::new("k2", 7);
    let mut cases = vec![
        (
            "expired",
            key.sign(json!({ "iss": ISSUER, "aud": RESOURCE, "exp": now() - 3600 })),
        ),
        (
            "wrong audience",
            key.sign(
                json!({ "iss": ISSUER, "aud": "https://other.example.com", "exp": now() + 300 }),
            ),
        ),
        (
            "no audience",
            key.sign(json!({ "iss": ISSUER, "exp": now() + 300 })),
        ),
        (
            "wrong issuer",
            key.sign(
                json!({ "iss": "https://evil.example.com", "aud": RESOURCE, "exp": now() + 300 }),
            ),
        ),
        (
            "not yet valid",
            key.sign(
                json!({ "iss": ISSUER, "aud": RESOURCE, "exp": now() + 300, "nbf": now() + 3600 }),
            ),
        ),
        ("bad signature", other.sign(claims("manage"))),
        ("unknown key", unknown.sign(claims("manage"))),
        ("garbage", "not.a.jwt".to_owned()),
    ];
    let hs = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &claims("manage"),
        &EncodingKey::from_secret(b"secret").unwrap(),
    )
    .unwrap();
    cases.push(("symmetric algorithm", hs));

    for (case, token) in cases {
        let (status, challenge, _) = send(config(&key), Some(&token)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}");
        assert!(
            challenge.contains("error=\"invalid_token\""),
            "{case}: {challenge}"
        );
        assert!(challenge.contains(METADATA), "{case}");
    }
}

#[tokio::test]
async fn missing_required_scope_is_forbidden() {
    let key = TestKey::new("k1", 7);
    let config = config(&key).require_scopes(["mcp:tools"]);
    let (status, challenge, _) = send(config, Some(&key.sign(claims("manage")))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(challenge.contains("error=\"insufficient_scope\", scope=\"mcp:tools\""));
}

#[tokio::test]
async fn anonymous_requests_when_allowed() {
    let key = TestKey::new("k1", 7);
    let (status, _, body) = send(config(&key).allow_anonymous(true), None).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "anonymous"));
    // A token that is present but bad is still rejected.
    let (status, _, _) = send(config(&key).allow_anonymous(true), Some("bad")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn custom_capability_mapping() {
    let key = TestKey::new("k1", 7);
    let config = config(&key).capabilities_from(|claims| {
        claims.other["roles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str().map(|r| format!("role:{r}")))
            .collect()
    });
    let mut c = claims("");
    c["roles"] = json!(["admin"]);
    let (_, _, body) = send(config, Some(&key.sign(c))).await;
    assert_eq!(body, "role:admin sub=user-1");
}

#[tokio::test]
async fn metadata_document() {
    let key = TestKey::new("k1", 7);
    let config = config(&key).scopes_supported(["manage"]);
    assert_eq!(
        config.metadata_path(),
        "/.well-known/oauth-protected-resource/mcp"
    );
    let response = MetadataService::new(&config)
        .oneshot(Request::get("/").body(()).unwrap())
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let document: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        document,
        json!({
            "resource": RESOURCE,
            "authorization_servers": [ISSUER],
            "scopes_supported": ["manage"],
            "bearer_methods_supported": ["header"],
        })
    );
}

// --- RemoteJwks against a local JWKS endpoint --------------------------------

/// Serve `body()` as JSON on every request; count requests.
async fn jwks_server(body: Arc<Mutex<String>>, hits: Arc<AtomicUsize>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            hits.fetch_add(1, Ordering::SeqCst);
            let body = body.lock().unwrap().clone();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });
    format!("http://{address}/jwks")
}

#[tokio::test]
async fn remote_jwks_is_cached_and_refetched_on_rotation() {
    let old = TestKey::new("old", 7);
    let new = TestKey::new("new", 8);
    let body = Arc::new(Mutex::new(jwks(&[&old])));
    let hits = Arc::new(AtomicUsize::new(0));
    let url = jwks_server(body.clone(), hits.clone()).await;
    let keys = RemoteJwks::new(url).min_refresh_interval(std::time::Duration::ZERO);
    let layer_config = OAuthConfig::new(ISSUER, RESOURCE, keys);

    for _ in 0..3 {
        let (status, _, _) = send(layer_config.clone(), Some(&old.sign(claims("a")))).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "cached after the first fetch"
    );

    // The issuer rotates to a new key; a token naming it triggers a refetch.
    *body.lock().unwrap() = jwks(&[&old, &new]);
    let (status, _, _) = send(layer_config.clone(), Some(&new.sign(claims("a")))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unknown_key_ids_are_rate_limited() {
    let key = TestKey::new("k1", 7);
    let stranger = TestKey::new("made-up", 9);
    let hits = Arc::new(AtomicUsize::new(0));
    let url = jwks_server(Arc::new(Mutex::new(jwks(&[&key]))), hits.clone()).await;
    let config = OAuthConfig::new(ISSUER, RESOURCE, RemoteJwks::new(url));
    for _ in 0..5 {
        let (status, _, _) = send(config.clone(), Some(&stranger.sign(claims("a")))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // One initial fetch; refetches are limited to one per 30 s.
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
