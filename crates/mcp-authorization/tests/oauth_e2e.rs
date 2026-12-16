//! The layer in front of rmcp's streamable HTTP transport: a token's scopes
//! shape what `AuthorizedServer` lists.

#![cfg(feature = "oauth")]

use std::sync::Arc;

use bytes::Bytes;
use http::{header, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mcp_authorization::oauth::{OAuthConfig, OAuthLayer, StaticKeys};
use mcp_authorization::{AuthSchema, AuthorizedServer};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::EncodePrivateKey;
use rmcp::{
    model::{ServerCapabilities, ServerConfig},
    transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    },
    ServerHandler,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tower::ServiceExt;

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct In {
    id: String,
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Out {
    id: String,
}

#[derive(Clone)]
struct Inner;

impl ServerHandler for Inner {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

fn b64(bytes: &[u8]) -> String {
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

#[tokio::test]
async fn token_scopes_shape_the_tool_list() {
    let secret = p256::SecretKey::from_slice(&[5; 32]).unwrap();
    let point = secret.public_key().to_sec1_point(false);
    let jwks = json!({ "keys": [{
        "kty": "EC", "crv": "P-256", "kid": "k", "alg": "ES256",
        "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap()),
    }]});
    let signing = EncodingKey::from_ec_der(secret.to_pkcs8_der().unwrap().as_bytes());
    let token = |scope: &str| {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("k".into());
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let claims = json!({
            "iss": "https://auth.example.com", "aud": "https://mcp.example.com/mcp",
            "exp": exp, "scope": scope,
        });
        jsonwebtoken::encode(&header, &claims, &signing).unwrap()
    };

    let server = AuthorizedServer::new(Inner)
        .register::<In, Out>("gated", "Gated")
        .authorize("gated", "manage")
        .register::<In, Out>("open", "Open")
        .deny_by_default();
    let mcp = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_sse_keep_alive(None),
    );
    let oauth = OAuthConfig::new(
        "https://auth.example.com",
        "https://mcp.example.com/mcp",
        StaticKeys::from_json(&jwks.to_string()).unwrap(),
    );
    let app = OAuthLayer::new(oauth).layer(mcp);

    let list = |bearer: Option<String>| {
        let app = app.clone();
        async move {
            let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} });
            let mut request = Request::post("/mcp")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", "2025-11-25");
            if let Some(token) = bearer {
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let request = request
                .body(Full::new(Bytes::from(body.to_string())))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice::<Value>(&bytes).ok())
        }
    };
    let names = |v: Option<Value>| -> Vec<String> {
        v.unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    };

    let (status, _) = list(None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = list(Some(token("read"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(names(body), ["open"]);

    let (_, body) = list(Some(token("read manage"))).await;
    assert_eq!(names(body), ["gated", "open"]);
}
