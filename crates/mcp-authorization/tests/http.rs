//! Over rmcp's streamable HTTP transport, `DenyByDefault` finds an
//! `AuthContext` that tower/axum middleware inserted into the HTTP request.

#![cfg(feature = "http")]

use std::sync::Arc;

use http_body_util::{BodyExt, Full};
use mcp_authorization::{AuthContext, AuthSchema, AuthorizedServer};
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

/// POST `tools/list`, optionally with an `AuthContext` in the request's
/// extensions — exactly what an auth layer in front of the service does.
async fn list_tools(
    service: &StreamableHttpService<impl ServerHandler + Clone, LocalSessionManager>,
    auth: Option<AuthContext>,
) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} });
    let mut request = http::Request::post("/mcp")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-11-25")
        .body(Full::new(bytes::Bytes::from(body.to_string())))
        .unwrap();
    if let Some(auth) = auth {
        request.extensions_mut().insert(auth);
    }
    let response = service.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    assert!(status.is_success(), "{status}: {text}");
    serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("not JSON: {text}"))
}

fn names(response: &Value) -> Vec<String> {
    response["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("no tools in {response}"))
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn deny_by_default_reads_the_middleware_context() {
    let server = AuthorizedServer::new(Inner)
        .register::<In, Out>("gated", "Gated")
        .authorize("gated", "manage")
        .register::<In, Out>("open", "Open")
        .deny_by_default();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_sse_keep_alive(None),
    );

    assert_eq!(names(&list_tools(&service, None).await), ["open"]);
    assert_eq!(
        names(&list_tools(&service, Some(AuthContext::new(["manage"]))).await),
        ["gated", "open"]
    );
}

#[test]
fn clones_share_one_registry_and_cache() {
    let server = AuthorizedServer::new(Inner)
        .register::<In, Out>("open", "Open")
        .deny_by_default();
    let session = server.clone();
    assert!(std::ptr::eq(server.registry(), session.registry()));
}
