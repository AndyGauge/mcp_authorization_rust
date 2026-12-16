//! Call-time enforcement: arguments and structured output are projected onto
//! the caller's shaped schema.

use std::sync::{Arc, Mutex};

use mcp_authorization::{AuthContext, AuthSchema, AuthorizedServer, NoAuth};
use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ClientConfig, InitializeResult,
        JsonObject, ProtocolVersion, ServerCapabilities, ServerConfig,
    },
    service::{serve_directly, RequestContext, RunningService},
    ClientHandler, ErrorData, RoleClient, RoleServer, ServerHandler,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Filter {
    field: String,
    #[requires("admin")]
    include_deleted: Option<bool>,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct SearchInput {
    id: String,
    #[requires("admin")]
    secret: Option<String>,
    #[serde(default)]
    filters: Vec<Filter>,
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct SearchOutput {
    id: String,
    #[requires("admin")]
    audit: Option<String>,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[serde(tag = "action")]
#[allow(dead_code)]
enum RouteInput {
    Advance {
        id: String,
    },
    #[requires("admin")]
    Reroute {
        id: String,
        stage: String,
    },
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[serde(tag = "type")]
#[allow(dead_code)]
enum RouteOutput {
    Ok {
        id: String,
    },
    #[requires("admin")]
    Rerouted {
        id: String,
        trail: Vec<String>,
    },
}

/// Records the arguments it receives; returns fixed results that include
/// fields and variants unprivileged callers must not see.
#[derive(Clone, Default)]
struct Inner {
    received: Arc<Mutex<Vec<Option<JsonObject>>>>,
}

impl ServerHandler for Inner {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        self.received
            .lock()
            .unwrap()
            .push(request.arguments.clone());
        let value = match request.name.as_ref() {
            "search" => json!({ "id": "1", "audit": "secret-trail" }),
            _ => json!({ "type": "Rerouted", "id": "1", "trail": ["secret-trail"] }),
        };
        Ok(CallToolResult::structured(value).into())
    }
}

struct Client;
impl ClientHandler for Client {
    fn get_info(&self) -> ClientConfig {
        let mut info = ClientConfig::default();
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info
    }
}

fn builder(inner: Inner) -> AuthorizedServer<Inner, NoAuth> {
    AuthorizedServer::new(inner)
        .register::<SearchInput, SearchOutput>("search", "Search")
        .register::<RouteInput, RouteOutput>("route", "Route")
}

fn connect(
    server: AuthorizedServer<Inner, NoAuth>,
    caps: &'static [&'static str],
) -> RunningService<RoleClient, Client> {
    let server = server
        .with_auth(move |_: &RequestContext<RoleServer>| AuthContext::new(caps.iter().copied()));
    let (server_io, client_io) = tokio::io::duplex(16 * 1024);
    let server =
        serve_directly::<RoleServer, _, _, _, _>(server, server_io, Some(Client.get_info()));
    tokio::spawn(async move {
        let _ = server.waiting().await;
    });
    let mut peer = InitializeResult::default();
    peer.protocol_version = ProtocolVersion::V_2026_07_28;
    serve_directly::<RoleClient, _, _, _, _>(Client, client_io, Some(peer.into()))
}

async fn call(
    client: &RunningService<RoleClient, Client>,
    tool: &str,
    args: Value,
) -> CallToolResult {
    let Value::Object(args) = args else { panic!() };
    client
        .call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(args))
        .await
        .expect("enforcement answers in-band")
}

fn text(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect()
}

#[tokio::test]
async fn gated_and_unknown_keys_are_rejected_before_the_handler() {
    let inner = Inner::default();
    let client = connect(builder(inner.clone()), &[]);

    let gated = call(&client, "search", json!({ "id": "1", "secret": "x" })).await;
    assert_eq!(gated.is_error, Some(true));
    let message = text(&gated);
    assert!(
        message.starts_with("search: Unknown parameters: secret."),
        "{message}"
    );
    assert!(message.contains("Nothing was executed"));
    assert!(
        message.contains("Accepted parameters: filters, id."),
        "{message}"
    );

    let unknown = call(&client, "search", json!({ "id": "1", "limit": 100 })).await;
    assert!(text(&unknown).contains("Unknown parameters: limit."));

    let nested = call(
        &client,
        "search",
        json!({ "id": "1", "filters": [{ "field": "a", "include_deleted": true }] }),
    )
    .await;
    assert!(text(&nested).contains("Unknown parameters: filters[0].include_deleted."));

    assert!(
        inner.received.lock().unwrap().is_empty(),
        "handler must not run"
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn privileged_caller_passes_gated_keys_through() {
    let inner = Inner::default();
    let client = connect(builder(inner.clone()), &["admin"]);
    let args =
        json!({ "id": "1", "secret": "x", "filters": [{ "field": "a", "include_deleted": true }] });
    let result = call(&client, "search", args.clone()).await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));
    assert_eq!(inner.received.lock().unwrap()[0], args.as_object().cloned());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn strip_mode_removes_keys_silently() {
    let inner = Inner::default();
    let client = connect(builder(inner.clone()).reject_unknown_input_keys(false), &[]);
    let result = call(
        &client,
        "search",
        json!({ "id": "1", "secret": "x", "limit": 3, "filters": [{ "field": "a", "include_deleted": true }] }),
    )
    .await;
    assert_ne!(result.is_error, Some(true));
    assert_eq!(
        inner.received.lock().unwrap()[0],
        json!({ "id": "1", "filters": [{ "field": "a" }] })
            .as_object()
            .cloned()
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn missing_required_parameter() {
    let inner = Inner::default();
    let client = connect(builder(inner.clone()), &[]);
    let result = call(&client, "search", json!({})).await;
    assert!(text(&result).starts_with("search: Missing required parameter: id."));
    assert!(inner.received.lock().unwrap().is_empty());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn gated_input_variant_is_rejected() {
    let inner = Inner::default();
    let client = connect(builder(inner.clone()), &[]);
    let result = call(
        &client,
        "route",
        json!({ "action": "Reroute", "id": "1", "stage": "s" }),
    )
    .await;
    assert!(
        text(&result).contains("not in a form this tool accepts"),
        "{}",
        text(&result)
    );
    assert!(inner.received.lock().unwrap().is_empty());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn output_fields_are_projected_for_the_caller() {
    let client = connect(builder(Inner::default()), &[]);
    let result = call(&client, "search", json!({ "id": "1" })).await;
    assert_eq!(result.structured_content, Some(json!({ "id": "1" })));
    assert!(
        !text(&result).contains("secret-trail"),
        "text content mirrors the projection"
    );
    client.cancel().await.unwrap();

    let client = connect(builder(Inner::default()), &["admin"]);
    let result = call(&client, "search", json!({ "id": "1" })).await;
    assert_eq!(
        result.structured_content,
        Some(json!({ "id": "1", "audit": "secret-trail" }))
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn gated_output_variant_is_withheld() {
    let client = connect(builder(Inner::default()), &[]);
    let result = call(&client, "route", json!({ "action": "Advance", "id": "1" })).await;
    assert_eq!(result.is_error, Some(true));
    assert!(text(&result).contains("withheld"));
    assert!(!text(&result).contains("secret-trail"));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn output_projection_can_be_disabled() {
    let client = connect(builder(Inner::default()).project_output(false), &[]);
    let result = call(&client, "search", json!({ "id": "1" })).await;
    assert_eq!(
        result.structured_content,
        Some(json!({ "id": "1", "audit": "secret-trail" }))
    );
    client.cancel().await.unwrap();
}
