//! Tool groups: facades in `tools/list`, dispatch through the normal call path.

use std::sync::{Arc, Mutex};

use mcp_authorization::{AuthContext, AuthSchema, AuthorizedServer, GroupSchemas, NoAuth};
use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ClientConfig, InitializeResult,
        JsonObject, ProtocolVersion, ServerCapabilities, ServerConfig, Tool,
    },
    service::{serve_directly, RequestContext, RunningService},
    ClientHandler, ErrorData, RoleClient, RoleServer, ServerHandler,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct ListInput {
    query: String,
    #[requires("admin")]
    include_deleted: Option<bool>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Out {
    ok: bool,
}

/// The (tool name, arguments) of each call the handler received.
type Calls = Arc<Mutex<Vec<(String, Option<JsonObject>)>>>;

#[derive(Clone, Default)]
struct Inner {
    received: Calls,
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
            .push((request.name.to_string(), request.arguments.clone()));
        Ok(CallToolResult::structured(json!({ "ok": true })).into())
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
        .register::<ListInput, Out>("list_orders", "List orders.\nLonger details.")
        .register::<ListInput, Out>("refund_order", "Refund an order.")
        .authorize("refund_order", "billing")
        .register::<ListInput, Out>("list_invoices", "List invoices.")
        .authorize("list_invoices", "billing")
        .register::<ListInput, Out>("ping", "Ungrouped.")
        .group("list_orders", "orders")
        .group("refund_order", "orders")
        .group("list_invoices", "billing")
        .group_summary("orders", "Create, inspect and refund orders.")
}

fn connect(
    server: AuthorizedServer<Inner, NoAuth>,
    caps: &'static [&'static str],
) -> RunningService<RoleClient, Client> {
    let server = server
        .with_auth(move |_: &RequestContext<RoleServer>| AuthContext::new(caps.iter().copied()));
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server =
        serve_directly::<RoleServer, _, _, _, _>(server, server_io, Some(Client.get_info()));
    tokio::spawn(async move {
        let _ = server.waiting().await;
    });
    let mut peer = InitializeResult::default();
    peer.protocol_version = ProtocolVersion::V_2026_07_28;
    serve_directly::<RoleClient, _, _, _, _>(Client, client_io, Some(peer.into()))
}

async fn tools(client: &RunningService<RoleClient, Client>) -> Vec<Tool> {
    client.list_tools(None).await.unwrap().tools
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
        .unwrap()
}

fn text(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect()
}

fn names(tools: &[Tool]) -> Vec<&str> {
    tools.iter().map(|t| t.name.as_ref()).collect()
}

#[tokio::test]
async fn facades_list_only_the_callers_tools() {
    let client = connect(builder(Inner::default()), &[]);
    let listed = tools(&client).await;
    // `billing` has no tool this caller may use: no facade at all.
    assert_eq!(names(&listed), ["orders_tools", "ping"]);
    let facade = &listed[0];
    let description = facade.description.as_deref().unwrap();
    assert!(description.starts_with("Create, inspect and refund orders."));
    assert!(description.contains("- `list_orders`: List orders."));
    assert!(!description.contains("Longer details"));
    assert!(!description.contains("refund_order"), "{description}");
    assert_eq!(
        facade.input_schema["properties"]["tool_name"]["enum"],
        json!(["list_orders"])
    );
    let schemas = &facade.input_schema["x-tool-input-schemas"];
    assert!(schemas["list_orders"]["properties"].get("query").is_some());
    assert!(
        schemas["list_orders"]["properties"]
            .get("include_deleted")
            .is_none(),
        "inner schemas are shaped for the caller"
    );
    client.cancel().await.unwrap();

    let client = connect(builder(Inner::default()), &["billing"]);
    let listed = tools(&client).await;
    assert_eq!(names(&listed), ["orders_tools", "billing_tools", "ping"]);
    assert_eq!(
        listed[0].input_schema["properties"]["tool_name"]["enum"],
        json!(["list_orders", "refund_order"])
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn lazy_schemas() {
    let client = connect(
        builder(Inner::default()).group_schemas(GroupSchemas::Lazy),
        &[],
    );
    assert!(tools(&client).await[0]
        .input_schema
        .get("x-tool-input-schemas")
        .is_none());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn dispatch_goes_through_the_normal_call_path() {
    let inner = Inner::default();
    let client = connect(builder(inner.clone()), &[]);

    let ok = call(
        &client,
        "orders_tools",
        json!({ "tool_name": "list_orders", "arguments": { "query": "q" } }),
    )
    .await;
    assert_ne!(ok.is_error, Some(true), "{}", text(&ok));

    // JSON-encoded arguments, and a JSON-encoded array parameter, are decoded.
    let coerced = call(
        &client,
        "orders_tools",
        json!({ "tool_name": "list_orders", "arguments": "{\"query\": \"q\", \"tags\": \"[\\\"a\\\"]\"}" }),
    )
    .await;
    assert_ne!(coerced.is_error, Some(true), "{}", text(&coerced));

    // Enforcement applies to the inner tool's schema, as for a direct call.
    let gated = call(
        &client,
        "orders_tools",
        json!({ "tool_name": "list_orders", "arguments": { "query": "q", "include_deleted": true } }),
    )
    .await;
    assert!(
        text(&gated).starts_with("list_orders: Unknown parameters: include_deleted."),
        "{}",
        text(&gated)
    );

    let received = inner.received.lock().unwrap().clone();
    assert_eq!(
        received,
        [
            (
                "list_orders".to_owned(),
                json!({ "query": "q" }).as_object().cloned()
            ),
            (
                "list_orders".to_owned(),
                json!({ "query": "q", "tags": ["a"] }).as_object().cloned()
            ),
        ]
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn dispatch_never_widens_access() {
    let inner = Inner::default();
    let client = connect(builder(inner.clone()), &[]);

    // Gated for this caller.
    let hidden = call(
        &client,
        "orders_tools",
        json!({ "tool_name": "refund_order", "arguments": { "query": "q" } }),
    )
    .await;
    assert_eq!(hidden.is_error, Some(true));
    assert!(text(&hidden).contains("`refund_order` is not a tool in this group"));
    assert!(text(&hidden).contains("Tools in this group: list_orders."));

    // In another group.
    let elsewhere = call(
        &client,
        "orders_tools",
        json!({ "tool_name": "ping", "arguments": { "query": "q" } }),
    )
    .await;
    assert!(text(&elsewhere).contains("`ping` is not a tool in this group"));

    // The facade of a group with no visible tools does not exist.
    let err = client
        .call_tool(CallToolRequestParams::new("billing_tools"))
        .await
        .expect_err("indistinguishable from an unknown tool");
    assert!(err.to_string().contains("tool not found"), "{err}");

    let missing = call(&client, "orders_tools", json!({ "arguments": {} })).await;
    assert!(text(&missing).contains("`tool_name` is required"));

    let stray = call(
        &client,
        "orders_tools",
        json!({ "tool_name": "list_orders", "query": "q" }),
    )
    .await;
    assert!(text(&stray).contains("inside `arguments`"));

    assert!(
        inner.received.lock().unwrap().is_empty(),
        "handler must not run"
    );
    client.cancel().await.unwrap();
}

#[test]
#[should_panic(expected = "group(\"nope\")")]
fn unknown_tool_in_group_panics() {
    let _ = builder(Inner::default())
        .group("nope", "orders")
        .deny_by_default();
}

#[test]
#[should_panic(expected = "also a registered tool")]
fn facade_name_collision_panics() {
    let _ = builder(Inner::default())
        .register::<ListInput, Out>("orders_tools", "Collides")
        .deny_by_default();
}

#[test]
fn presented_lists_are_cached() {
    let server = builder(Inner::default()).deny_by_default();
    let auth = AuthContext::new(["billing"]);
    assert!(Arc::ptr_eq(
        &server.registry().presented(&auth),
        &server.registry().presented(&auth)
    ));
}
