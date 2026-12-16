//! End-to-end checks of `AuthorizedServer` over an in-process rmcp
//! client/server pair, on both the legacy and the 2026-07-28 lifecycle.

use mcp_authorization::{
    AsyncAuthFn, AuthContext, AuthProvider, AuthSchema, AuthorizedServer, BoxAuthProvider,
};
use rmcp::{
    model::{
        CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, ClientConfig,
        InitializeResult, ProtocolVersion, ServerCapabilities, ServerConfig,
    },
    service::{serve_directly, RequestContext, RunningService},
    ClientHandler, ErrorData, RoleClient, RoleServer, ServerHandler,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Input {
    id: String,
    #[requires("admin")]
    secret: Option<String>,
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[serde(tag = "type")]
#[allow(dead_code)]
enum Output {
    Ok {
        id: String,
    },
    #[requires("admin")]
    AdminOk {
        id: String,
        detail: String,
    },
}

struct Inner;

struct Manage;
impl mcp_authorization::Capability for Manage {
    const NAME: &'static str = "manage";
}

impl ServerHandler for Inner {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn call_tool(
        &self,
        _request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        Ok(CallToolResult::structured(serde_json::json!({"type": "Ok", "id": "1"})).into())
    }
}

struct Client(ProtocolVersion);

impl ClientHandler for Client {
    fn get_info(&self) -> ClientConfig {
        let mut info = ClientConfig::default();
        info.protocol_version = self.0.clone();
        info
    }
}

fn connect(
    caps: &'static [&'static str],
    version: ProtocolVersion,
) -> RunningService<RoleClient, Client> {
    connect_with(
        move |_: &RequestContext<RoleServer>| AuthContext::new(caps.iter().copied()),
        version,
    )
}

fn connect_with(
    provider: impl AuthProvider + 'static,
    version: ProtocolVersion,
) -> RunningService<RoleClient, Client> {
    // `authorize` before `register` on purpose: order must not matter.
    let server = AuthorizedServer::new(Inner)
        .authorize("gated", Manage)
        .register::<Input, Output>("gated", "Needs manage")
        .register::<Input, Output>("open", "Anyone")
        .with_auth(provider);

    let (server_io, client_io) = tokio::io::duplex(16 * 1024);
    let client = Client(version.clone());
    let server =
        serve_directly::<RoleServer, _, _, _, _>(server, server_io, Some(client.get_info()));
    tokio::spawn(async move {
        let _ = server.waiting().await;
    });
    let mut peer = InitializeResult::default();
    peer.protocol_version = version;
    serve_directly::<RoleClient, _, _, _, _>(client, client_io, Some(peer.into()))
}

fn names(tools: &[rmcp::model::Tool]) -> Vec<&str> {
    tools.iter().map(|t| t.name.as_ref()).collect()
}

#[tokio::test]
async fn hides_gated_tool_and_rejects_its_call() {
    for version in [ProtocolVersion::V_2025_11_25, ProtocolVersion::V_2026_07_28] {
        let client = connect(&[], version);
        let tools = client.list_tools(None).await.expect("tools/list");
        assert_eq!(names(&tools.tools), ["open"]);

        let err = client
            .call_tool(CallToolRequestParams::new("gated"))
            .await
            .expect_err("gated call must be rejected");
        assert!(err.to_string().contains("tool not found"), "{err}");

        client
            .call_tool(
                CallToolRequestParams::new("open").with_arguments(
                    serde_json::json!({ "id": "1" })
                        .as_object()
                        .unwrap()
                        .clone(),
                ),
            )
            .await
            .expect("ungated call is delegated to inner");
        client.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn shapes_schemas_per_caller() {
    let client = connect(&["manage"], ProtocolVersion::V_2026_07_28);
    let tools = client.list_tools(None).await.unwrap().tools;
    assert_eq!(names(&tools), ["gated", "open"]);
    let props = tools[0].input_schema["properties"].as_object().unwrap();
    assert!(props.contains_key("id"));
    assert!(!props.contains_key("secret"));
    let output = serde_json::to_string(tools[0].output_schema.as_ref().unwrap()).unwrap();
    assert!(!output.contains("AdminOk"));
    client.cancel().await.unwrap();

    let client = connect(&["manage", "admin"], ProtocolVersion::V_2026_07_28);
    let tools = client.list_tools(None).await.unwrap().tools;
    assert!(tools[0].input_schema["properties"]
        .as_object()
        .unwrap()
        .contains_key("secret"));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn shaped_tool_list_is_never_publicly_cacheable() {
    let client = connect(&["manage"], ProtocolVersion::V_2026_07_28);
    let tools = client.list_tools(None).await.unwrap();
    assert_eq!(tools.cache_scope, Some(CacheScope::Private));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn async_provider_is_awaited() {
    let provider = AsyncAuthFn(|_: &RequestContext<RoleServer>| async {
        // Stands in for a database lookup or token introspection.
        tokio::task::yield_now().await;
        AuthContext::new(["manage"])
    });
    let client = connect_with(provider, ProtocolVersion::V_2026_07_28);
    let tools = client.list_tools(None).await.unwrap().tools;
    assert_eq!(names(&tools), ["gated", "open"]);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn boxed_provider_chosen_at_runtime() {
    for (privileged, expected) in [(true, vec!["gated", "open"]), (false, vec!["open"])] {
        let provider = if privileged {
            BoxAuthProvider::new(|_: &RequestContext<RoleServer>| AuthContext::new(["manage"]))
        } else {
            BoxAuthProvider::new(mcp_authorization::DenyByDefault)
        };
        let client = connect_with(provider, ProtocolVersion::V_2026_07_28);
        let tools = client.list_tools(None).await.unwrap().tools;
        assert_eq!(names(&tools), expected);
        client.cancel().await.unwrap();
    }
}

#[test]
#[should_panic(expected = "authorize(\"gatd\")")]
fn unknown_tool_in_authorize_panics_before_serving() {
    let _ = AuthorizedServer::new(Inner)
        .register::<Input, Output>("gated", "Needs manage")
        .authorize("gatd", "manage")
        .deny_by_default();
}
