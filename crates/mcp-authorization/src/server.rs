use std::borrow::Cow;
use std::future::Future;
use std::sync::Arc;

use rmcp::{
    handler::server::ServerHandler,
    model::*,
    service::{
        MaybeSendFuture, NotificationContext, RequestContext, RoleServer, SubscriptionContext,
    },
    ErrorData as McpError,
};
use schemars::JsonSchema;
use serde_json::Value;

use crate::cache::ToolListCache;
use crate::capability::IntoCapability;
use crate::enforce;
use crate::groups::GroupSchemas;
use crate::metadata::AuthSchemaMetadata;
use crate::provider::{AuthProvider, DenyByDefault};
use crate::registry::{AuthToolDef, AuthToolRegistry};
use crate::shape::JsonObject;

/// Typestate marker: no auth source has been chosen yet.
///
/// An `AuthorizedServer<S, NoAuth>` is a *builder* — it deliberately does **not**
/// implement [`ServerHandler`], so it cannot be served over any transport. You
/// must first choose how requests get an [`AuthContext`](crate::AuthContext):
/// [`with_auth`](AuthorizedServer::with_auth) (required for network transports)
/// or [`deny_by_default`](AuthorizedServer::deny_by_default) (ergonomic for
/// stdio/dev).
pub struct NoAuth;

/// Typestate marker: an auth source `P` is wired in. Only in this state does
/// [`AuthorizedServer`] implement [`ServerHandler`].
///
/// The provider is shared (`Arc`), so a servable server is cheap to clone.
pub struct Authorized<P: AuthProvider>(pub(crate) Arc<P>);

/// A `ServerHandler` wrapper that adds authorization-based schema shaping.
///
/// Wraps any inner `ServerHandler` and intercepts `list_tools` / `call_tool` to
/// filter tools and shape schemas based on the request's
/// [`AuthContext`](crate::AuthContext).
///
/// # Compile-time guarantee
///
/// In the spirit of [`Proof<C>`](crate::Proof) — which makes skipping a
/// capability check *uncompilable* — forgetting to wire authentication is a
/// **build error**, not a runtime panic. `ServerHandler` is implemented only for
/// `AuthorizedServer<S, Authorized<P>>`, so a server with no auth source chosen
/// cannot be served:
///
/// ```compile_fail
/// use mcp_authorization::AuthorizedServer;
/// use rmcp::handler::server::ServerHandler;
/// use rmcp::model::{ServerConfig, ServerCapabilities, Implementation};
///
/// struct Inner;
/// impl ServerHandler for Inner {
///     fn get_info(&self) -> ServerConfig {
///         ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
///             .with_server_info(Implementation::new("inner", "0.0.0"))
///     }
/// }
/// fn requires_handler<T: ServerHandler>(_: T) {}
///
/// // No auth source chosen → not a ServerHandler → does not compile.
/// requires_handler(AuthorizedServer::new(Inner));
/// ```
///
/// Choosing an auth source makes it servable:
///
/// ```
/// use mcp_authorization::AuthorizedServer;
/// use rmcp::handler::server::ServerHandler;
/// use rmcp::model::{ServerConfig, ServerCapabilities, Implementation};
///
/// struct Inner;
/// impl ServerHandler for Inner {
///     fn get_info(&self) -> ServerConfig {
///         ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
///             .with_server_info(Implementation::new("inner", "0.0.0"))
///     }
/// }
/// fn requires_handler<T: ServerHandler>(_: T) {}
///
/// // deny_by_default() (or with_auth(..)) yields a real ServerHandler.
/// requires_handler(AuthorizedServer::new(Inner).deny_by_default());
/// ```
pub struct AuthorizedServer<S: ServerHandler, A = NoAuth> {
    inner: S,
    /// Shared, so that clones of a servable server (e.g. one per HTTP session)
    /// share one registry and one tool-list cache. Unique while building.
    registry: Arc<AuthToolRegistry>,
    /// `authorize` calls, applied (and checked) when the auth source is chosen,
    /// so they work in any order relative to `register`.
    pending_authorizations: Vec<(String, Cow<'static, str>)>,
    /// `group` calls, applied (and checked) with the authorizations.
    pending_groups: Vec<(String, String)>,
    enforcement: Enforcement,
    auth: A,
}

/// How strictly calls are checked against the caller's shaped schema.
#[derive(Debug, Clone, Copy)]
struct Enforcement {
    reject_unknown_input_keys: bool,
    project_output: bool,
}

impl Default for Enforcement {
    fn default() -> Self {
        Self {
            reject_unknown_input_keys: true,
            project_output: true,
        }
    }
}

impl<S: ServerHandler> AuthorizedServer<S, NoAuth> {
    /// Start building an authorized server. No auth source is chosen yet, so the
    /// result is not yet a [`ServerHandler`] — call
    /// [`with_auth`](Self::with_auth) or [`deny_by_default`](Self::deny_by_default).
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            registry: Arc::new(AuthToolRegistry::new()),
            pending_authorizations: Vec::new(),
            pending_groups: Vec::new(),
            enforcement: Enforcement::default(),
            auth: NoAuth,
        }
    }

    /// Whether a `tools/call` carrying a key outside the caller's input schema
    /// — undeclared, or gated behind a capability the caller lacks — is
    /// **rejected** (the default) or has those keys silently **stripped**.
    ///
    /// Either way the handler never sees them. Rejecting is the default because
    /// stripping makes an invented filter indistinguishable from no filter: the
    /// call "succeeds" on unfiltered data. A rejection is returned in-band
    /// (`isError: true`) with a message written for the model.
    pub fn reject_unknown_input_keys(mut self, reject: bool) -> Self {
        self.enforcement.reject_unknown_input_keys = reject;
        self
    }

    /// Where shaped tool lists are cached, keyed by the caller's capability
    /// decisions (see [`cache`](crate::cache)). Defaults to a
    /// [`MemoryToolListCache`](crate::MemoryToolListCache);
    /// [`NoToolListCache`](crate::NoToolListCache) disables caching.
    pub fn tool_list_cache(mut self, cache: impl ToolListCache + 'static) -> Self {
        self.registry_mut().set_cache(cache);
        self
    }

    /// Whether a tool's `structuredContent` is projected onto the caller's
    /// output schema (the default): fields the caller may not see are removed,
    /// and a result in a form the caller may not see (e.g. a gated variant) is
    /// withheld and replaced by an error.
    pub fn project_output(mut self, project: bool) -> Self {
        self.enforcement.project_output = project;
        self
    }

    /// Register a tool with typed input/output for schema generation and
    /// authorization metadata.
    pub fn register<I, O>(mut self, name: impl Into<String>, description: impl Into<String>) -> Self
    where
        I: JsonSchema + AuthSchemaMetadata + serde::de::DeserializeOwned + 'static,
        O: JsonSchema + AuthSchemaMetadata + serde::Serialize + 'static,
    {
        self.registry_mut()
            .register_typed::<I, O>(name, description);
        self
    }

    /// Register a prebuilt [`AuthToolDef`] — e.g. a tool generated at runtime
    /// whose schema and gates come from configuration rather than Rust types.
    pub fn register_def(mut self, def: AuthToolDef) -> Self {
        self.registry_mut().register(def);
        self
    }

    /// Set tool-level authorization for a named tool. The tool is hidden from
    /// `list_tools` — and its calls rejected — if the request's `AuthContext`
    /// lacks this capability.
    ///
    /// `capability` is a [`Capability`](crate::Capability) type — preferred: a
    /// typo is a compile error — or its wire name as a string.
    ///
    /// May be called before or after the tool's `register`. The name is checked
    /// when the auth source is chosen: an unknown name **panics** there, since
    /// silently ignoring a typo would leave the intended tool ungated.
    ///
    /// ```should_panic
    /// # use mcp_authorization::AuthorizedServer;
    /// # use rmcp::{handler::server::ServerHandler, model::ServerConfig};
    /// # struct Inner;
    /// # impl ServerHandler for Inner { fn get_info(&self) -> ServerConfig { ServerConfig::default() } }
    /// AuthorizedServer::new(Inner)
    ///     .authorize("advnce_step", "manage_workflows") // typo: no such tool
    ///     .deny_by_default(); // panics
    /// ```
    pub fn authorize(
        mut self,
        tool_name: impl Into<String>,
        capability: impl IntoCapability,
    ) -> Self {
        self.pending_authorizations
            .push((tool_name.into(), capability.into_capability()));
        self
    }

    /// Present `tool` inside `group`'s facade tool, `<group>_tools`, instead
    /// of listing it directly (see [`groups`](crate::groups)). Like
    /// [`authorize`](Self::authorize), order relative to `register` does not
    /// matter and an unknown tool name panics when the auth source is chosen;
    /// so does a facade name that is also a registered tool's.
    pub fn group(mut self, tool_name: impl Into<String>, group: impl Into<String>) -> Self {
        self.pending_groups.push((tool_name.into(), group.into()));
        self
    }

    /// The summary at the top of `group`'s facade description.
    pub fn group_summary(mut self, group: impl Into<String>, summary: impl Into<String>) -> Self {
        self.registry_mut().set_group_summary(group, summary);
        self
    }

    /// How facades advertise their tools' input schemas (default:
    /// [`GroupSchemas::VendorExtension`]).
    pub fn group_schemas(mut self, schemas: GroupSchemas) -> Self {
        self.registry_mut().set_group_schemas(schemas);
        self
    }

    /// Choose an explicit auth source. **Required before serving any network
    /// transport.** Transitions the server into the servable
    /// [`Authorized`] state.
    ///
    /// `provider` is anything implementing [`AuthProvider`], including a closure
    /// `Fn(&RequestContext<RoleServer>) -> AuthContext`.
    ///
    /// # Panics
    ///
    /// If an [`authorize`](Self::authorize) call names a tool that was never
    /// registered.
    pub fn with_auth<P: AuthProvider>(mut self, provider: P) -> AuthorizedServer<S, Authorized<P>> {
        for (tool, capability) in std::mem::take(&mut self.pending_authorizations) {
            if let Err(err) = self.registry_mut().set_authorization(&tool, capability) {
                panic!("{err}");
            }
        }
        for (tool, group) in std::mem::take(&mut self.pending_groups) {
            if let Err(err) = self.registry_mut().set_group(&tool, group) {
                panic!("group({:?}): {err}", err.tool);
            }
        }
        if let Err(err) = self.registry.check_groups() {
            panic!("{err}");
        }
        AuthorizedServer {
            inner: self.inner,
            registry: self.registry,
            pending_authorizations: Vec::new(),
            pending_groups: Vec::new(),
            enforcement: self.enforcement,
            auth: Authorized(Arc::new(provider)),
        }
    }

    /// Install [`DenyByDefault`]: use an `AuthContext` injected by middleware if
    /// present, otherwise resolve to [`AuthContext::empty`](crate::AuthContext::empty).
    ///
    /// The ergonomic choice for stdio / local / dev: the server is immediately
    /// servable and an unauthenticated client sees the least-privileged view
    /// (only ungated tools) rather than an error.
    pub fn deny_by_default(self) -> AuthorizedServer<S, Authorized<DenyByDefault>> {
        self.with_auth(DenyByDefault)
    }

    fn registry_mut(&mut self) -> &mut AuthToolRegistry {
        // Only a servable server can be cloned, so the builder's is unique.
        Arc::get_mut(&mut self.registry).expect("the registry is not shared while building")
    }
}

/// Cloning shares the registry, its tool-list cache and the auth provider;
/// only the inner handler is cloned. Transports that build a handler per
/// session (e.g. `StreamableHttpService`'s factory) should clone one
/// configured server rather than rebuild it.
impl<S: ServerHandler + Clone, P: AuthProvider> Clone for AuthorizedServer<S, Authorized<P>> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            registry: self.registry.clone(),
            pending_authorizations: Vec::new(),
            pending_groups: Vec::new(),
            enforcement: self.enforcement,
            auth: Authorized(self.auth.0.clone()),
        }
    }
}

// Accessors available in any auth state. Registration is only possible while
// building (`NoAuth`), so every gate is checked before the server can serve.
impl<S: ServerHandler, A> AuthorizedServer<S, A> {
    /// Get a reference to the inner handler.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Get a reference to the authorization registry.
    pub fn registry(&self) -> &AuthToolRegistry {
        &self.registry
    }
}

/// Project a successful result's `structuredContent` onto the caller's output
/// schema. A text block that mirrors the structured value (as
/// `CallToolResult::structured` writes it) is rewritten to match; other content
/// is the handler's responsibility.
fn project_result(tool: &str, mut result: CallToolResult, schema: &JsonObject) -> CallToolResult {
    if result.is_error == Some(true) {
        return result;
    }
    let Some(structured) = result.structured_content.as_mut() else {
        return result;
    };
    let original = structured.clone();
    let violations = enforce::project(structured, schema);
    if !violations.unmatched.is_empty() {
        return CallToolResult::error(vec![ContentBlock::text(format!(
            "{tool}: the result is not in a form this caller may see, so it was withheld."
        ))]);
    }
    if *structured != original {
        let projected = structured.to_string();
        for block in &mut result.content {
            if let ContentBlock::Text(text) = block {
                if serde_json::from_str::<Value>(&text.text).ok().as_ref() == Some(&original) {
                    text.text = projected.clone();
                }
            }
        }
    }
    result
}

/// Sealed marker for "this server has an auth source and may be served".
///
/// Implemented only for [`Authorized`]. Use it as a bound (e.g. in your own
/// serve helpers) to require — at compile time, with a readable error — that an
/// auth source was chosen before serving.
#[diagnostic::on_unimplemented(
    message = "this `AuthorizedServer` has no auth source, so it cannot be served",
    note = "call `.with_auth(provider)` (required before any network transport), \
            or `.deny_by_default()` for stdio/local/dev (least-privilege unless \
            middleware injects an AuthContext)"
)]
pub trait ReadyToServe {}
impl<P: AuthProvider> ReadyToServe for Authorized<P> {}

impl<S: ServerHandler, P: AuthProvider + 'static> ServerHandler
    for AuthorizedServer<S, Authorized<P>>
{
    fn get_info(&self) -> ServerConfig {
        self.inner.get_info()
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        // Resolve via the provider — never errors. No context → deny-by-default.
        let auth = self.auth.0.auth_for(&context).await;
        let tools = self.registry.presented(&auth).to_vec();
        // The list is shaped per caller, so it must never be served to
        // anyone else from a shared cache (SEP-2549).
        Ok(ListToolsResult::with_all_items(tools).with_cache_scope(CacheScope::Private))
    }

    async fn call_tool(
        &self,
        mut request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        // Always enforce tool-level visibility against the resolved context
        // (previously skipped when no context was present — a silent gap).
        let auth = self.auth.0.auth_for(&context).await;
        // The caller's own (cached) tool list: a tool is callable iff listed,
        // and its schemas there are already shaped for this caller.
        let tools = self.registry.materialized(&auth);

        // A facade call names the inner tool; resolve it against the caller's
        // own tools, then continue exactly as a direct call to it.
        // A facade with no tool visible to this caller does not exist for it.
        let facade = self.registry.facade_group(&request.name).filter(|group| {
            let groups = self.registry.groups();
            tools
                .iter()
                .any(|t| groups.group_of(&t.name) == Some(group))
        });
        if let Some(group) = facade {
            match self
                .registry
                .groups()
                .dispatch(group, request.arguments.take(), &tools)
            {
                Ok((name, arguments)) => {
                    request.name = name.into();
                    request.arguments = arguments;
                }
                Err(message) => {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(message)]).into())
                }
            }
        }

        let Some(tool) = tools.iter().find(|tool| tool.name == request.name) else {
            return Err(McpError::new(
                ErrorCode::METHOD_NOT_FOUND,
                format!("tool not found: {}", request.name),
                None,
            ));
        };

        // The schema *is* the boundary: project the arguments onto the
        // caller's own input schema before the handler runs.
        let input_schema = &tool.input_schema;
        let had_arguments = request.arguments.is_some();
        let mut arguments = Value::Object(request.arguments.take().unwrap_or_default());
        let violations = enforce::project(&mut arguments, input_schema);
        let rejected = !violations.missing.is_empty()
            || !violations.unmatched.is_empty()
            || (self.enforcement.reject_unknown_input_keys && !violations.unknown.is_empty());
        if rejected {
            let message = enforce::rejection_message(
                &request.name,
                &violations,
                &enforce::accepted_keys(input_schema),
            );
            return Ok(CallToolResult::error(vec![ContentBlock::text(message)]).into());
        }
        if let Value::Object(arguments) = arguments {
            if had_arguments || !arguments.is_empty() {
                request.arguments = Some(arguments);
            }
        }

        let name = request.name.clone();
        let response = self.inner.call_tool(request, context).await?;
        if !self.enforcement.project_output {
            return Ok(response);
        }
        match (response, &tool.output_schema) {
            (CallToolResponse::Complete(result), Some(output_schema)) => {
                Ok(project_result(&name, result, output_schema).into())
            }
            (response, _) => Ok(response),
        }
    }

    // --- Delegate everything else to inner ---
    //
    // Every trait method must be forwarded: one left out silently falls back to
    // rmcp's default instead of the inner handler's implementation.

    fn ping(
        &self,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<(), McpError>> + MaybeSendFuture + '_ {
        self.inner.ping(context)
    }

    fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<InitializeResult, McpError>> + MaybeSendFuture + '_ {
        self.inner.initialize(request, context)
    }

    fn negotiate_initialize(
        &self,
        request: &InitializeRequestParams,
    ) -> Result<InitializeResult, McpError> {
        self.inner.negotiate_initialize(request)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        self.inner.supported_protocol_versions()
    }

    fn discover(
        &self,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<DiscoverResult, McpError>> + MaybeSendFuture + '_ {
        self.inner.discover(context)
    }

    fn complete(
        &self,
        request: CompleteRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<CompleteResult, McpError>> + MaybeSendFuture + '_ {
        self.inner.complete(request, context)
    }

    // Logging is deprecated by SEP-2577 but still served to legacy peers.
    #[allow(deprecated)]
    fn set_level(
        &self,
        request: SetLevelRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<(), McpError>> + MaybeSendFuture + '_ {
        self.inner.set_level(request, context)
    }

    fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<GetPromptResponse, McpError>> + MaybeSendFuture + '_ {
        self.inner.get_prompt(request, context)
    }

    fn list_prompts(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListPromptsResult, McpError>> + MaybeSendFuture + '_ {
        self.inner.list_prompts(request, context)
    }

    fn list_resources(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListResourcesResult, McpError>> + MaybeSendFuture + '_ {
        self.inner.list_resources(request, context)
    }

    fn list_resource_templates(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListResourceTemplatesResult, McpError>> + MaybeSendFuture + '_
    {
        self.inner.list_resource_templates(request, context)
    }

    fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ReadResourceResponse, McpError>> + MaybeSendFuture + '_ {
        self.inner.read_resource(request, context)
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        self.inner.accepted_subscription_filter(requested)
    }

    fn listen(
        &self,
        context: SubscriptionContext,
    ) -> impl Future<Output = Result<(), McpError>> + MaybeSendFuture + '_ {
        self.inner.listen(context)
    }

    // Legacy-only (pre-2026-07-28) subscription methods, still forwarded so an
    // inner handler that implements them keeps serving older clients.
    #[allow(deprecated)]
    fn subscribe(
        &self,
        request: SubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<(), McpError>> + MaybeSendFuture + '_ {
        self.inner.subscribe(request, context)
    }

    #[allow(deprecated)]
    fn unsubscribe(
        &self,
        request: UnsubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<(), McpError>> + MaybeSendFuture + '_ {
        self.inner.unsubscribe(request, context)
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.inner.get_tool(name)
    }

    fn on_custom_request(
        &self,
        request: CustomRequest,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<CustomResult, McpError>> + MaybeSendFuture + '_ {
        self.inner.on_custom_request(request, context)
    }

    fn on_cancelled(
        &self,
        notification: CancelledNotificationParam,
        context: NotificationContext<RoleServer>,
    ) -> impl Future<Output = ()> + MaybeSendFuture + '_ {
        self.inner.on_cancelled(notification, context)
    }

    fn on_progress(
        &self,
        notification: ProgressNotificationParam,
        context: NotificationContext<RoleServer>,
    ) -> impl Future<Output = ()> + MaybeSendFuture + '_ {
        self.inner.on_progress(notification, context)
    }

    fn on_initialized(
        &self,
        context: NotificationContext<RoleServer>,
    ) -> impl Future<Output = ()> + MaybeSendFuture + '_ {
        self.inner.on_initialized(context)
    }

    fn on_roots_list_changed(
        &self,
        context: NotificationContext<RoleServer>,
    ) -> impl Future<Output = ()> + MaybeSendFuture + '_ {
        self.inner.on_roots_list_changed(context)
    }

    fn on_custom_notification(
        &self,
        notification: CustomNotification,
        context: NotificationContext<RoleServer>,
    ) -> impl Future<Output = ()> + MaybeSendFuture + '_ {
        self.inner.on_custom_notification(notification, context)
    }

    fn get_task(
        &self,
        request: GetTaskParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<GetTaskResult, McpError>> + MaybeSendFuture + '_ {
        self.inner.get_task(request, context)
    }

    fn update_task(
        &self,
        request: UpdateTaskParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<(), McpError>> + MaybeSendFuture + '_ {
        self.inner.update_task(request, context)
    }

    fn cancel_task(
        &self,
        request: CancelTaskParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<(), McpError>> + MaybeSendFuture + '_ {
        self.inner.cancel_task(request, context)
    }

    fn list_skills(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListSkillsResult, McpError>> + MaybeSendFuture + '_ {
        self.inner.list_skills(request, context)
    }

    fn get_skill(
        &self,
        request: GetSkillRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<GetSkillResult, McpError>> + MaybeSendFuture + '_ {
        self.inner.get_skill(request, context)
    }

    fn read_resource_directory(
        &self,
        request: ReadResourceDirectoryRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ReadResourceDirectoryResult, McpError>> + MaybeSendFuture + '_
    {
        self.inner.read_resource_directory(request, context)
    }
}
