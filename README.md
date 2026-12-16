# mcp-authorization

Per-request schema-level authorization for MCP tool servers in Rust. Type definitions ARE authorization policies — and in Rust, authorization can be a **compile-time guarantee**.

## The Problem

MCP servers expose tools to LLM clients via `tools/list`. Today, every user sees the same tool schemas. If a user lacks permission to use a feature, the best you can do is reject the call with an error *after* the LLM already knows the capability exists and tried to use it.

**Schema-level authorization** solves this by shaping the JSON Schema each user sees *before* they can act on it. Different users hitting the same endpoint receive different tool lists, different input fields, and different output variants — based on their permissions. An LLM cannot hallucinate options it was never shown.

In Ruby and TypeScript, `can?(:flag)` / `ctx.can(flag)` is a runtime policy check that could be forgotten. In Rust, `Proof<C>` is a zero-sized token that can only be obtained by verifying a capability — **the compiler refuses to build code that skips the check**.

## Three Layers of Authorization

| Layer | What it gates | Mechanism |
|-------|--------------|-----------|
| **Tool visibility** | Entire tools | `.authorize("tool_name", Capability)` on the server builder |
| **Input field visibility** | Individual input fields | `#[requires(Capability)]` on struct fields |
| **Output variant visibility** | Union branches in output | `#[requires(Capability)]` on enum variants |

Capabilities can be named by type (`ManageWorkflows`) or by wire name (`"manage_workflows"`). Prefer the type: a typo is then a compile error instead of a gate nobody can pass.

## Quick Start

Add to your `Cargo.toml`:

```toml
[dependencies]
mcp-authorization = "0.3"
rmcp = { version = "3.15", features = ["server", "transport-io"] }
schemars = "1"
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["full"] }
```

Define capabilities as zero-sized types, then annotate your schemas:

```rust
use mcp_authorization::{Capability, Proof, AuthContext, AuthSchema, AuthorizedServer};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// Capabilities are zero-sized types
struct ManageWorkflows;
impl Capability for ManageWorkflows {
    const NAME: &'static str = "manage_workflows";
}

struct BackwardRouting;
impl Capability for BackwardRouting {
    const NAME: &'static str = "backward_routing";
}

// Input schema — fields gated by #[requires]
#[derive(Deserialize, JsonSchema, AuthSchema)]
struct AdvanceStepInput {
    pub applicant_id: String,
    pub workflow_id: String,
    #[requires(BackwardRouting)]
    pub stage_id: Option<String>,       // managers only
    #[requires(BackwardRouting)]
    pub reason: Option<String>,         // managers only
}

// Output schema — variants gated by #[requires]
#[derive(Serialize, JsonSchema, AuthSchema)]
#[serde(tag = "type")]
enum AdvanceStepOutput {
    Success { applicant_id: String, current_stage: String },
    #[requires(BackwardRouting)]
    ReroutedSuccess { applicant_id: String, previous_stage: String, current_stage: String },
    Error { code: String, message: String },
}
```

The type-state guarantee — `Proof<C>` in function signatures:

```rust
impl WorkflowServer {
    // This function CANNOT be called without proving BackwardRouting.
    // The compiler enforces it. You cannot forget the auth check.
    fn reroute(
        &self,
        _proof: Proof<BackwardRouting>,  // zero-sized, compiles away
        input: &AdvanceStepInput,
    ) -> AdvanceStepOutput {
        // Can only reach here if BackwardRouting was proven
        AdvanceStepOutput::ReroutedSuccess { /* ... */ }
    }
}
```

At runtime, the proof is obtained from `AuthContext`:

```rust
let auth = AuthContext::new(vec!["manage_workflows", "backward_routing"]);

// Type-state in action
if let Some(proof) = auth.check::<BackwardRouting>() {
    server.reroute(proof, &input)   // compiles — proof obtained
} else {
    server.advance_forward(&input)  // no proof needed
}

// This would not compile:
// server.reroute(???, &input)  // error[E0061]: missing argument of type Proof<BackwardRouting>
```

Wire it up with `AuthorizedServer`, then choose an auth source:

```rust
let server = AuthorizedServer::new(WorkflowServer)
    .register::<AdvanceStepInput, AdvanceStepOutput>(
        "advance_step",
        "Advance an applicant in their workflow",
    )
    .authorize("advance_step", ManageWorkflows)
    // Choose where each request's AuthContext comes from. This is also what
    // makes the server a `ServerHandler` — see "Serving" below.
    .deny_by_default();
```

**Operator** calls `tools/list` and sees:

```json
{
  "name": "advance_step",
  "inputSchema": {
    "type": "object",
    "properties": {
      "applicant_id": { "type": "string" },
      "workflow_id": { "type": "string" }
    }
  }
}
```

**Manager** calls `tools/list` and sees:

```json
{
  "name": "advance_step",
  "inputSchema": {
    "type": "object",
    "properties": {
      "applicant_id": { "type": "string" },
      "workflow_id": { "type": "string" },
      "stage_id": { "type": "string" },
      "reason": { "type": "string" }
    }
  }
}
```

The operator's LLM never knows `stage_id` or `reason` exist.

## Enforcement, not just shaping

The caller's shaped schema is also the contract at `tools/call`. Before the handler runs, `AuthorizedServer` projects the arguments onto the **caller's** input schema, at every depth:

- A key outside it — undeclared, or gated behind a capability the caller lacks (deliberately indistinguishable) — **rejects the call**: nothing is executed, and the model gets an in-band error (`isError: true`) naming the rejected and accepted parameters, telling it not to re-run the call without a filter it needs. `.reject_unknown_input_keys(false)` strips such keys silently instead; the handler never sees them either way.
- A missing required parameter, or a value in no form the caller may use (e.g. a gated enum variant), is rejected the same way.

After the handler returns, its `structuredContent` is projected onto the caller's **output** schema: fields the caller may not see are removed (and a text block mirroring the JSON is rewritten to match), and a result in a form the caller may not see — e.g. a gated variant — is withheld and replaced by an error. `.project_output(false)` turns this off. Free-form `content` the handler writes itself, and results delivered later through tasks, are the handler's responsibility.

So an operator who sends `stage_id` anyway — or a handler bug that returns `ReroutedSuccess` to an operator — still cannot cross the boundary. `Proof<C>` makes the handler's own branching uncompilable without the check; enforcement makes the wire contract hold even where the handler doesn't branch. Note that `#[serde(alias)]` names are not part of the schema, so calls must use the schema's names.

## API Reference

### `Capability` trait

Implement on zero-sized types to define permissions:

```rust
struct Admin;
impl Capability for Admin {
    const NAME: &'static str = "admin";
}
```

### `Proof<C>`

Zero-sized compile-time proof that capability `C` was verified. Cannot be constructed directly — only obtained via `AuthContext::check()` or `AuthContext::require()`. Compiles away entirely at runtime (`size_of::<Proof<C>>() == 0`).

### `AuthContext`

Per-request authorization context. Built by middleware from JWT claims, headers, etc. Stored in rmcp's `RequestContext::extensions`.

```rust
let auth = AuthContext::new(vec!["manage_workflows", "admin"]);

auth.check::<Admin>()          // -> Option<Proof<Admin>>
auth.require::<Admin>()        // -> Result<Proof<Admin>, McpError>
auth.has("admin")              // -> bool (for runtime schema shaping)
```

### `#[derive(AuthSchema)]`

Generates `AuthSchemaMetadata` from `#[requires("capability")]` annotations on struct fields or enum variants. Works alongside `#[derive(JsonSchema)]` — does not modify the type.

- **Names follow serde.** Gates match the name in the schema: `rename_all`, `rename` and `#[schemars(rename)]` are honoured.
- **Every enum representation** — externally tagged (serde's default), internally / adjacently tagged with any tag name, unit-only — has its gated variants removed. `untagged` enums carry no variant names, so `#[requires]` on them is a compile error.
- **Nested types are gated too.** A field whose type also derives `AuthSchema` — directly or inside `Option`, `Vec`, `Box`, maps, sets — has that type's gates applied inside `$defs`, at any depth and for recursive types. Definitions only reachable through removed fields or variants are dropped, so their shape is not disclosed. Fields whose type is a generic parameter are not traversed.
- **`#[sensitive]`** marks a field or variant `"x-sensitive": true` in the schema — for audit-log redaction — without hiding it. It combines with `#[requires]` and applies inside nested types.
- **Fails loudly, never open.** Several `#[requires]` on one item all apply. Misplaced `#[requires]` (tuple field, flattened field, field inside an enum variant, non-string argument) does not compile; a gated type that schemars inlines (`#[schemars(inline)]`), a gated type behind `#[serde(flatten)]`, or two gated types sharing a schema name panics when the tool is registered.

### `AuthorizedServer<S, A>`

Wraps any rmcp `ServerHandler`. Intercepts `list_tools` to shape schemas per-user and `call_tool` to enforce tool-level gates. Delegates everything else to the inner handler.

```rust
AuthorizedServer::new(inner_handler)
    .register::<InputType, OutputType>("tool_name", "description")
    .authorize("tool_name", "required_capability")
    .deny_by_default()  // or .with_auth(provider)
```

`authorize` may come before or after the tool's `register`. An `authorize` naming a tool that was never registered panics at `deny_by_default()` / `with_auth(..)` — a typo must not leave the intended tool ungated.

### Serving — auth is a compile-time requirement

`AuthorizedServer` is a type-state builder. `AuthorizedServer::new(..)` starts in the `NoAuth` state and **deliberately does not implement `ServerHandler`**, so you cannot serve it over any transport until you choose how requests get an `AuthContext`. In the same spirit as `Proof<C>`, forgetting auth is a *build error*, not a runtime panic:

```rust
// Does NOT compile — NoAuth is not a ServerHandler:
// AuthorizedServer::new(handler).serve(transport)

AuthorizedServer::new(handler).deny_by_default().serve(transport)        // ✅
AuthorizedServer::new(handler).with_auth(my_provider).serve(transport)   // ✅
```

Two ways to choose an auth source (the `AuthProvider` trait):

- **`.deny_by_default()`** installs `DenyByDefault`: use an `AuthContext` injected into `RequestContext::extensions` by middleware if present, otherwise resolve to `AuthContext::empty()` (no capabilities). An unauthenticated client therefore sees only ungated tools — the least-privileged view — instead of an error. Ideal for stdio / local / dev, and it transparently picks up a middleware-injected context in production.
- **`.with_auth(provider)`** takes any `AuthProvider` — wire it to JWT claims, a DB lookup, or a fixed dev identity. Resolution is async: implement the trait with `async fn auth_for(..)`, pass a plain closure `Fn(&RequestContext<RoleServer>) -> AuthContext` for synchronous sources, or wrap an async closure in `AsyncAuthFn`. `BoxAuthProvider` erases the type when the provider is chosen at runtime.

Where the context comes from is a *runtime* concern (the same binary may serve stdio in dev and HTTP in prod), so it's a provider/closure seam rather than a cargo feature — the core crate stays transport- and framework-free.

### `SchemaShaper`

Standalone schema shaping for use outside the server wrapper:

```rust
let shaped = SchemaShaper::shape_input::<MyInput>(&auth_context);
let shaped = SchemaShaper::shape_output::<MyOutput>(&auth_context);
```

## Architecture

This crate extends [rmcp](https://github.com/modelcontextprotocol/rust-sdk) (the official Rust MCP SDK) rather than forking it. The flow:

1. HTTP middleware extracts user identity → `AuthContext`, inserts into rmcp's `RequestContext::extensions`
2. `AuthorizedServer.list_tools()` reads `AuthContext` from extensions, calls `AuthToolRegistry.materialize(auth)` which filters tools by tool-level gates and shapes input/output schemas by removing fields/variants the user lacks capabilities for
3. `AuthorizedServer.call_tool()` checks tool-level authorization, then delegates to the inner `ServerHandler`
4. Inside tool handlers, `Extension<AuthContext>` extractor provides the auth context. `auth.check::<C>()` returns `Proof<C>` which handler functions can require in their signatures

Schema generation uses `schemars` (once per type). Shaped tool lists are **cached by capability decisions**: the key is which of the registry's capabilities the caller holds (plus a fingerprint of the tool definitions), not who they are, so every caller with the same permission set shares one materialization. A `tools/list` for 100 tools that needs fields removed drops from ~490 µs to ~4 µs on a hit, and `tools/call` reads the caller's shaped schemas from the same entry (~50 ns). The registry cannot change while serving, so entries never go stale. The default `MemoryToolListCache` holds 64 permission sets; `.tool_list_cache(..)` takes `NoToolListCache` or any `ToolListCache` implementation (e.g. a shared store — keys have a stable `to_hex()`).

## Ruby ↔ Rust Mapping

This crate is the Rust counterpart of [mcp_authorization](https://github.com/onboardiq/mcp_authorization) (Ruby gem). The concepts map directly:

| Ruby gem | Rust crate | Enforcement |
|----------|-----------|-------------|
| `authorization :manage_workflows` | `.authorize("tool", "cap")` | Tool hidden from `list_tools` |
| `@requires(:flag)` on param | `#[requires("flag")]` on field | Field removed from JSON Schema |
| `@requires(:flag)` on variant | `#[requires("flag")]` on variant | Variant removed from `oneOf` |
| `can?(:flag)` — runtime, forgettable | `Proof<C>` — compile-time, unforgettable | `error[E0277]` if proof missing |

## Tool groups

A large catalog crowds the model's context with every schema. Groups present it as a few category tools instead:

```rust
AuthorizedServer::new(handler)
    .register::<ListOrders, Orders>("list_orders", "List orders")
    .register::<RefundOrder, Refund>("refund_order", "Refund an order")
    .authorize("refund_order", Billing)
    .group("list_orders", "orders")
    .group("refund_order", "orders")
    .group_summary("orders", "Create, inspect and refund orders.")
    .deny_by_default()
```

`tools/list` then shows one `orders_tools` facade instead of the two tools: its description is the summary plus a one-line entry for each tool **this caller** may use, `tool_name` is an enum of exactly those, and their caller-shaped input schemas are under the `x-tool-input-schemas` vendor extension (`.group_schemas(GroupSchemas::Lazy)` leaves them out). A group with no tool visible to the caller has no facade — calling it is indistinguishable from calling an unknown tool. A call `{"tool_name": "list_orders", "arguments": {..}}` is resolved against the caller's own tools and then takes the direct-call path: visibility, argument enforcement and output projection all apply as if `list_orders` were called directly. Arguments sent as a JSON string are decoded. Ungrouped tools are listed as usual.

## Serving over HTTP

With rmcp's streamable HTTP transport, put your authentication in a tower/axum layer that inserts an `AuthContext` into the request's extensions. `.deny_by_default()` finds it there (rmcp exposes the request to the server as `http::request::Parts`; this needs the `http` feature, on by default). Requests without one get the least-privileged view. Rejecting a request outright — a 401 for a bad token — belongs in that layer too.

```rust
let server = AuthorizedServer::new(WorkflowServer)
    .register::<AdvanceStepInput, AdvanceStepOutput>("advance_step", "Advance an applicant")
    .authorize("advance_step", ManageWorkflows)
    .deny_by_default();

// rmcp builds a handler per session: clone the configured server. Clones share
// one registry and one tool-list cache.
let mcp = StreamableHttpService::new(move || Ok(server.clone()), Default::default(), Default::default());

let app = axum::Router::new()
    .route_service("/mcp", mcp)
    .layer(axum::middleware::from_fn(|mut req: Request, next: Next| async move {
        let caps = capabilities_from_bearer(req.headers()).await; // your auth
        req.extensions_mut().insert(AuthContext::new(caps));
        next.run(req).await
    }));
```

## OAuth 2.1 (optional `oauth` / `oauth-verify` features)

OAuth is **off by default**. Enabling the feature adds the `mcp_authorization::oauth` module; it changes nothing about how your server behaves until you wire it in.

```toml
mcp-authorization = { version = "0.3", features = ["oauth"] }
```

**What the feature handles** — the resource-server half of [MCP authorization](https://modelcontextprotocol.io/specification/draft/basic/authorization):

- `OAuthLayer`, a tower layer that validates `Authorization: Bearer` JWTs against your authorization server's published keys: signature, issuer, audience (must be your server's URI), expiry. It fetches and caches the keys, and refetches when they rotate.
- The token's scopes become the request's `AuthContext` (or map claims yourself with `capabilities_from`), which `.deny_by_default()` picks up.
- No token → `401` with the `WWW-Authenticate` challenge MCP clients follow to find where to log in; bad token → `401 invalid_token`; missing a `require_scopes` scope → `403`.
- `MetadataService`, the protected resource metadata document that challenge points at.

**What you still provide:**

1. **An authorization server** (Auth0, Keycloak, Entra ID, Okta, …) that issues JWT access tokens with your server's URI as the audience and your capability names as scopes. This crate validates tokens; it never issues them.
2. **An HTTP transport.** OAuth rides on HTTP requests; a stdio server has no token to check.
3. **Two lines of wiring** — wrap the MCP service in the layer, and mount the metadata document at `metadata_path()`:

```rust
use mcp_authorization::oauth::{MetadataService, OAuthConfig, OAuthLayer, RemoteJwks};

let keys = RemoteJwks::discover("https://auth.example.com").await?; // finds the issuer's key set
let oauth = OAuthConfig::new("https://auth.example.com", "https://mcp.example.com/mcp", keys)
    .scopes_supported(["manage_workflows", "backward_routing"]);

let app = axum::Router::new()
    .route_service("/mcp", OAuthLayer::new(oauth.clone()).layer(mcp)) // `mcp`: the StreamableHttpService above
    .route_service(&oauth.metadata_path(), MetadataService::new(&oauth));
```

**Your own tokens.** If you run your own authorization server and issue opaque tokens (or API keys) stored in a database, implement `TokenVerifier` and use `OAuthConfig::with_verifier` instead — the layer, challenges, scopes and metadata work the same. Nothing is fetched from another server, so enable `oauth-verify` rather than `oauth` and skip `reqwest`:

```toml
mcp-authorization = { version = "0.3", features = ["oauth-verify"] }
```

```rust
struct DbTokens(SqlitePool);

impl TokenVerifier for DbTokens {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Verified, TokenError>> {
        Box::pin(async move {
            match lookup_user(&self.0, token).await {
                Ok(Some(user)) => Ok(Verified::new(capabilities_of(&user)).with_extension(user.id)),
                Ok(None) => Err(TokenError::invalid_because("unknown or expired token")),
                Err(e) => Err(TokenError::Unavailable(e.to_string())), // 503, not the client's fault
            }
        })
    }
}

let oauth = OAuthConfig::with_verifier("https://example.com", "https://example.com/mcp", DbTokens(pool));
```

The verifier's `extensions` (here the user id) are inserted into the request for your handler; it cannot set the `AuthContext` itself. `oauth.www_authenticate()` gives the challenge header for handlers that answer some calls anonymously and challenge only the gated ones.

Defaults worth knowing: only asymmetric signing algorithms are accepted (HMAC tokens are rejected), each scope maps to a capability of the same name, and requests without a token are rejected — `.allow_anonymous(true)` lets them through with the least-privileged view instead.

Which feature:

| Feature | Includes | Use it when |
|---|---|---|
| `oauth` | everything below, plus `RemoteJwks` (pulls in `reqwest` with rustls, i.e. aws-lc, a C library) | tokens are JWTs from an external authorization server whose keys you fetch over HTTPS |
| `oauth-verify` | `OAuthLayer`, `MetadataService`, `TokenVerifier` / `with_verifier`, JWT validation with `StaticKeys` or your own `KeySource` | you verify your own tokens, or supply JWT keys yourself (e.g. with the HTTP client you already use) |

Token verification itself is pure Rust (`jsonwebtoken` with `rust_crypto`).

## Integrating with Existing RBAC

The `AuthContext` interface is deliberately minimal. For systems with complex RBAC (role matrices, action keys, feature flags), construct it from whatever your auth layer provides:

```rust
// Example: from JWT claims
let auth = AuthContext::new(jwt.capabilities.iter().cloned());

// Example: from database lookup
let permissions = db.get_user_permissions(user_id).await?;
let auth = AuthContext::new(permissions);
```

Then insert into rmcp's extensions before the request reaches your handler (via HTTP middleware, transport hooks, etc.).

## Requirements

- Rust 1.88+ (edition 2021)
- rmcp 3.15+

## License

MIT
