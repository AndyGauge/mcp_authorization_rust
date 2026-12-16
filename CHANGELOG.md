# Changelog

## 0.3.0 — 2026-12-16

Upgrade to rmcp 3.

### Breaking changes

- **Requires rmcp 3.15+ and Rust 1.88+** (rmcp 3's MSRV). rmcp types appear in
  this crate's public API (`AuthToolDef::base_tool`, `AuthContext::require`,
  `AuthProvider`), so this is a breaking release.
- `SchemaShaper::shape_output` returns the schema directly instead of an
  `Option`: rmcp 3 output-schema generation can no longer fail.
- **`AuthSchemaMetadata::requirements()` returns `&'static [Requirement]`**
  instead of `(&str, &str)` pairs. `Requirement` is `#[non_exhaustive]` and
  built with `Requirement::new` (const) or `Requirement::owned`. The derive
  generates the new form; hand-written impls build the table in a `const`
  item (see the `AuthSchemaMetadata` docs).
- **`AuthToolDef` is `#[non_exhaustive]`**, so new metadata can be added
  without a breaking release. Build one with `AuthToolDef::typed::<I, O>(..)`
  or `AuthToolDef::new(tool)` plus `with_authorization` /
  `with_input_requirements` / `with_output_requirements`. Its gates are now
  `Cow`s, so tools generated at runtime can carry owned names.

- **`AuthProvider::auth_for` is async**: it returns
  `impl Future<Output = AuthContext> + Send`, so a provider can await a
  database lookup or token introspection. Plain sync closures still work via
  the blanket impl; implement the trait with `async fn auth_for(..)`, or wrap
  an async closure in `AsyncAuthFn`. The trait is no longer object safe — use
  `BoxAuthProvider` to choose a provider at runtime.

- **`authorize` no longer fails open.** Previously a typo in the tool name,
  or calling `authorize` before `register`, silently did nothing and left the
  tool ungated. Now `authorize` works in either order, and an unknown name
  **panics** when the auth source is chosen (`with_auth` /
  `deny_by_default`). `AuthToolRegistry::set_authorization` returns
  `Result<(), UnknownToolError>`.
- `register`, `register_def` and `authorize` are only available while
  building (before `with_auth` / `deny_by_default`), so every gate is checked
  before the server can serve.

- **Calls are enforced against the caller's schema** (Ruby gem #1, #37,
  #39). Previously `#[requires]` only shaped `tools/list`: a client could send
  a gated field anyway and the handler received it. Now, before the handler
  runs, arguments are projected onto the caller's shaped input schema at
  every depth; an undeclared or gated key, a missing required parameter, or a
  value in no permitted form (e.g. a gated variant) rejects the call in-band
  (`isError: true`) without executing it. **Unknown keys are rejected by
  default** — `.reject_unknown_input_keys(false)` strips them instead.
  Structured output is projected onto the caller's output schema; a result in
  a form the caller may not see is withheld (`.project_output(false)` to
  disable).

### Fixed

- **`DenyByDefault` never saw an `AuthContext` inserted by HTTP middleware.**
  rmcp's streamable HTTP transport puts the request's `http::request::Parts`
  in the context's extensions, so a value a tower/axum layer inserted is at
  `parts.extensions` — where nothing looked. Every HTTP caller silently got
  the empty, least-privileged view, contrary to the docs. With the new `http`
  feature (default) `DenyByDefault` looks there too.
- **A servable `AuthorizedServer` is `Clone`, sharing its registry, tool-list
  cache and provider.** rmcp's HTTP transport builds a handler per session (per
  request when stateless); cloning one configured server avoids rebuilding the
  registry and keeps the cache warm.

- **Renamed fields and variants were never hidden.** `#[derive(AuthSchema)]`
  keyed gates on the Rust name, so with `#[serde(rename_all = "camelCase")]`
  a gated `stage_id` (schema name `stageId`) stayed visible to everyone. The
  derive now computes the schema name exactly as serde does: `rename_all`
  (all eight rules), `rename`, directional `rename(serialize, deserialize)`,
  `#[schemars(rename)]` (which takes priority), and raw identifiers.
- **Gated variants of most enums were never hidden.** Variants were only
  recognised in internally tagged enums whose tag was literally `"type"`.
  serde's default (externally tagged), any other tag name, adjacently tagged,
  and unit-only enums all leaked their gated variants. Variants are now
  recognised structurally in every representation; `#[requires]` on an
  `untagged` enum (whose schema has no variant names) is a compile error. A
  top-level `$ref` is no longer read as the variant name — for an internally
  tagged newtype it names the *inner* type.
- **Gated fields on output structs, and gated variants on input enums, were
  never hidden.** Output shaping only removed variants and input shaping only
  removed properties; both now do both.
- **Gates inside nested types were never applied, and removed variants'
  payload types stayed in `$defs`.** A `#[requires]` field of a type used as
  a field (e.g. `filters: Vec<Filter>`) leaked to everyone, as did the full
  schema — fields and doc comments — of a gated variant's payload type. The
  derive now collects the gates of nested types (through `Option`, `Vec`,
  `Box`, `Arc`, `Rc`, maps, sets and arrays, at any depth, including
  recursive types), shaping applies them inside `$defs`, and definitions no
  longer reachable from the root are pruned. (Ruby gem #23.) A gated type
  that cannot be shaped — inlined by schemars, flattened, or sharing a schema
  name with another gated type — panics at registration instead of leaking.
- Misused `#[requires]` is a compile error instead of being silently ignored
  (which left the item ungated): a non-string argument, a tuple field, a
  `#[serde(flatten)]` field, or a field inside an enum variant.
- Several `#[requires]` on one field or variant now all apply (AND); only the
  first was used before.

### Performance

- **`tools/list` is cached by capability decisions.** Two callers holding the
  same relevant capabilities now share one shaped tool list instead of each
  re-shaping every schema (100 gated tools: ~490 µs → ~4 µs per request).
  The key is the caller's decision vector over the capabilities the registry
  checks, plus a stable fingerprint of the definitions. `tools/call` reads the
  caller's shaped schemas from the same entry. Extensible through the
  `ToolListCache` trait; `MemoryToolListCache` (default, 64 entries) and
  `NoToolListCache` are provided, set with
  `AuthorizedServer::tool_list_cache` / `AuthToolRegistry::set_cache`.
  (Ruby gem #26.)

### Changed

- `AuthorizedServer` forwards the full rmcp 3 `ServerHandler` surface:
  `discover`, `negotiate_initialize`, `supported_protocol_versions`,
  `subscriptions/listen`, SEP-2663 tasks (`get_task` / `update_task` /
  `cancel_task`) and SEP-2640 skills. The rmcp 1 task methods are gone.
- `tools/list` results are marked `cacheScope: private` (SEP-2549). The list is
  shaped per caller, so no shared cache may serve it to another user.
- Raised dependency floors to versions clear of RustSec advisories
  (`serde_json >= 1.0.157`: RUSTSEC-2026-0649/0650/0659).
- `tokio` is no longer a normal dependency (it was unused by the library).
- `mcp-authorization` pins `mcp-authorization-macros` exactly (`=0.2.0`):
  the derive's generated code calls into this crate, so the pair must always
  resolve together. Depend on `mcp-authorization` only; it re-exports the
  derive.
- `mcp-authorization-macros` 0.2.0: the derive generates code for this
  release's API, so it is a breaking release of the macros crate too
  (`mcp-authorization` 0.2.x keeps resolving to macros 0.1.x). Moved to `syn`
  3, matching the rest of the dependency graph so `syn` is compiled once.
- The example returns `structuredContent`, as MCP requires when a tool declares
  an output schema.

### Added

- `AuthorizedServer::register_def(AuthToolDef)` registers a prebuilt — e.g.
  runtime-generated — tool definition (the Rust counterpart of the Ruby gem's
  `tool_producers`).
- **OAuth 2.1 resource-server support, behind the opt-in `oauth` feature**
  (`mcp_authorization::oauth`; off by default, and inert until wired in): a
  tower layer validating bearer JWTs (signature via JWKS, issuer, audience
  per RFC 8707, `exp`/`nbf`, asymmetric algorithms only), mapping scopes to
  the `AuthContext`, and answering `401`/`403` with RFC 6750 / RFC 9728
  `WWW-Authenticate` challenges; a service for the protected resource
  metadata; and `RemoteJwks` with discovery, caching and rate-limited
  refetch on key rotation. `oauth-verify` is the same without the HTTPS key
  fetcher (no reqwest). You still need an authorization server, an HTTP
  transport, and to mount the layer and metadata route.
  `TokenVerifier` / `OAuthConfig::with_verifier` validate tokens your own
  authorization server issues (e.g. opaque, database-backed) instead of JWTs;
  a verifier returns `Verified` capabilities, scopes and request extensions.
- **Tool groups** (Ruby gem #30/#31): `.group(tool, group)`,
  `.group_summary(..)` and `.group_schemas(..)` present grouped tools as one
  `<group>_tools` facade per group, listing only the tools the caller may use;
  a facade call is dispatched through the normal (enforced) call path.
- `#[sensitive]` on a field or variant emits `"x-sensitive": true` on its
  schema (also inside nested types) so hosts can redact it, e.g. in audit
  logs, without hiding it (Ruby gem #40). It takes no arguments.
  `AuthSchemaMetadata::sensitive()` (default: none).
- `NestedRequirements`, `AuthSchemaMetadata::nested_requirements` (default:
  none), and `AuthToolDef::with_input_nested` / `with_output_nested`.
- `AsyncAuthFn` and `BoxAuthProvider`.
- Re-exports `mcp_authorization::rmcp` and `mcp_authorization::schemars`, so
  dependents can use exactly the versions this crate is built against.
- **Typed capabilities.** `authorize("tool", ManageWorkflows)` and
  `#[requires(BackwardRouting)]` accept a `Capability` type, so a misspelled
  capability is a compile error instead of a gate nobody can pass. Strings
  still work. `authorize`, `set_authorization`,
  `AuthToolDef::with_authorization` and `Requirement::owned` take
  `impl IntoCapability` (a `Capability` type, `&'static str`, `String` or
  `Cow<'static, str>`).

- End-to-end tests over an in-process rmcp client/server on both the legacy and
  2026-07-28 protocol lifecycles.

## 0.2.1

- Repository moved to https://github.com/AndyGauge/mcp_authorization_rust.

## 0.2.0

Auth provisioning is now a compile-time requirement, and a missing context no
longer errors — it denies by default.

### Breaking changes

- **`AuthorizedServer` is now a type-state builder: `AuthorizedServer<S, A>`.**
  `AuthorizedServer::new(..)` returns the `NoAuth` state, which **does not
  implement `ServerHandler`**. You must choose an auth source before serving:
  - `.deny_by_default()` — use a middleware-injected `AuthContext` if present,
    else `AuthContext::empty()` (least privilege). Ergonomic for stdio/dev.
  - `.with_auth(provider)` — any `AuthProvider`, including a closure
    `Fn(&RequestContext<RoleServer>) -> AuthContext`.
  Forgetting to choose one is a **compile error**, not a runtime panic.

  Migration: add `.deny_by_default()` (or `.with_auth(..)`) to the end of your
  builder chain before calling `.serve(..)`.

### Changed

- **No more `"missing AuthContext in extensions"` runtime error.** Previously
  `list_tools` returned an internal error when no `AuthContext` was present
  (e.g. over stdio with no middleware), and `call_tool` silently skipped the
  visibility check in the same situation. Now both resolve the context through
  the chosen `AuthProvider`; absence → `AuthContext::empty()` → least-privileged
  view. `call_tool` now **always** enforces tool-level visibility.

### Added

- `AuthProvider` trait + `DenyByDefault` provider (+ blanket impl for closures).
- `AuthContext::empty()` — the deny-by-default identity.
- `NoAuth` / `Authorized<P>` type-state markers and the `ReadyToServe` marker
  trait (with a `#[diagnostic::on_unimplemented]` hint) for use as a bound.
- Doc-tests asserting the compile-time gate: serving without an auth source
  fails to compile; `deny_by_default()` makes it a `ServerHandler`.
- Declared `rust-version = "1.78"` (MSRV) — required by the
  `#[diagnostic::on_unimplemented]` hint on `ReadyToServe`.

### Notes

- The core crate remains transport- and framework-free (just `rmcp`,
  `schemars`, `serde`). An optional HTTP/`tower` middleware helper for extracting
  claims into an `AuthContext` is planned as a separate, opt-in addition.
