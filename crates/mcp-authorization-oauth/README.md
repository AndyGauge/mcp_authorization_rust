# mcp-authorization-oauth

The OAuth 2.1 **resource server** half of [MCP authorization](https://modelcontextprotocol.io/specification/draft/basic/authorization), for servers built with [`mcp-authorization`](../../README.md). Turn on the layer, and a validated access token's scopes become the request's `AuthContext`.

```toml
[dependencies]
mcp-authorization = "0.3"
mcp-authorization-oauth = "0.1"
```

```rust
use mcp_authorization_oauth::{MetadataService, OAuthConfig, OAuthLayer, RemoteJwks};

let keys = RemoteJwks::discover("https://auth.example.com").await?;   // RFC 8414 / OIDC discovery
let oauth = OAuthConfig::new("https://auth.example.com", "https://mcp.example.com/mcp", keys)
    .scopes_supported(["manage_workflows", "backward_routing"]);

let server = AuthorizedServer::new(handler)
    .register::<AdvanceStepInput, AdvanceStepOutput>("advance_step", "Advance an applicant")
    .authorize("advance_step", ManageWorkflows)
    .deny_by_default();
let mcp = StreamableHttpService::new(move || Ok(server.clone()), Default::default(), Default::default());

let app = axum::Router::new()
    .route_service("/mcp", OAuthLayer::new(oauth.clone()).layer(mcp))
    .route_service(&oauth.metadata_path(), MetadataService::new(&oauth));
```

## What it does

| Request | Response |
|---|---|
| No `Authorization: Bearer` | `401`, `WWW-Authenticate: Bearer resource_metadata="…"` — MCP clients follow this to discover the authorization server |
| Invalid token (signature, `iss`, `aud`, `exp`, `nbf`, unknown key, disallowed algorithm) | `401`, `error="invalid_token"` |
| Valid token missing a `require_scopes` scope | `403`, `error="insufficient_scope"` |
| Valid token | passed on with `AuthContext` (its scopes, or `capabilities_from(..)`) and `Claims` in the request extensions |
| JWKS unreachable and nothing cached | `503` |

- **Audience is enforced** (RFC 8707): the token's `aud` must be this server's canonical URI, so a token minted for another service is rejected.
- **Asymmetric algorithms only** by default (RS/PS/ES/EdDSA). HMAC tokens are rejected: a published key set cannot verify them safely.
- **Key rotation**: `RemoteJwks` caches the key set (1 h) and refetches when a token names an unknown `kid`, at most once per 30 s, so made-up key ids cannot hammer the issuer. A failed refetch keeps the last good set.
- `MetadataService` serves the RFC 9728 protected resource metadata at the well-known path for your resource (`OAuthConfig::metadata_path`).
- `.allow_anonymous(true)` lets token-less requests through with no `AuthContext` — `.deny_by_default()` then shows them only ungated tools.

The authorization server (Auth0, Keycloak, Entra ID, …) is external: this crate never issues or forwards tokens.

## Features

- `reqwest` (default): `RemoteJwks`, via `reqwest` with rustls (aws-lc). Disable it to supply keys yourself through the `KeySource` trait (e.g. with your own HTTP client), or use `StaticKeys`.

Signature verification uses `jsonwebtoken` with its pure-Rust `rust_crypto` backend.
