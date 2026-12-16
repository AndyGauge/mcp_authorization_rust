//! # mcp-authorization
//!
//! Type-state authorization for MCP servers, built on top of
//! [rmcp](https://docs.rs/rmcp) (the official Rust MCP SDK).
//!
//! ## Core idea
//!
//! In Ruby, `can?(:flag)` is a runtime policy check you could forget.
//! In Rust, `Proof<C>` is a zero-sized token that can only be obtained
//! by verifying a capability — if a function demands it, the compiler
//! refuses to build code that skips the check.
//!
//! ## Three layers of authorization
//!
//! | Layer | Ruby gem | Rust crate |
//! |-------|----------|-----------|
//! | Tool visibility | `authorization :flag` | `authorize("tool", "flag")` |
//! | Field shaping | `@requires(:flag)` on param | `#[requires("flag")]` on field |
//! | Variant shaping | `@requires(:flag)` on variant | `#[requires("flag")]` on enum variant |
//!
//! ## Quick example
//!
//! ```rust
//! use mcp_authorization::{Capability, Proof, AuthContext};
//!
//! // Define a capability as a zero-sized type
//! struct Admin;
//! impl Capability for Admin {
//!     const NAME: &'static str = "admin";
//! }
//!
//! // A function that REQUIRES admin proof to call
//! fn delete_everything(_proof: Proof<Admin>) -> String {
//!     "deleted".to_string()
//! }
//!
//! // At runtime: the check happens once, the proof flows through
//! let auth = AuthContext::new(vec!["admin"]);
//! if let Some(proof) = auth.check::<Admin>() {
//!     delete_everything(proof); // compiles
//! }
//!
//! // Without the proof, this would not compile:
//! // delete_everything(???); // error[E0061]: missing argument
//! ```

pub mod cache;
pub mod capability;
mod enforce;
pub mod groups;
pub mod metadata;
mod nested;
#[cfg(feature = "oauth-verify")]
pub mod oauth;
pub mod provider;
pub mod registry;
pub mod schema;
pub mod server;
mod shape;

#[cfg(doctest)]
mod compile_fail;

// Re-exports for convenience
pub use cache::{MemoryToolListCache, NoToolListCache, ToolListCache, ToolListKey};
pub use capability::{AuthContext, Capability, IntoCapability, Proof};
pub use groups::GroupSchemas;
pub use metadata::{AuthSchemaMetadata, NestedRequirements, Requirement};
pub use provider::{AsyncAuthFn, AuthProvider, BoxAuthProvider, DenyByDefault};
pub use registry::{AuthToolDef, AuthToolRegistry, UnknownToolError};
pub use schema::SchemaShaper;
pub use server::{Authorized, AuthorizedServer, NoAuth, ReadyToServe};

// Re-export the derive macro
pub use mcp_authorization_macros::AuthSchema;

/// The rmcp version this crate is built against. rmcp types appear in this
/// crate's API, so use this re-export (or the same version) to avoid two
/// copies of rmcp in your dependency graph.
pub use rmcp;

/// The schemars version this crate is built against.
pub use schemars;

/// Paths used by `#[derive(AuthSchema)]`'s generated code. Not public API.
#[doc(hidden)]
pub mod __private {
    pub use crate::nested::{Probe, ViaMetadata, ViaNothing};
    pub use schemars;
}
