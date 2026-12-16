//! `#[derive(AuthSchema)]` inputs that must not compile: each would otherwise
//! leave a field the author meant to gate visible to everyone.
//!
//! A malformed `#[requires]`:
//!
//! ```compile_fail
//! #[derive(mcp_authorization::AuthSchema)]
//! struct Input {
//!     #[requires(1)] // neither a capability type nor a string
//!     secret: Option<String>,
//! }
//! ```
//!
//! A misspelled capability type:
//!
//! ```compile_fail
//! use mcp_authorization::Capability;
//! struct BackwardRouting;
//! impl Capability for BackwardRouting { const NAME: &'static str = "backward_routing"; }
//!
//! #[derive(mcp_authorization::AuthSchema)]
//! struct Input {
//!     #[requires(BackwardRoutnig)]
//!     stage_id: Option<String>,
//! }
//! ```
//!
//! A type that is not a `Capability`:
//!
//! ```compile_fail
//! #[derive(mcp_authorization::AuthSchema)]
//! struct Input {
//!     #[requires(String)]
//!     stage_id: Option<String>,
//! }
//! ```
//!
//! `#[requires]` on a tuple field:
//!
//! ```compile_fail
//! #[derive(mcp_authorization::AuthSchema)]
//! struct Input(#[requires("admin")] Option<String>);
//! ```
//!
//! `#[requires]` on a flattened field:
//!
//! ```compile_fail
//! #[derive(mcp_authorization::AuthSchema)]
//! struct Input {
//!     #[serde(flatten)]
//!     #[requires("admin")]
//!     extra: std::collections::HashMap<String, String>,
//! }
//! ```
//!
//! `#[requires]` on a field inside an enum variant:
//!
//! ```compile_fail
//! #[derive(mcp_authorization::AuthSchema)]
//! enum Output {
//!     Ok { #[requires("admin")] detail: String },
//! }
//! ```
//!
//! An unknown `rename_all` rule:
//!
//! ```compile_fail
//! #[derive(mcp_authorization::AuthSchema)]
//! #[serde(rename_all = "Train-Case")]
//! struct Input {
//!     #[requires("admin")]
//!     secret: Option<String>,
//! }
//! ```
//!
//! `#[requires]` on a variant of an untagged enum, whose schema has no names:
//!
//! ```compile_fail
//! #[derive(mcp_authorization::AuthSchema)]
//! #[serde(untagged)]
//! enum Output {
//!     Plain(String),
//!     #[requires("admin")]
//!     Detailed { id: String },
//! }
//! ```
//!
//! `#[sensitive]` with an argument (it never gates):
//!
//! ```compile_fail
//! #[derive(mcp_authorization::AuthSchema)]
//! struct Input {
//!     #[sensitive(admin)]
//!     ssn: String,
//! }
//! ```
//!
//! `#[sensitive]` on a unit variant, which carries no data:
//!
//! ```compile_fail
//! #[derive(mcp_authorization::AuthSchema)]
//! enum Output {
//!     #[sensitive]
//!     Nothing,
//! }
//! ```
