//! How a request's [`AuthContext`] is produced.
//!
//! The crate's job is schema shaping *given* an `AuthContext`. **Where** that
//! context comes from — a JWT header, a stdio/dev default, a database lookup —
//! is the integrator's concern, and it's a *runtime* one: the same binary might
//! serve stdio in dev and HTTP in prod. So it's a trait / closure seam, not a
//! cargo feature.
//!
//! An [`AuthProvider`] never fails: there is no "missing context" error path.
//! Absence of a context resolves to [`AuthContext::empty`] (deny-by-default),
//! which is both safe (least privilege) and ergonomic (stdio just works).
//! Rejecting a request outright (e.g. HTTP 401 for a bad token) belongs in the
//! transport layer, before the request reaches the MCP server.

use std::future::{ready, Future};
use std::pin::Pin;

use rmcp::service::{RequestContext, RoleServer};

use crate::capability::AuthContext;

/// Resolves the [`AuthContext`] for a single request.
///
/// Resolution is async, so a provider can await a database lookup or a token
/// introspection call. Implement it directly, or use one of:
///
/// - a plain closure `Fn(&RequestContext<RoleServer>) -> AuthContext` (blanket
///   impl, for synchronous sources);
/// - [`AsyncAuthFn`], wrapping a closure that returns a future;
/// - [`BoxAuthProvider`], to choose a provider at runtime.
///
/// ```
/// use mcp_authorization::{AuthContext, AuthProvider};
/// use rmcp::service::{RequestContext, RoleServer};
///
/// struct FromDatabase;
///
/// impl AuthProvider for FromDatabase {
///     async fn auth_for(&self, _ctx: &RequestContext<RoleServer>) -> AuthContext {
///         // let caps = db.permissions_for(user_id).await;
///         AuthContext::new(["manage_workflows"])
///     }
/// }
/// ```
pub trait AuthProvider: Send + Sync {
    fn auth_for<'a>(
        &'a self,
        ctx: &'a RequestContext<RoleServer>,
    ) -> impl Future<Output = AuthContext> + Send + 'a;
}

/// The default provider: use an [`AuthContext`] that was injected into the
/// request if one is present; otherwise resolve to [`AuthContext::empty`]
/// (deny-by-default).
///
/// It looks in `RequestContext::extensions`, and — with the `http` feature (on
/// by default) — in the extensions of the HTTP request, where tower/axum
/// middleware puts it: rmcp's streamable HTTP transport exposes the request as
/// [`http::request::Parts`] in the context's extensions, so a value a layer
/// inserted into the request is found at `parts.extensions`.
///
/// This is what [`AuthorizedServer::deny_by_default`](crate::AuthorizedServer::deny_by_default)
/// installs. Over stdio (no middleware) it yields the least-privileged view
/// rather than erroring; behind HTTP middleware that inserts an `AuthContext`,
/// it picks that up.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyByDefault;

impl AuthProvider for DenyByDefault {
    fn auth_for(
        &self,
        ctx: &RequestContext<RoleServer>,
    ) -> impl Future<Output = AuthContext> + Send {
        ready(injected(ctx).cloned().unwrap_or_else(AuthContext::empty))
    }
}

/// The `AuthContext` injected into the request, if any.
fn injected(ctx: &RequestContext<RoleServer>) -> Option<&AuthContext> {
    if let Some(auth) = ctx.extensions.get::<AuthContext>() {
        return Some(auth);
    }
    #[cfg(feature = "http")]
    if let Some(parts) = ctx.extensions.get::<http::request::Parts>() {
        return parts.extensions.get::<AuthContext>();
    }
    None
}

impl<F> AuthProvider for F
where
    F: Fn(&RequestContext<RoleServer>) -> AuthContext + Send + Sync,
{
    fn auth_for(
        &self,
        ctx: &RequestContext<RoleServer>,
    ) -> impl Future<Output = AuthContext> + Send {
        ready(self(ctx))
    }
}

/// An [`AuthProvider`] from a closure that returns a future.
///
/// The future cannot borrow the `RequestContext`; copy what it needs (a header,
/// a user id) out of the context before the `async` block:
///
/// ```ignore
/// AuthorizedServer::new(handler).with_auth(AsyncAuthFn(|ctx: &RequestContext<RoleServer>| {
///     let user = user_id_from(ctx);
///     async move { AuthContext::new(db.permissions_for(user).await) }
/// }))
/// ```
#[derive(Debug, Clone, Copy)]
pub struct AsyncAuthFn<F>(pub F);

impl<F, Fut> AuthProvider for AsyncAuthFn<F>
where
    F: Fn(&RequestContext<RoleServer>) -> Fut + Send + Sync,
    Fut: Future<Output = AuthContext> + Send + 'static,
{
    fn auth_for(
        &self,
        ctx: &RequestContext<RoleServer>,
    ) -> impl Future<Output = AuthContext> + Send {
        (self.0)(ctx)
    }
}

type BoxedAuthFuture<'a> = Pin<Box<dyn Future<Output = AuthContext> + Send + 'a>>;

trait DynAuthProvider: Send + Sync {
    fn auth_for_boxed<'a>(&'a self, ctx: &'a RequestContext<RoleServer>) -> BoxedAuthFuture<'a>;
}

impl<P: AuthProvider> DynAuthProvider for P {
    fn auth_for_boxed<'a>(&'a self, ctx: &'a RequestContext<RoleServer>) -> BoxedAuthFuture<'a> {
        Box::pin(self.auth_for(ctx))
    }
}

/// A type-erased [`AuthProvider`], for choosing the provider at runtime:
///
/// ```
/// use mcp_authorization::{AuthContext, BoxAuthProvider, DenyByDefault};
/// use rmcp::service::{RequestContext, RoleServer};
///
/// let dev = std::env::var("DEV").is_ok();
/// let provider = if dev {
///     BoxAuthProvider::new(|_: &RequestContext<RoleServer>| AuthContext::new(["admin"]))
/// } else {
///     BoxAuthProvider::new(DenyByDefault)
/// };
/// ```
pub struct BoxAuthProvider(Box<dyn DynAuthProvider>);

impl BoxAuthProvider {
    pub fn new(provider: impl AuthProvider + 'static) -> Self {
        Self(Box::new(provider))
    }
}

impl std::fmt::Debug for BoxAuthProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoxAuthProvider")
    }
}

impl AuthProvider for BoxAuthProvider {
    fn auth_for<'a>(
        &'a self,
        ctx: &'a RequestContext<RoleServer>,
    ) -> impl Future<Output = AuthContext> + Send + 'a {
        self.0.auth_for_boxed(ctx)
    }
}
