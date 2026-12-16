//! OAuth 2.1 resource-server support (feature `oauth`, off by default).
//!
//! The resource-server half of [MCP authorization]: a bearer-token layer that
//! turns a validated access token into the request's
//! [`AuthContext`](crate::AuthContext).
//!
//! Enabling the feature adds these types; it does not change how a server
//! behaves until you put [`OAuthLayer`] in front of your HTTP service and
//! mount [`MetadataService`]. You also need an authorization server that
//! issues JWT access tokens for your server's URI — this module validates
//! tokens, it never issues them. stdio servers have no HTTP request to carry
//! a token, so OAuth applies to HTTP transports only.
//!
//! - [`OAuthLayer`] — a tower layer for rmcp's `StreamableHttpService` (or any
//!   HTTP service). It validates `Authorization: Bearer <jwt>` against the
//!   authorization server's JWKS: signature, issuer, **audience** (this
//!   server's canonical URI, RFC 8707 — tokens minted for another resource
//!   are rejected), expiry and not-before. A valid token's scopes (or
//!   whatever [`OAuthConfig::capabilities_from`] maps) become the
//!   `AuthContext`, which `.deny_by_default()` then finds. A missing or invalid
//!   token gets `401` with a `WWW-Authenticate` challenge pointing at the
//!   protected resource metadata, which is how MCP clients discover where to
//!   log in; a token lacking a required scope gets `403 insufficient_scope`.
//! - [`MetadataService`] — serves the RFC 9728 protected resource metadata
//!   document at [`OAuthConfig::metadata_path`].
//! - [`KeySource`] — where verification keys come from: [`StaticKeys`], or
//!   [`RemoteJwks`] (feature `oauth`; not in `oauth-verify`), which fetches and caches the
//!   issuer's JWKS and refetches when a token names an unknown key (rotation).
//!
//! The authorization server itself (Auth0, Keycloak, Entra ID, ...) is
//! external: this crate never issues tokens, and never passes them on.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use mcp_authorization::oauth::{MetadataService, OAuthConfig, OAuthLayer, RemoteJwks};
//!
//! let keys = RemoteJwks::discover("https://auth.example.com").await?;
//! let oauth = OAuthConfig::new("https://auth.example.com", "https://mcp.example.com/mcp", keys)
//!     .scopes_supported(["manage_workflows", "backward_routing"]);
//!
//! // let mcp = StreamableHttpService::new(move || Ok(server.clone()), ..);
//! // let app = axum::Router::new()
//! //     .route_service("/mcp", OAuthLayer::new(oauth.clone()).layer(mcp))
//! //     .route_service(&oauth.metadata_path(), MetadataService::new(&oauth));
//! # Ok(()) }
//! ```
//!
//! [MCP authorization]: https://modelcontextprotocol.io/specification/draft/basic/authorization

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::AuthContext;
use bytes::Bytes;
use http::{header, HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::Full;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[cfg(feature = "oauth")]
mod remote;
#[cfg(feature = "oauth")]
pub use remote::RemoteJwks;

pub use jsonwebtoken;

/// The boxed future returned by [`KeySource`] and [`TokenVerifier`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// --- keys -------------------------------------------------------------------

/// A key source failed (e.g. the JWKS endpoint was unreachable).
#[derive(Debug, Clone)]
pub struct KeyError(pub String);

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "verification keys unavailable: {}", self.0)
    }
}

impl std::error::Error for KeyError {}

/// Where token verification keys come from.
pub trait KeySource: Send + Sync {
    /// The current key set. `refresh` asks for a fresh copy because a token
    /// named a key id that is not in the cached set (the issuer may have
    /// rotated keys); a source may ignore it, e.g. to rate-limit fetches.
    fn jwks(&self, refresh: bool) -> BoxFuture<'_, Result<Arc<JwkSet>, KeyError>>;
}

/// A fixed key set.
#[derive(Debug, Clone)]
pub struct StaticKeys(Arc<JwkSet>);

impl StaticKeys {
    pub fn new(keys: JwkSet) -> Self {
        Self(Arc::new(keys))
    }

    /// Parse a JWKS document (`{"keys": [...]}`).
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        Ok(Self::new(serde_json::from_str(json)?))
    }
}

impl KeySource for StaticKeys {
    fn jwks(&self, _refresh: bool) -> BoxFuture<'_, Result<Arc<JwkSet>, KeyError>> {
        let keys = self.0.clone();
        Box::pin(async move { Ok(keys) })
    }
}

// --- claims -----------------------------------------------------------------

/// The claims of a validated access token. Inserted into the request's
/// extensions next to the `AuthContext`, for handlers that need e.g. `sub`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    pub exp: u64,
    /// Every other claim (`aud`, `scope`, `client_id`, custom claims, ...).
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

impl Claims {
    /// The granted scopes: the space-delimited `scope` claim (RFC 9068), and
    /// `scp` as either a space-delimited string or an array (as some
    /// providers issue).
    pub fn scopes(&self) -> Vec<&str> {
        let mut scopes = Vec::new();
        for key in ["scope", "scp"] {
            match self.other.get(key) {
                Some(Value::String(s)) => scopes.extend(s.split_whitespace()),
                Some(Value::Array(items)) => scopes.extend(items.iter().filter_map(Value::as_str)),
                _ => {}
            }
        }
        scopes
    }
}

// --- verifiers --------------------------------------------------------------

/// What a validated bearer token grants.
///
/// The layer turns `capabilities` into the request's
/// [`AuthContext`](crate::AuthContext), checks `scopes` against
/// [`OAuthConfig::require_scopes`], and inserts `extensions` into the request —
/// e.g. the user id, for handlers that need to know who is calling.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Verified {
    pub capabilities: Vec<String>,
    pub scopes: Vec<String>,
    pub extensions: http::Extensions,
}

impl Verified {
    pub fn new(capabilities: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            capabilities: capabilities.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// The scopes the token was granted.
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// A value to insert into the request's extensions.
    pub fn with_extension<T: Clone + Send + Sync + 'static>(mut self, value: T) -> Self {
        self.extensions.insert(value);
        self
    }
}

/// Validates a bearer token.
///
/// [`OAuthConfig::new`] uses the built-in JWT verifier (JWKS signature, issuer,
/// audience, expiry). Implement this for anything else — e.g. opaque tokens
/// issued by your own authorization server and looked up in a database, or
/// API keys — and pass it to [`OAuthConfig::with_verifier`].
///
/// Return [`TokenError::Invalid`] for a token that is unknown, expired or
/// revoked (the client gets `401 invalid_token` and re-authenticates), and
/// [`TokenError::Unavailable`] when the backing store cannot be reached
/// (`503`, not the client's fault).
pub trait TokenVerifier: Send + Sync {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Verified, TokenError>>;
}

// --- configuration ----------------------------------------------------------

type CapabilityMap = dyn Fn(&Claims) -> Vec<String> + Send + Sync;

/// What the layer accepts and how tokens become capabilities.
#[derive(Clone)]
pub struct OAuthConfig {
    issuer: String,
    resource: String,
    metadata_url: String,
    keys: Option<Arc<dyn KeySource>>,
    verifier: Option<Arc<dyn TokenVerifier>>,
    algorithms: Vec<Algorithm>,
    leeway: u64,
    capabilities: Arc<CapabilityMap>,
    required_scopes: Vec<String>,
    scopes_supported: Vec<String>,
    allow_anonymous: bool,
}

impl fmt::Debug for OAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthConfig")
            .field("issuer", &self.issuer)
            .field("resource", &self.resource)
            .field("metadata_url", &self.metadata_url)
            .field("algorithms", &self.algorithms)
            .field("required_scopes", &self.required_scopes)
            .field("allow_anonymous", &self.allow_anonymous)
            .finish_non_exhaustive()
    }
}

impl OAuthConfig {
    /// Accept tokens from `issuer` whose audience is `resource` — this MCP
    /// server's canonical URI, e.g. `https://mcp.example.com/mcp`.
    ///
    /// Defaults: asymmetric algorithms only (RS/PS/ES/EdDSA; never HMAC, which
    /// a published JWKS cannot safely verify), 30 s clock leeway, each granted
    /// scope becomes a capability of the same name, no required scopes, and
    /// requests without a token are rejected.
    pub fn new(
        issuer: impl Into<String>,
        resource: impl Into<String>,
        keys: impl KeySource + 'static,
    ) -> Self {
        let resource = resource.into();
        Self {
            issuer: issuer.into(),
            metadata_url: default_metadata_url(&resource),
            resource,
            keys: Some(Arc::new(keys)),
            verifier: None,
            algorithms: vec![
                Algorithm::RS256,
                Algorithm::RS384,
                Algorithm::RS512,
                Algorithm::PS256,
                Algorithm::PS384,
                Algorithm::PS512,
                Algorithm::ES256,
                Algorithm::ES384,
                Algorithm::EdDSA,
            ],
            leeway: 30,
            capabilities: Arc::new(|claims: &Claims| {
                claims.scopes().into_iter().map(str::to_owned).collect()
            }),
            required_scopes: Vec::new(),
            scopes_supported: Vec::new(),
            allow_anonymous: false,
        }
    }

    /// Validate tokens with `verifier` instead of as JWTs — e.g. opaque tokens
    /// issued by your own authorization server at `authorization_server`.
    /// Everything else (challenges, scopes, anonymous access, metadata) works
    /// as with [`new`](Self::new); the JWT-only settings
    /// ([`algorithms`](Self::algorithms), [`leeway`](Self::leeway),
    /// [`capabilities_from`](Self::capabilities_from)) do not apply.
    pub fn with_verifier(
        authorization_server: impl Into<String>,
        resource: impl Into<String>,
        verifier: impl TokenVerifier + 'static,
    ) -> Self {
        let mut config = Self::new(
            authorization_server,
            resource,
            StaticKeys::new(JwkSet { keys: Vec::new() }),
        );
        config.keys = None;
        config.verifier = Some(Arc::new(verifier));
        config
    }

    /// The protected resource metadata URL the challenges point at.
    pub fn resource_metadata_url(&self) -> &str {
        &self.metadata_url
    }

    /// The `WWW-Authenticate` value for a request that needs a token, for
    /// handlers that answer some operations anonymously and challenge only the
    /// gated ones themselves (with [`allow_anonymous`](Self::allow_anonymous)).
    pub fn www_authenticate(&self) -> String {
        format!("Bearer resource_metadata=\"{}\"", quote(&self.metadata_url))
    }

    /// Map a validated token's claims to capability names (default: its
    /// scopes). E.g. roles from a custom claim, or scopes renamed.
    pub fn capabilities_from(
        mut self,
        map: impl Fn(&Claims) -> Vec<String> + Send + Sync + 'static,
    ) -> Self {
        self.capabilities = Arc::new(map);
        self
    }

    /// Scopes every token must carry, else `403 insufficient_scope`.
    pub fn require_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.required_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Scopes advertised in the protected resource metadata.
    pub fn scopes_supported(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes_supported = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Let requests without a token through, with no `AuthContext` (so
    /// `.deny_by_default()` gives them the least-privileged view). A token
    /// that is present but invalid is still rejected.
    pub fn allow_anonymous(mut self, allow: bool) -> Self {
        self.allow_anonymous = allow;
        self
    }

    /// The accepted signature algorithms.
    pub fn algorithms(mut self, algorithms: impl IntoIterator<Item = Algorithm>) -> Self {
        self.algorithms = algorithms.into_iter().collect();
        self
    }

    /// Clock-skew leeway for `exp` / `nbf`, in seconds.
    pub fn leeway(mut self, seconds: u64) -> Self {
        self.leeway = seconds;
        self
    }

    /// Where the protected resource metadata is served (default: the RFC 9728
    /// well-known URL for `resource`).
    pub fn metadata_url(mut self, url: impl Into<String>) -> Self {
        self.metadata_url = url.into();
        self
    }

    /// The path part of the metadata URL, for mounting [`MetadataService`].
    pub fn metadata_path(&self) -> String {
        split_origin(&self.metadata_url).1.to_owned()
    }

    /// The RFC 9728 protected resource metadata document.
    pub fn protected_resource_metadata(&self) -> ProtectedResourceMetadata {
        ProtectedResourceMetadata {
            resource: self.resource.clone(),
            authorization_servers: vec![self.issuer.clone()],
            scopes_supported: self.scopes_supported.clone(),
            bearer_methods_supported: vec!["header".into()],
        }
    }

    /// Validate `token` as a JWT and return its claims. (With
    /// [`with_verifier`](Self::with_verifier) there are no JWT keys, and every
    /// token is invalid here.)
    pub async fn verify(&self, token: &str) -> Result<Claims, TokenError> {
        let header = jsonwebtoken::decode_header(token).map_err(TokenError::invalid)?;
        if !self.algorithms.contains(&header.alg) {
            return Err(TokenError::Invalid(format!(
                "algorithm {:?} is not accepted",
                header.alg
            )));
        }
        let mut key = self.find_key(header.kid.as_deref(), false).await?;
        if key.is_none() {
            key = self.find_key(header.kid.as_deref(), true).await?;
        }
        let jwk = key.ok_or_else(|| TokenError::Invalid("unknown signing key".into()))?;
        if let Some(alg) = &jwk.common.key_algorithm {
            if alg.to_string() != format!("{:?}", header.alg) {
                return Err(TokenError::Invalid(
                    "token algorithm does not match its key".into(),
                ));
            }
        }
        let key = DecodingKey::from_jwk(&jwk).map_err(TokenError::invalid)?;

        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.resource]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = self.leeway;
        jsonwebtoken::decode::<Claims>(token, &key, &validation)
            .map(|data| data.claims)
            .map_err(TokenError::invalid)
    }

    async fn find_key(
        &self,
        kid: Option<&str>,
        refresh: bool,
    ) -> Result<Option<jsonwebtoken::jwk::Jwk>, TokenError> {
        let Some(keys) = &self.keys else {
            return Ok(None);
        };
        let keys = keys.jwks(refresh).await.map_err(TokenError::Keys)?;
        Ok(match kid {
            Some(kid) => keys.find(kid).cloned(),
            // No `kid`: only unambiguous with a single key.
            None if keys.keys.len() == 1 => keys.keys.first().cloned(),
            None => None,
        })
    }

    /// Authenticate a request's headers: `Ok(None)` for an allowed anonymous
    /// request.
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Option<Verified>, Challenge> {
        let Some(token) = bearer_token(headers) else {
            return if self.allow_anonymous {
                Ok(None)
            } else {
                Err(Challenge::Missing)
            };
        };
        let verified = match &self.verifier {
            Some(verifier) => verifier.verify(token).await,
            None => self.verify(token).await.map(|claims| {
                Verified::new((self.capabilities)(&claims))
                    .with_scopes(claims.scopes())
                    .with_extension(claims)
            }),
        }
        .map_err(|err| match err {
            TokenError::Invalid(reason) => Challenge::Invalid(reason),
            TokenError::Keys(_) | TokenError::Unavailable(_) => Challenge::Unavailable,
        })?;
        let missing = self
            .required_scopes
            .iter()
            .any(|s| !verified.scopes.contains(s));
        if missing {
            return Err(Challenge::InsufficientScope(self.required_scopes.clone()));
        }
        Ok(Some(verified))
    }
}

/// Why a token was not accepted.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum TokenError {
    /// Malformed, badly signed, expired, revoked, unknown, or for another
    /// issuer / audience: `401 invalid_token`.
    Invalid(String),
    /// The keys to check it could not be obtained: `503`.
    Keys(KeyError),
    /// A [`TokenVerifier`]'s backing store could not be reached: `503`.
    Unavailable(String),
}

impl TokenError {
    /// [`TokenError::Invalid`] with a reason.
    pub fn invalid_because(reason: impl Into<String>) -> Self {
        Self::Invalid(reason.into())
    }
}

impl TokenError {
    fn invalid(err: impl fmt::Display) -> Self {
        Self::Invalid(err.to_string())
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "invalid token: {reason}"),
            Self::Keys(err) => err.fmt(f),
            Self::Unavailable(reason) => write!(f, "token verification unavailable: {reason}"),
        }
    }
}

impl std::error::Error for TokenError {}

/// `Authorization: Bearer <token>` (scheme case-insensitive). Tokens in query
/// strings are not accepted (the MCP spec forbids them).
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then(|| token.trim())
}

/// `https://host/path` → (`https://host`, `/path`).
fn split_origin(url: &str) -> (&str, &str) {
    let start = url.find("://").map_or(0, |i| i + 3);
    match url[start..].find('/') {
        Some(i) => url.split_at(start + i),
        None => (url, ""),
    }
}

/// RFC 9728 §3.1: the well-known suffix goes between the host and the path.
fn default_metadata_url(resource: &str) -> String {
    let (origin, path) = split_origin(resource);
    let path = path.trim_end_matches('/');
    format!("{origin}/.well-known/oauth-protected-resource{path}")
}

// --- the layer --------------------------------------------------------------

/// A rejected request.
enum Challenge {
    Missing,
    Invalid(String),
    InsufficientScope(Vec<String>),
    /// Keys could not be fetched: not the client's fault, so no challenge.
    Unavailable,
}

fn quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

impl Challenge {
    fn into_response<B: Default>(self, config: &OAuthConfig) -> Response<B> {
        let mut challenge = format!(
            "Bearer resource_metadata=\"{}\"",
            quote(&config.metadata_url)
        );
        let status = match &self {
            // RFC 6750 §3.1: no error code when no credentials were sent.
            Self::Missing => StatusCode::UNAUTHORIZED,
            Self::Invalid(reason) => {
                challenge.push_str(&format!(
                    ", error=\"invalid_token\", error_description=\"{}\"",
                    quote(reason)
                ));
                StatusCode::UNAUTHORIZED
            }
            Self::InsufficientScope(scopes) => {
                challenge.push_str(&format!(
                    ", error=\"insufficient_scope\", scope=\"{}\"",
                    quote(&scopes.join(" "))
                ));
                StatusCode::FORBIDDEN
            }
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        };
        let mut response = Response::new(B::default());
        *response.status_mut() = status;
        if !matches!(self, Self::Unavailable) {
            if let Ok(value) = HeaderValue::from_str(&challenge) {
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, value);
            }
        }
        response
    }
}

/// Validates bearer tokens and inserts the resulting
/// [`AuthContext`](crate::AuthContext) (and, for JWTs, the [`Claims`]; for a
/// [`TokenVerifier`], its [`Verified::extensions`]) into the request's
/// extensions. See the [crate docs](crate).
#[derive(Clone, Debug)]
pub struct OAuthLayer {
    config: Arc<OAuthConfig>,
}

impl OAuthLayer {
    pub fn new(config: OAuthConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    /// Wrap `service` (same as `tower::Layer::layer`).
    pub fn layer<S>(&self, service: S) -> OAuthService<S> {
        tower_layer::Layer::layer(self, service)
    }
}

impl<S> tower_layer::Layer<S> for OAuthLayer {
    type Service = OAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OAuthService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// The service produced by [`OAuthLayer`].
#[derive(Clone, Debug)]
pub struct OAuthService<S> {
    inner: S,
    config: Arc<OAuthConfig>,
}

impl<S, B, ResBody> tower_service::Service<Request<B>> for OAuthService<S>
where
    S: tower_service::Service<Request<B>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send,
    B: Send + 'static,
    ResBody: Default,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Response<ResBody>, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        // Take the service that was driven to readiness; leave a clone.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let config = self.config.clone();
        Box::pin(async move {
            // Whatever the outcome, nothing upstream may have smuggled in an
            // identity of its own.
            request.extensions_mut().remove::<AuthContext>();
            match config.authenticate(request.headers()).await {
                Ok(Some(verified)) => {
                    let Verified {
                        capabilities,
                        extensions,
                        ..
                    } = verified;
                    request.extensions_mut().extend(extensions);
                    // After the verifier's extensions: it cannot set its own.
                    request
                        .extensions_mut()
                        .insert(AuthContext::new(capabilities));
                    inner.call(request).await
                }
                Ok(None) => inner.call(request).await,
                Err(challenge) => Ok(challenge.into_response(&config)),
            }
        })
    }
}

// --- protected resource metadata --------------------------------------------

/// The RFC 9728 protected resource metadata document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    pub bearer_methods_supported: Vec<String>,
}

/// Serves [`OAuthConfig::protected_resource_metadata`] as JSON; mount it at
/// [`OAuthConfig::metadata_path`].
#[derive(Clone, Debug)]
pub struct MetadataService {
    body: Bytes,
}

impl MetadataService {
    pub fn new(config: &OAuthConfig) -> Self {
        let body =
            serde_json::to_vec(&config.protected_resource_metadata()).expect("metadata serializes");
        Self { body: body.into() }
    }
}

impl<B> tower_service::Service<Request<B>> for MetadataService {
    type Response = Response<Full<Bytes>>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<B>) -> Self::Future {
        let mut response = Response::new(Full::new(self.body.clone()));
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        std::future::ready(Ok(response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_url_follows_rfc_9728() {
        assert_eq!(
            default_metadata_url("https://mcp.example.com/mcp"),
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
        );
        assert_eq!(
            default_metadata_url("https://mcp.example.com"),
            "https://mcp.example.com/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            default_metadata_url("https://mcp.example.com/"),
            "https://mcp.example.com/.well-known/oauth-protected-resource"
        );
    }

    #[test]
    fn bearer_parsing() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer_token(&headers), None);
        headers.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), None);
        headers.insert(header::AUTHORIZATION, "bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), Some("abc"));
        headers.insert(header::AUTHORIZATION, "Bearer ".parse().unwrap());
        assert_eq!(bearer_token(&headers), None);
    }

    #[test]
    fn scopes_from_scope_and_scp() {
        let claims: Claims = serde_json::from_value(serde_json::json!({
            "iss": "i", "exp": 1, "scope": "a b", "scp": ["c"],
        }))
        .unwrap();
        assert_eq!(claims.scopes(), ["a", "b", "c"]);
    }
}
