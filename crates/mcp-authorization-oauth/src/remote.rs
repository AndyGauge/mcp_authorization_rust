//! A JWKS fetched over HTTPS and cached.

use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;
use tokio::sync::Mutex;

use crate::{BoxFuture, KeyError, KeySource};

/// The issuer's JWKS, fetched on first use and cached for
/// [`ttl`](Self::ttl) (default 1 h). A token naming an unknown key id triggers
/// a refetch (key rotation), at most once per
/// [`min_refresh_interval`](Self::min_refresh_interval) (default 30 s) so
/// tokens with made-up key ids cannot hammer the issuer. If a refetch fails,
/// the last good key set keeps being used.
#[derive(Debug)]
pub struct RemoteJwks {
    url: String,
    client: reqwest::Client,
    ttl: Duration,
    min_refresh_interval: Duration,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    keys: Option<Arc<JwkSet>>,
    fetched_at: Option<Instant>,
}

impl RemoteJwks {
    /// Fetch keys from `jwks_uri`.
    pub fn new(jwks_uri: impl Into<String>) -> Self {
        Self::with_client(jwks_uri, reqwest::Client::new())
    }

    pub fn with_client(jwks_uri: impl Into<String>, client: reqwest::Client) -> Self {
        Self {
            url: jwks_uri.into(),
            client,
            ttl: Duration::from_secs(3600),
            min_refresh_interval: Duration::from_secs(30),
            state: Mutex::default(),
        }
    }

    /// Find `jwks_uri` in the issuer's authorization server metadata
    /// (RFC 8414 `/.well-known/oauth-authorization-server`, falling back to
    /// OpenID Connect discovery).
    pub async fn discover(issuer: &str) -> Result<Self, KeyError> {
        let client = reqwest::Client::new();
        let issuer = issuer.trim_end_matches('/');
        let mut last_error = String::new();
        for path in [
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ] {
            let url = format!("{issuer}{path}");
            match fetch_json::<serde_json::Value>(&client, &url).await {
                Ok(metadata) => {
                    if let Some(jwks_uri) = metadata.get("jwks_uri").and_then(|v| v.as_str()) {
                        return Ok(Self::with_client(jwks_uri, client));
                    }
                    last_error = format!("{url} has no jwks_uri");
                }
                Err(err) => last_error = err.0,
            }
        }
        Err(KeyError(last_error))
    }

    /// How long a fetched key set is used before refetching.
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// The minimum time between refetches triggered by unknown key ids.
    pub fn min_refresh_interval(mut self, interval: Duration) -> Self {
        self.min_refresh_interval = interval;
        self
    }
}

async fn fetch_json<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
) -> Result<T, KeyError> {
    let response = client
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| KeyError(format!("{url}: {e}")))?;
    response
        .json()
        .await
        .map_err(|e| KeyError(format!("{url}: {e}")))
}

impl KeySource for RemoteJwks {
    fn jwks(&self, refresh: bool) -> BoxFuture<'_, Result<Arc<JwkSet>, KeyError>> {
        Box::pin(async move {
            // One fetch at a time; concurrent callers wait and reuse it.
            let mut state = self.state.lock().await;
            let age = state.fetched_at.map(|at| at.elapsed());
            let due = match (age, &state.keys) {
                (None, _) | (_, None) => true,
                (Some(age), Some(_)) if age >= self.ttl => true,
                (Some(age), Some(_)) => refresh && age >= self.min_refresh_interval,
            };
            if due {
                match fetch_json::<JwkSet>(&self.client, &self.url).await {
                    Ok(keys) => {
                        state.keys = Some(Arc::new(keys));
                        state.fetched_at = Some(Instant::now());
                    }
                    // Keep serving the last good set rather than failing closed
                    // on a transient outage of the issuer.
                    Err(err) if state.keys.is_none() => return Err(err),
                    Err(_) => state.fetched_at = Some(Instant::now()),
                }
            }
            Ok(state.keys.clone().expect("fetched above"))
        })
    }
}
