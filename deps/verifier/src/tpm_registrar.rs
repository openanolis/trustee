// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0

//! Shared keylime registrar client for the TPM-family verifiers.
//!
//! The registrar binding check (confirming that the EK/AK carried in the
//! evidence matches what the keylime registrar recorded for a given agent UUID)
//! used to build a brand-new HTTP client and perform two *blocking, serial*
//! HTTPS round-trips to the registrar on **every** attestation. Under load this
//! turned attestation throughput into a hostage of the registrar (a low-concurrency,
//! DB-backed service) while leaving the AS itself idle on CPU.
//!
//! This module removes that per-request cost by:
//!   * reusing a single process-wide [`reqwest::Client`] so TCP connections and
//!     TLS sessions are pooled instead of re-established on every call,
//!   * caching the registrar API version per registrar URL, and
//!   * caching the per-UUID registrar `results` object with a TTL,
//!   * canonicalizing UUIDs before building the registrar request path,
//!
//! so repeated attestations for the same agent no longer touch the registrar.
//!
//! Caching the registrar data does **not** weaken the binding check: each
//! verifier still compares the returned EK/AK material against the evidence it
//! is validating. The TTL (overridable via `KEYLIME_REGISTRAR_CACHE_TTL_SECS`,
//! default 120s) bounds how long a stale registration can be trusted after an
//! agent re-registers.

use anyhow::{anyhow, Context, Result};
use reqwest::{redirect::Policy, Certificate, Client, Url};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use uuid::Uuid;

#[cfg(not(all(
    target_arch = "wasm32",
    target_vendor = "unknown",
    target_os = "unknown"
)))]
use std::time::Instant;
#[cfg(all(
    target_arch = "wasm32",
    target_vendor = "unknown",
    target_os = "unknown"
))]
use web_time::Instant;

pub const DEFAULT_KEYLIME_REGISTRAR_URL: &str = "https://127.0.0.1:8991";
const DEFAULT_CACHE_TTL_SECS: u64 = 120;
const CACHE_TTL_ENV: &str = "KEYLIME_REGISTRAR_CACHE_TTL_SECS";
const ALLOW_HTTP_ENV: &str = "TRUSTEE_TPM_ALLOW_INSECURE_HTTP_REGISTRAR";
const REGISTRAR_CA_CERT_ENV: &str = "KEYLIME_REGISTRAR_CA_CERT";

/// Resolve the registrar base URL from `KEYLIME_REGISTRAR_URL`, falling back to
/// the default local address.
pub fn registrar_url() -> String {
    std::env::var("KEYLIME_REGISTRAR_URL")
        .unwrap_or_else(|_| DEFAULT_KEYLIME_REGISTRAR_URL.to_string())
}

fn canonical_agent_id(agent_id: &str) -> String {
    Uuid::parse_str(agent_id)
        .map(|uuid| uuid.to_string())
        .unwrap_or_else(|_| agent_id.to_string())
}

fn cache_ttl() -> Duration {
    let secs = std::env::var(CACHE_TTL_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_CACHE_TTL_SECS);
    Duration::from_secs(secs)
}

struct RegistrarClient {
    http: Client,
    authenticated: bool,
    allow_http: bool,
}

// Only the authenticated mode may make the existing registrar_verified claim.
// This prevents legacy policies from mistaking a plaintext lookup for TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegistrarTrust {
    Unverified,
    Authenticated,
    InsecureHttp,
}

impl RegistrarTrust {
    pub(crate) fn annotate(self, claims: &mut Value) {
        match self {
            Self::Authenticated => claims["registrar_verified"] = Value::Bool(true),
            Self::InsecureHttp => claims["registrar_binding"] = Value::from("insecure-http"),
            Self::Unverified => (),
        }
    }
}

impl RegistrarClient {
    fn trust(&self, registrar: &str) -> Result<RegistrarTrust> {
        let url = Url::parse(registrar).context("Invalid Keylime registrar URL")?;
        if self.authenticated {
            anyhow::ensure!(url.scheme() == "https", "Registrar CA requires HTTPS");
            return Ok(RegistrarTrust::Authenticated);
        }
        if self.allow_http && url.scheme() == "http" {
            return Ok(RegistrarTrust::InsecureHttp);
        }
        Ok(RegistrarTrust::Unverified)
    }
}

/// Set KEYLIME_REGISTRAR_CA_CERT to an operator-trusted PEM CA file to
/// authenticate the registrar. Existing configurations can still retrieve
/// legacy claims, but only a certificate-verified client can vouch for identity.
fn http_client() -> Result<&'static RegistrarClient> {
    static CLIENT: OnceLock<Result<RegistrarClient, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            make_client(
                std::env::var_os(REGISTRAR_CA_CERT_ENV).as_deref(),
                std::env::var(ALLOW_HTTP_ENV).as_deref() == Ok("true"),
            )
            .map_err(|error| error.to_string())
        })
        .as_ref()
        .map_err(|error| anyhow!("{error}"))
}

fn make_client(ca_path: Option<&std::ffi::OsStr>, allow_http: bool) -> Result<RegistrarClient> {
    let mut builder = Client::builder().pool_idle_timeout(Duration::from_secs(90));
    let authenticated = ca_path.is_some();
    let allow_http = allow_http && !authenticated;
    if let Some(path) = ca_path {
        let pem = std::fs::read(path).context("Read Keylime registrar CA certificate")?;
        let certs = Certificate::from_pem_bundle(&pem).context("Parse Keylime registrar CA")?;
        anyhow::ensure!(!certs.is_empty(), "Keylime registrar CA bundle is empty");
        builder = builder
            .tls_certs_only(certs)
            .https_only(true)
            .redirect(Policy::none());
    } else {
        if allow_http {
            log::warn!("{ALLOW_HTTP_ENV} enabled: plaintext Keylime registration is accepted for TPM appraisal. Use only on isolated test networks.");
            builder = builder.redirect(Policy::none());
        }
        builder = builder.danger_accept_invalid_certs(true);
    }
    let http = builder.build().context("Build Keylime registrar client")?;
    Ok(RegistrarClient {
        http,
        authenticated,
        allow_http,
    })
}

fn registrar_endpoint(registrar: &str, segments: &[&str]) -> Result<Url> {
    let mut url = Url::parse(registrar).context("Invalid Keylime registrar URL")?;
    url.path_segments_mut()
        .map_err(|_| anyhow!("Invalid Keylime registrar base URL"))?
        .pop_if_empty()
        .extend(segments.iter().copied());
    Ok(url)
}

struct Timed<T> {
    value: T,
    at: Instant,
}

fn version_cache() -> &'static Mutex<HashMap<String, Timed<String>>> {
    static C: OnceLock<Mutex<HashMap<String, Timed<String>>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

fn results_cache() -> &'static Mutex<HashMap<String, Timed<Value>>> {
    static C: OnceLock<Mutex<HashMap<String, Timed<Value>>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached<T: Clone>(
    cache: &Mutex<HashMap<String, Timed<T>>>,
    key: &str,
    ttl: Duration,
) -> Option<T> {
    let map = cache.lock().expect("registrar cache poisoned");
    map.get(key)
        .filter(|e| e.at.elapsed() < ttl)
        .map(|e| e.value.clone())
}

fn store<T>(cache: &Mutex<HashMap<String, Timed<T>>>, key: String, value: T) {
    cache.lock().expect("registrar cache poisoned").insert(
        key,
        Timed {
            value,
            at: Instant::now(),
        },
    );
}

/// Fetch (with caching) the keylime registrar `results` object for `uuid`.
///
/// On a cache hit no HTTPS request is made. On a miss the registrar API version
/// and the agent record are fetched over the shared client and both are cached.
/// The caller must still compare the EK/AK material in the returned object
/// against the evidence being verified.
pub async fn get_agent_results(registrar: &str, uuid: &str) -> Result<Value> {
    let (results, _) = get_agent_results_with_trust(registrar, uuid).await?;
    Ok(results)
}

pub(crate) async fn get_agent_results_with_trust(
    registrar: &str,
    uuid: &str,
) -> Result<(Value, RegistrarTrust)> {
    let client = http_client()?;
    let trust = client.trust(registrar)?;
    let ttl = cache_ttl();
    // Keylime canonicalizes configured UUIDs with `Uuid::to_string()` before
    // registration. Match that behavior so uppercase UUIDs from older evidence
    // do not query a different, non-existent registrar path.
    let uuid = canonical_agent_id(uuid);
    let key = format!("{registrar}|{uuid}");

    if let Some(results) = cached(results_cache(), &key, ttl) {
        return Ok((results, trust));
    }

    let version = get_version(&client.http, registrar, ttl).await?;
    let endpoint = registrar_endpoint(registrar, &[&format!("v{version}"), "agents", &uuid])?;
    let agent = client
        .http
        .get(endpoint)
        .send()
        .await
        .map_err(|e| anyhow!("fetch agent info: {e}"))?
        .error_for_status()
        .map_err(|e| anyhow!("fetch agent info: {e}"))?
        .json::<Value>()
        .await
        .map_err(|e| anyhow!("parse agent json: {e}"))?;

    let results = agent
        .get("results")
        .ok_or_else(|| anyhow!("Invalid agent results"))?
        .clone();

    store(results_cache(), key, results.clone());
    Ok((results, trust))
}

async fn get_version(client: &Client, registrar: &str, ttl: Duration) -> Result<String> {
    if let Some(version) = cached(version_cache(), registrar, ttl) {
        return Ok(version);
    }

    let ver_resp = client
        .get(registrar_endpoint(registrar, &["version"])?)
        .send()
        .await
        .map_err(|e| anyhow!("fetch registrar version: {e}"))?
        .error_for_status()
        .map_err(|e| anyhow!("fetch registrar version: {e}"))?
        .json::<Value>()
        .await
        .map_err(|e| anyhow!("parse registrar version json: {e}"))?;

    let version = ver_resp
        .get("results")
        .and_then(|v| v.get("current_version"))
        .and_then(|v| {
            v.as_str()
                .map(|s| s.to_string())
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
        .ok_or_else(|| anyhow!("Invalid registrar version response"))?;

    store(version_cache(), registrar.to_string(), version.clone());
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::{canonical_agent_id, make_client, RegistrarTrust};

    #[test]
    fn canonical_agent_id_normalizes_uuid_case() {
        assert_eq!(
            canonical_agent_id("D432FBB3-D2F1-4A97-9EF7-75BD81C00000"),
            "d432fbb3-d2f1-4a97-9ef7-75bd81c00000"
        );
    }

    #[test]
    fn canonical_agent_id_preserves_non_uuid_ids() {
        assert_eq!(canonical_agent_id("custom-agent"), "custom-agent");
    }

    #[test]
    fn legacy_registrar_client_does_not_authenticate_identity() {
        let client = make_client(None, false).unwrap();
        for scheme in ["http", "https"] {
            assert_eq!(
                client.trust(&format!("{scheme}://localhost")).unwrap(),
                RegistrarTrust::Unverified
            );
        }
    }

    #[test]
    fn plaintext_opt_in_is_explicit_and_cannot_assert_tls_identity() {
        let client = make_client(None, true).unwrap();
        assert_eq!(
            client.trust("https://localhost").unwrap(),
            RegistrarTrust::Unverified
        );
        let trust = client.trust("http://localhost").unwrap();
        assert_eq!(trust, RegistrarTrust::InsecureHttp);
        let mut claims = serde_json::json!({});
        trust.annotate(&mut claims);
        assert_eq!(
            claims,
            serde_json::json!({"registrar_binding":"insecure-http"})
        );
        let mut strict = serde_json::json!({});
        RegistrarTrust::Authenticated.annotate(&mut strict);
        assert_eq!(strict, serde_json::json!({"registrar_verified":true}));
    }

    #[test]
    fn unreadable_registrar_ca_does_not_fall_back_to_legacy_client() {
        let invalid_path = std::ffi::OsStr::new("");
        let result = make_client(Some(invalid_path), true);
        assert!(result.is_err());
    }
}
