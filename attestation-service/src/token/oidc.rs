// Copyright (c) 2023 by Alibaba.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

//! # OIDC Token Broker
//!
//! This is an implementation of Token Broker that uses OPA for
//! policy evaluation.

use anyhow::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use const_format::concatcp;
use rand::distributions::Alphanumeric;
use rand::{thread_rng, Rng};
use rsa::pkcs1v15::{Signature, SigningKey};
use rsa::signature::Signer;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use serde_variant::to_variant_name;
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::policy_engine::PolicyEngine;
use crate::rvps::ReferenceValueResolver;
use crate::token::{AttestationTokenBroker, DEFAULT_TOKEN_WORK_DIR};
use crate::TeeClaims;

use super::signer::SignKeyProvider;
#[cfg(feature = "fs")]
use super::signer_transparency;
use super::{COCO_AS_ISSUER_NAME, DEFAULT_TOKEN_DURATION};

const OIDC_TOKEN_ALG: &str = "RS256";
const DEFAULT_OIDC_AUDIENCE: &str = "sigstore";

const DEFAULT_POLICY_DIR: &str = concatcp!(DEFAULT_TOKEN_WORK_DIR, "/oidc/policies");
pub const DEFAULT_POLICY: &str = include_str!("oidc_default_policy.rego");
pub const DEFAULT_POLICY_ID: &str = "default.rego";

pub use super::signer::SignerConfig;

/// Part 1 — fs-free token-issuance metadata (incl. `oid_config`). The only
/// part the broker holds.
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct TokenBrokerSettings {
    /// The Attestation Results Token duration time (in minutes)
    /// Default: 5 minutes
    #[serde(default = "default_duration")]
    pub duration_min: i64,

    /// the issuer of the token
    #[serde(default = "default_issuer_name")]
    pub issuer_name: String,

    pub oid_config: Option<OpenIDConfig>,
}

impl Default for TokenBrokerSettings {
    fn default() -> Self {
        Self {
            duration_min: default_duration(),
            issuer_name: default_issuer_name(),
            oid_config: None,
        }
    }
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct OpenIDConfig {
    pub issuer: String,

    pub jwks_uri: String,

    #[serde(default = "default_signing_algs")]
    pub id_token_signing_alg_values_supported: Vec<String>,

    #[serde(default = "default_oidc_audience")]
    pub audience: String,

    pub sub_claims: Option<Vec<String>>,

    pub additional_claims: Option<Vec<String>>,
}

/// The serde Configuration = parts 1 + 2 + 3, composed. `#[serde(flatten)]`
/// on `settings` keeps the existing flat JSON/TOML config format working.
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct Configuration {
    #[serde(flatten)]
    pub settings: TokenBrokerSettings,

    /// Configuration for signing the token.
    /// If this is not specified, the token
    /// will be signed with an ephemeral private key.
    pub signer: Option<SignerConfig>,

    /// The path to the work directory that contains policies
    /// to provision the tokens.
    #[serde(default = "default_policy_dir")]
    pub policy_dir: String,
}

#[inline]
fn default_oidc_audience() -> String {
    DEFAULT_OIDC_AUDIENCE.to_string()
}

#[inline]
fn default_signing_algs() -> Vec<String> {
    vec![OIDC_TOKEN_ALG.to_string()]
}

#[inline]
fn default_duration() -> i64 {
    DEFAULT_TOKEN_DURATION
}

#[inline]
fn default_issuer_name() -> String {
    COCO_AS_ISSUER_NAME.to_string()
}

#[inline]
fn default_policy_dir() -> String {
    DEFAULT_POLICY_DIR.to_string()
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            settings: TokenBrokerSettings::default(),
            signer: None,
            policy_dir: default_policy_dir(),
        }
    }
}

pub struct OIDCAttestationTokenBroker {
    settings: TokenBrokerSettings,
    signer: Arc<dyn SignKeyProvider<RsaPrivateKey>>,
    policy_engine: Arc<dyn PolicyEngine>,
}

impl OIDCAttestationTokenBroker {
    #[cfg(feature = "fs")]
    pub fn from_config(config: Configuration, artifact_server_address: &str) -> Result<Self> {
        let policy_engine = crate::policy_engine::PolicyEngineType::OPA.to_policy_engine(
            std::path::Path::new(&config.policy_dir),
            DEFAULT_POLICY,
            DEFAULT_POLICY_ID,
            artifact_server_address,
        )?;
        log::info!("Loading default AS policy \"oidc_default_policy.rego\"");

        let signer: Arc<dyn SignKeyProvider<RsaPrivateKey>> = match config.signer {
            Some(sc) => Arc::new(super::signer::FsSigner::<RsaPrivateKey>::from_config(sc)?),
            None => {
                log::info!(
                    "No Token Signer key in config file, create an ephemeral key and without CA pubkey cert"
                );
                Arc::new(super::signer::EphemeralSigner::<RsaPrivateKey>::new()?)
            }
        };

        Ok(Self {
            settings: config.settings,
            signer,
            policy_engine,
        })
    }

    #[cfg(feature = "fs")]
    pub async fn from_config_with_policy_storage(
        config: Configuration,
        artifact_server_address: &str,
        policy_storage: key_value_storage::Storage,
    ) -> Result<Self> {
        let policy_engine: Arc<dyn PolicyEngine> = Arc::new(
            crate::policy_engine::opa::OPAShared::new_with_policy_file(
                policy_storage,
                std::path::Path::new(&config.policy_dir),
                DEFAULT_POLICY,
                DEFAULT_POLICY_ID,
                artifact_server_address,
            )
            .await?,
        );
        let signer: Arc<dyn SignKeyProvider<RsaPrivateKey>> = match config.signer {
            Some(sc) => Arc::new(super::signer::FsSigner::<RsaPrivateKey>::from_config(sc)?),
            None => Arc::new(super::signer::EphemeralSigner::<RsaPrivateKey>::new()?),
        };
        Ok(Self {
            settings: config.settings,
            signer,
            policy_engine,
        })
    }

    pub fn from_components(
        settings: TokenBrokerSettings,
        signer: Arc<dyn SignKeyProvider<RsaPrivateKey>>,
        policy_engine: Arc<dyn PolicyEngine>,
    ) -> Self {
        Self {
            settings,
            signer,
            policy_engine,
        }
    }
}

impl OIDCAttestationTokenBroker {
    fn rs256_sign(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let signing_key = SigningKey::<Sha256>::new(self.signer.private_key().clone());
        let sig: Signature = signing_key.sign(payload);
        Ok(Box::<[u8]>::from(sig).to_vec())
    }

    fn pubkey_jwks(&self) -> Result<String> {
        let n = self.signer.private_key().n().to_bytes_be();
        let e = self.signer.private_key().e().to_bytes_be();

        let mut jwk = Jwk {
            kty: "RSA".to_string(),
            alg: OIDC_TOKEN_ALG.to_string(),
            n: URL_SAFE_NO_PAD.encode(n),
            e: URL_SAFE_NO_PAD.encode(e),
            x5u: None,
            x5c: None,
        };

        jwk.x5u = self.signer.cert_url().map(str::to_owned);
        if let Some(cert_chain) = self.signer.cert_chain().transpose()? {
            let mut x5c = Vec::new();
            for cert in cert_chain {
                x5c.push(URL_SAFE_NO_PAD.encode(cert));
            }
            jwk.x5c = Some(x5c);
        }

        let jwks = json!({
            "keys": vec![jwk],
        });

        Ok(serde_json::to_string(&jwks)?)
    }
}

#[cfg_attr(all(target_arch = "wasm32", target_vendor = "unknown", target_os = "unknown"), async_trait::async_trait(?Send))]
#[cfg_attr(
    not(all(
        target_arch = "wasm32",
        target_vendor = "unknown",
        target_os = "unknown"
    )),
    async_trait::async_trait
)]
impl AttestationTokenBroker for OIDCAttestationTokenBroker {
    async fn issue(
        &self,
        all_tee_claims: Vec<TeeClaims>,
        policy_ids: Vec<String>,
        reference_value_resolver: Arc<ReferenceValueResolver>,
    ) -> Result<String> {
        let mut collected_claims: Map<String, Value> = Map::new();
        for tee_claims in &all_tee_claims {
            collect_claims(
                tee_claims.claims.clone(),
                tee_claims.init_data_claims.clone(),
                tee_claims.runtime_data_claims.clone(),
                tee_claims.tee,
                &mut collected_claims,
            );
        }

        let tcb_claims = serde_json::to_string(&collected_claims)?;

        let rules = vec!["allow".to_string()];

        let mut policies = HashMap::new();
        for policy_id in policy_ids {
            let policy_results = self
                .policy_engine
                .evaluate(
                    &tcb_claims,
                    &policy_id,
                    rules.clone(),
                    Arc::clone(&reference_value_resolver),
                )
                .await?;

            // TODO add policy allowlist
            let Some(result) = policy_results.rules_result.get("allow") else {
                bail!("Policy results must contain `allow` claim");
            };

            let result = result
                .as_bool()
                .context("value `allow` must be a bool in policy")?;
            if !result {
                bail!("Reject by policy {policy_id}");
            }

            policies.insert(policy_id, policy_results.policy_hash);
        }

        let policies: Vec<_> = policies
            .into_iter()
            .map(|(k, v)| {
                json!({
                    "policy-id": k,
                    "policy-hash": v,
                })
            })
            .collect();

        let token_claims = json!({
            "tee": to_variant_name(&all_tee_claims[0].tee)?,
            "evaluation-reports": policies,
            // "tcb-status": tcb_claims, // omitted due to size limit
            "customized_claims": {
                "init_data": all_tee_claims[0].init_data_claims,
                "runtime_data": all_tee_claims[0].runtime_data_claims,
            },
        });

        let header_value = json!({
            "typ": "JWT",
            "alg": OIDC_TOKEN_ALG,
            "jwk": serde_json::from_str::<Value>(&self.pubkey_jwks()?)?["keys"][0].clone(),
        });
        let header_string = serde_json::to_string(&header_value)?;
        let header_b64 = URL_SAFE_NO_PAD.encode(header_string.as_bytes());

        let now = time::OffsetDateTime::now_utc();
        let exp = now + time::Duration::minutes(self.settings.duration_min);

        let id: String = thread_rng()
            .sample_iter(&Alphanumeric)
            .take(10)
            .map(char::from)
            .collect();

        let audience: String = if let Some(oidc) = &self.settings.oid_config {
            oidc.audience.clone()
        } else {
            default_oidc_audience()
        };

        let sub: String = if let Some(oidc) = &self.settings.oid_config {
            let parts: Vec<String> = oidc.sub_claims.as_ref().map_or_else(Vec::new, |k| {
                k.iter()
                    .map(|s| {
                        // Extract value from collected_claims which has top-level keys like "tdx", "sev", "sgx"
                        // and the corresponding values are objects containing nested fields
                        let current_value = &collected_claims;
                        let mut segments = s.split('.');

                        // Get the first segment which should be the TEE type like "tdx", "sev", "sgx"
                        if let Some(first_segment) = segments.next() {
                            if let Some(tee_obj) = current_value.get(first_segment) {
                                // Navigate through the nested object using remaining segments
                                let mut current_obj = tee_obj;
                                for segment in segments {
                                    match current_obj {
                                        Value::Object(map) => {
                                            if let Some(next_value) = map.get(segment) {
                                                current_obj = next_value;
                                            } else {
                                                return "".to_string();
                                            }
                                        }
                                        _ => return "".to_string(),
                                    }
                                }
                                // Convert the final value to string
                                match current_obj {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                }
                            } else {
                                // Key doesn't exist in collected_claims
                                "".to_string()
                            }
                        } else {
                            // Empty key
                            "".to_string()
                        }
                    })
                    .collect::<Vec<String>>()
            });
            parts.join(".")
        } else {
            "".to_string()
        };

        let sub = if sub.is_empty() {
            "none".to_string()
        } else {
            sub
        }; // Some OIDC clients require non-empty sub

        let mut jwt_claims = json!({
            "iss": self.settings.issuer_name.clone(),
            "aud": audience,
            "sub": sub,
            "iat": now.unix_timestamp(),
            "jti": id,
            "nbf": now.unix_timestamp(),
            "exp": exp.unix_timestamp(),
        })
        .as_object()
        .ok_or_else(|| anyhow!("Internal Error: generate claims failed"))?
        .clone();

        jwt_claims.extend(
            token_claims
                .as_object()
                .ok_or_else(|| anyhow!("Illegal token custom claims"))?
                .to_owned(),
        );
        #[cfg(feature = "fs")]
        if let Some(transparency) = signer_transparency::load_signer_transparency() {
            jwt_claims.insert("signer_transparency".to_string(), transparency);
        }

        let additional_claims: HashSet<String> = if let Some(oidc) = &self.settings.oid_config {
            oidc.additional_claims
                .as_ref()
                .map_or_else(HashSet::new, |v| v.iter().cloned().collect())
        } else {
            HashSet::new()
        };

        for tee_claims in &all_tee_claims {
            if let Some(obj) = tee_claims
                .additional_data
                .as_ref()
                .and_then(|v| v.as_object())
            {
                for (k, v) in obj {
                    if let Some(_v_str) = v.as_str() {
                        if additional_claims.contains(k.as_str()) {
                            jwt_claims.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }

        let claims_value = Value::Object(jwt_claims);
        let claims_string = serde_json::to_string(&claims_value)?;
        let claims_b64 = URL_SAFE_NO_PAD.encode(claims_string.as_bytes());

        let signature_payload = format!("{header_b64}.{claims_b64}");
        let signature = self.rs256_sign(signature_payload.as_bytes())?;
        let signature_b64 = URL_SAFE_NO_PAD.encode(signature);

        let token = format!("{signature_payload}.{signature_b64}");

        Ok(token)
    }

    async fn set_policy(&self, policy_id: String, policy: String) -> Result<()> {
        self.policy_engine
            .set_policy(policy_id, policy)
            .await
            .map_err(Error::from)
    }

    async fn list_policies(&self) -> Result<HashMap<String, String>> {
        self.policy_engine
            .list_policies()
            .await
            .map_err(Error::from)
    }

    async fn get_policy(&self, policy_id: String) -> Result<String> {
        self.policy_engine
            .get_policy(policy_id)
            .await
            .map_err(Error::from)
    }

    async fn delete_policy(&self, policy_id: String) -> Result<()> {
        self.policy_engine
            .delete_policy(policy_id)
            .await
            .map_err(Error::from)
    }

    async fn signer_cert_pem_live(&self) -> Option<Result<Vec<u8>>> {
        self.signer.cert_pem_live()
    }

    fn signer_cert_url(&self) -> Option<&str> {
        self.signer.cert_url()
    }

    /// Publish the configured signer's RSA public key as a JWKS
    /// `{"keys":[...]}` with `kty/n/e` only — matching the historical service
    /// endpoint output. Returns `None` when no signer is configured (i.e. the
    /// signer is ephemeral, per [`SignKeyProvider::is_configured`]): an
    /// ephemeral key is freshly generated per process start and is not
    /// publishable, so the `/jwks` endpoint answers `404`. This preserves the
    /// long-standing behavior of only publishing a JWKS for an explicitly
    /// configured signer.
    async fn configured_signer_jwks(&self) -> Result<Option<String>> {
        if !self.signer.is_configured() {
            return Ok(None);
        }
        let n = self.signer.private_key().n().to_bytes_be();
        let e = self.signer.private_key().e().to_bytes_be();
        let jwk = json!({
            "kty": "RSA",
            "n": URL_SAFE_NO_PAD.encode(n),
            "e": URL_SAFE_NO_PAD.encode(e),
        });
        Ok(Some(serde_json::to_string(&json!({ "keys": vec![jwk] }))?))
    }

    async fn oid_config_json(&self) -> Result<Option<String>> {
        match &self.settings.oid_config {
            Some(oid) => {
                let info = json!({
                    "issuer": oid.issuer,
                    "jwks_uri": oid.jwks_uri,
                    "id_token_signing_alg_values_supported":
                        oid.id_token_signing_alg_values_supported,
                });
                Ok(Some(serde_json::to_string(&info)?))
            }
            None => Ok(None),
        }
    }
}

#[derive(serde::Serialize, Debug, Clone)]
struct Jwk {
    kty: String,
    alg: String,
    n: String,
    e: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5u: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5c: Option<Vec<String>>,
}

pub fn collect_claims(
    mut input_claims: Value,
    init_data_claims: Value,
    runtime_data_claims: Value,
    tee: kbs_types::Tee,
    output_claims: &mut Map<String, Value>,
) {
    // Ensure input_claims is an object so we can insert fields into it.
    if let Some(obj) = input_claims.as_object_mut() {
        obj.insert("init_data_claims".to_string(), init_data_claims);
        obj.insert("runtime_data_claims".to_string(), runtime_data_claims);
    }

    output_claims.insert(to_variant_name(&tee).unwrap().to_string(), input_claims);
}

#[cfg(test)]
mod tests {
    use crate::TeeClaims;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use kbs_types::Tee;
    use serde_json::json;
    use x509_cert::der::Decode;
    use x509_cert::Certificate;

    use crate::token::{
        oidc::{Configuration, OIDCAttestationTokenBroker, SignerConfig},
        AttestationTokenBroker,
    };

    #[cfg(feature = "policy-rvps")]
    #[tokio::test]
    async fn default_oidc_policy_preserves_sample_allow_rule() {
        use crate::policy_engine::{opa::OPAInMemory, PolicyEngine};

        // Exercise the shipped policy even when an older default exists on disk.
        let engine = OPAInMemory::with_raw_default_policy(
            super::DEFAULT_POLICY,
            super::DEFAULT_POLICY_ID,
            crate::config::DEFAULT_ARTIFACT_SERVER_ADDRESS,
        )
        .unwrap();
        for (input, expected) in [
            (json!({"sample": {"claim": "claim1"}}), true),
            (json!({}), false),
            (json!({"tpm": {}}), false),
            (json!({"hygontpm": {}}), false),
        ] {
            let result = engine
                .evaluate(
                    &input.to_string(),
                    "default",
                    vec!["allow".into()],
                    crate::rvps::empty_test_resolver(),
                )
                .await
                .unwrap();
            assert_eq!(
                result.rules_result.get("allow"),
                Some(&json!(expected)),
                "{input}"
            );
        }
    }

    #[cfg(feature = "fs")]
    #[tokio::test]
    async fn test_issue_oidc_ephemeral_key() {
        // use default config with no signer.
        // this will sign the token with an ephemeral key.
        let config = Configuration::default();
        let broker = OIDCAttestationTokenBroker::from_config(
            config,
            crate::config::DEFAULT_ARTIFACT_SERVER_ADDRESS,
        )
        .unwrap();

        let _token = broker
            .issue(
                vec![TeeClaims {
                    tee: Tee::Sample,
                    tee_class: "cpu".to_string(),
                    claims: json!({"claim": "claim1"}),
                    runtime_data_claims: json!({"runtime_data": "111"}),
                    init_data_claims: json!({"initdata": "111"}),
                    additional_data: Some(json!({"additional_data": "111"})),
                }],
                vec!["default".into()],
                crate::rvps::empty_test_resolver(),
            )
            .await
            .unwrap();
    }

    #[cfg(feature = "fs")]
    #[tokio::test]
    async fn test_snp_default_policy_accepts_without_reference_values() {
        let policy_dir = tempfile::tempdir().unwrap();
        let config = Configuration {
            policy_dir: policy_dir.path().to_string_lossy().into_owned(),
            ..Configuration::default()
        };
        let broker = OIDCAttestationTokenBroker::from_config(
            config,
            crate::config::DEFAULT_ARTIFACT_SERVER_ADDRESS,
        )
        .unwrap();
        let claims = TeeClaims {
            tee: Tee::Snp,
            tee_class: "cpu".to_string(),
            claims: json!({
                "measurement": "test-snp-launch-measurement",
                "policy_debug_allowed": "0",
                "policy_migrate_ma": "0",
                "reported_tcb_bootloader": "0",
                "reported_tcb_tee": "0",
                "reported_tcb_snp": "0",
                "reported_tcb_microcode": "37",
                "reported_tcb_fmc": "0",
            }),
            runtime_data_claims: serde_json::Value::Null,
            init_data_claims: serde_json::Value::Null,
            additional_data: None,
        };
        let token = broker
            .issue(
                vec![claims],
                vec!["default".into()],
                crate::rvps::empty_test_resolver(),
            )
            .await
            .unwrap();
        assert_eq!(token.split('.').count(), 3);
    }

    #[cfg(not(feature = "fs"))]
    #[tokio::test]
    async fn from_components_issues_without_fs() {
        use std::collections::HashMap;
        use std::sync::Arc;

        use rsa::RsaPrivateKey;

        use crate::policy_engine::opa::OPAInMemory;
        use crate::policy_engine::PolicyEngine;
        use crate::token::signer::EphemeralSigner;

        // Construct the fs-free InMemory policy engine directly (bypassing the
        // fs-gated `PolicyEngineType`/`to_policy_engine`) and inject an
        // ephemeral RSA signer, proving `from_components` + `issue()` work
        // with no filesystem access at all. A trivial `allow` policy is used
        // instead of `DEFAULT_POLICY` because the real default policy calls
        // the `query_reference_value` regorus extension, which is only
        // registered under the `policy-rvps` feature — off under
        // `--no-default-features`.
        const TRIVIAL_ALLOW_POLICY: &str = "package policy\ndefault allow = true";
        let policy_engine: Arc<dyn PolicyEngine> = Arc::new(
            OPAInMemory::with_raw_default_policy(
                TRIVIAL_ALLOW_POLICY,
                super::DEFAULT_POLICY_ID,
                crate::config::DEFAULT_ARTIFACT_SERVER_ADDRESS,
            )
            .unwrap(),
        );
        let broker = OIDCAttestationTokenBroker::from_components(
            super::TokenBrokerSettings::default(),
            Arc::new(EphemeralSigner::<RsaPrivateKey>::new().unwrap()),
            policy_engine,
        );

        let _token = broker
            .issue(
                vec![TeeClaims {
                    tee: Tee::Sample,
                    tee_class: "cpu".to_string(),
                    claims: json!({"claim": "claim1"}),
                    runtime_data_claims: json!({"runtime_data": "111"}),
                    init_data_claims: json!({"initdata": "111"}),
                    additional_data: None,
                }],
                vec!["default".into()],
                crate::rvps::empty_test_resolver(),
            )
            .await
            .unwrap();
    }

    #[cfg(feature = "fs")]
    // A 2-cert PEM chain (leaf + CA). The split-on-`-----END CERTIFICATE-----`
    // loop in `OIDCAttestationTokenBroker::new` parses both entries.
    #[cfg(feature = "fs")]
    #[cfg(feature = "fs")]
    #[test]
    fn test_oidc_signer_cert_chain_x5c() {
        // Exercise the `signer = Some(...)` branch of
        // `OIDCAttestationTokenBroker::new` with a PEM private key and a
        // 2-cert PEM chain. This drives the previously-untested cert-chain
        // parse closure (`Certificate::from_pem`) and the `pubkey_jwks()`
        // `x5c`-encoding branch (`Certificate::to_der` + base64url).

        let (key_file, chain_file) = super::super::test_keys::rsa_signer_files();

        let config = Configuration {
            signer: Some(SignerConfig {
                key_path: key_file.path().to_string_lossy().to_string(),
                cert_url: None,
                cert_path: Some(chain_file.path().to_string_lossy().to_string()),
            }),
            ..Configuration::default()
        };

        let broker = OIDCAttestationTokenBroker::from_config(
            config,
            crate::config::DEFAULT_ARTIFACT_SERVER_ADDRESS,
        )
        .expect("broker construction with signer + cert chain must succeed");

        let jwks = serde_json::from_str::<serde_json::Value>(
            &broker.pubkey_jwks().expect("pubkey_jwks must succeed"),
        )
        .expect("pubkey_jwks must return valid JSON");

        let keys = jwks
            .get("keys")
            .and_then(|v| v.as_array())
            .expect("JWKS must contain a `keys` array");
        assert_eq!(keys.len(), 1, "exactly one JWK expected");

        let jwk = &keys[0];

        // RSA public-key fields derived from the configured private key.
        let n = jwk
            .get("n")
            .and_then(|v| v.as_str())
            .expect("`n` must be present");
        let e = jwk
            .get("e")
            .and_then(|v| v.as_str())
            .expect("`e` must be present");
        assert!(!n.is_empty(), "`n` must be non-empty");
        assert!(!e.is_empty(), "`e` must be non-empty");

        // x5c round-trips the `to_der` encode + `from_pem` parse: each entry
        // base64url-decodes back to a DER blob that `Certificate::from_der`
        // accepts.
        let x5c = jwk
            .get("x5c")
            .and_then(|v| v.as_array())
            .expect("`x5c` must be present when a cert chain is configured");
        assert_eq!(x5c.len(), 2, "x5c must contain exactly 2 cert entries");

        for entry in x5c {
            let b64 = entry
                .as_str()
                .expect("each x5c entry must be a base64url string");
            let der = URL_SAFE_NO_PAD
                .decode(b64)
                .expect("each x5c entry must base64url-decode to DER bytes");
            Certificate::from_der(&der).expect("decoded x5c entry must be a valid DER certificate");
        }
    }

    /// `configured_signer_jwks` must publish a JWKS only for a *configured*
    /// signer; an ephemeral signer returns `None` (so `/jwks` answers 404),
    /// preserving the long-standing behavior of only publishing a JWKS when a
    /// signer was explicitly configured.
    #[cfg(feature = "fs")]
    #[tokio::test]
    async fn test_configured_signer_jwks_visibility() {
        use crate::policy_engine::opa::OPAInMemory;
        use crate::policy_engine::PolicyEngine;
        use crate::token::signer::EphemeralSigner;
        use rsa::RsaPrivateKey;
        use std::sync::Arc;

        // Configured signer → published.
        let (key_file, _chain_file) = super::super::test_keys::rsa_signer_files();
        let cfg = Configuration {
            signer: Some(SignerConfig {
                key_path: key_file.path().to_string_lossy().to_string(),
                cert_url: None,
                cert_path: None,
            }),
            ..Configuration::default()
        };
        let broker = OIDCAttestationTokenBroker::from_config(
            cfg,
            crate::config::DEFAULT_ARTIFACT_SERVER_ADDRESS,
        )
        .expect("configured broker must construct");
        let jwks = broker
            .configured_signer_jwks()
            .await
            .expect("configured_signer_jwks must not error");
        assert!(jwks.is_some(), "configured signer must publish a JWKS");
        let v: serde_json::Value =
            serde_json::from_str(&jwks.unwrap()).expect("published JWKS must be valid JSON");
        assert_eq!(v["keys"][0]["kty"], "RSA", "JWK kty must be RSA");

        // Ephemeral signer → not published (None).
        const TRIVIAL_ALLOW_POLICY: &str = "package policy\ndefault allow = true";
        let policy_engine: Arc<dyn PolicyEngine> = Arc::new(
            OPAInMemory::with_raw_default_policy(
                TRIVIAL_ALLOW_POLICY,
                super::DEFAULT_POLICY_ID,
                crate::config::DEFAULT_ARTIFACT_SERVER_ADDRESS,
            )
            .unwrap(),
        );
        let ephemeral = OIDCAttestationTokenBroker::from_components(
            super::TokenBrokerSettings::default(),
            Arc::new(EphemeralSigner::<RsaPrivateKey>::new().unwrap()),
            policy_engine,
        );
        assert_eq!(
            ephemeral.configured_signer_jwks().await.unwrap(),
            None,
            "ephemeral signer must not be published at /jwks"
        );
    }
}
