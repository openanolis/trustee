// Copyright (c) 2024 by Alibaba.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::sync::Arc;

use actix_web::{http::header, HttpRequest, HttpResponse};
use anyhow::{anyhow, bail, Context};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use kbs_types::{Attestation, Challenge, Request, Tee, TeePubKey};
use key_value_storage::{Storage, StorageProvider};
use lazy_static::lazy_static;
use rand::{thread_rng, Rng};
use semver::{BuildMetadata, Prerelease, Version, VersionReq};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{config::WorkloadConfig, policy_engine::PolicyEngine, token::TokenVerifier};

use super::{
    config::{AttestationConfig, AttestationServiceConfig},
    session::{SessionMap, SessionStatus, KBS_SESSION_ID},
    workload::{WorkloadVerifier, PROFILE},
    Error, Result,
};

static KBS_MAJOR_VERSION: u64 = 0;
static KBS_MINOR_VERSION: u64 = 4;
static KBS_PATCH_VERSION: u64 = 0;

lazy_static! {
    static ref VERSION_REQ: VersionReq = {
        let kbs_version = Version {
            major: KBS_MAJOR_VERSION,
            minor: KBS_MINOR_VERSION,
            patch: KBS_PATCH_VERSION,
            pre: Prerelease::EMPTY,
            build: BuildMetadata::EMPTY,
        };

        VersionReq::parse(&format!("={kbs_version}")).unwrap()
    };
}

pub type TeeEvidence = serde_json::Value;

/// CompositeEvidence is the combined evidence from all the TEEs
/// that represent the guest.
#[derive(Serialize, Deserialize)]
pub struct CompositeEvidence {
    pub(super) primary_evidence: TeeEvidence,
    // The additional evidence is a map of Tee -> (TeeClass, TeeEvidence),
    // but we convert it to a string to avoid any inconsistencies
    // with serialization. The string in this struct is exactly
    // what is used to calculate the runtime data.
    pub(super) additional_evidence: String,
}

#[derive(Deserialize)]
pub struct RuntimeData {
    pub nonce: String,

    #[serde(rename = "tee-pubkey")]
    pub tee_pubkey: TeePubKey,
}

#[derive(Deserialize)]
pub struct InitData {
    pub format: String,

    pub body: String,
}

/// IndependentEvidence is one set of evidence from one attester.
pub struct IndependentEvidence {
    pub tee: Tee,
    pub tee_evidence: TeeEvidence,
    pub runtime_data: serde_json::Value,
    pub init_data: Option<InitData>,
}

/// Number of bytes in a nonce.
const NONCE_SIZE_BYTES: usize = 32;

/// Create a nonce and return as a base-64 encoded string.
pub async fn make_nonce() -> anyhow::Result<String> {
    let mut nonce: Vec<u8> = vec![0; NONCE_SIZE_BYTES];

    thread_rng()
        .try_fill(&mut nonce[..])
        .map_err(anyhow::Error::from)?;

    Ok(STANDARD.encode(&nonce))
}

pub(crate) async fn generic_generate_challenge(
    tee: Tee,
    _tee_parameters: serde_json::Value,
) -> anyhow::Result<Challenge> {
    let nonce = make_nonce().await?;

    let extra_params = match tee {
        Tee::HygonTpm => json!({
            "selected-hash-algorithm": "sm3",
        }),
        _ => serde_json::Value::String(String::new()),
    };

    Ok(Challenge {
        nonce,
        extra_params,
    })
}

/// Interface for Attestation Services.
///
/// Attestation Service implementations should implement this interface.
#[async_trait]
pub trait Attest: Send + Sync {
    /// Set Attestation Policy
    async fn set_policy(&self, _policy_id: &str, _policy: &str) -> anyhow::Result<()> {
        Err(anyhow!("Set Policy API is unimplemented"))
    }

    /// Get Attestation Policy
    async fn get_policy(&self, _policy_id: &str) -> anyhow::Result<String> {
        Err(anyhow!("Get Policy API is unimplemented"))
    }

    /// List Attestation Policies
    async fn list_policies(&self) -> anyhow::Result<HashMap<String, String>> {
        Err(anyhow!("List Policies API is unimplemented"))
    }

    /// Delete Attestation Policy
    async fn delete_policy(&self, _policy_id: &str) -> anyhow::Result<()> {
        Err(anyhow!("Delete Policy API is unimplemented"))
    }

    /// Verify Attestation Evidence
    /// Return Attestation Results Token
    async fn verify(&self, evidence_to_verify: Vec<IndependentEvidence>) -> anyhow::Result<String>;

    /// generate the Challenge to pass to attester based on Tee and nonce
    async fn generate_challenge(
        &self,
        tee: Tee,
        tee_parameters: serde_json::Value,
    ) -> anyhow::Result<Challenge> {
        generic_generate_challenge(tee, tee_parameters).await
    }

    /// Add reference values to the RVPS, if the AS supports it
    async fn register_reference_value(&self, _message: &str) -> anyhow::Result<()> {
        Err(anyhow!(
            "Attestation Service does not support reference value configuration."
        ))
    }

    /// Set reference values list via RVPS, if the AS supports it
    async fn set_reference_value_list(&self, _payload: &str) -> anyhow::Result<()> {
        Err(anyhow!(
            "Attestation Service does not support reference value configuration."
        ))
    }

    /// Get reference values from the RVPS, if the AS supports it
    async fn query_reference_values(&self) -> anyhow::Result<HashMap<String, serde_json::Value>> {
        Err(anyhow!(
            "Attestation Service does not support reference value configuration."
        ))
    }

    /// Delete a reference value from the RVPS, if the AS supports it
    async fn delete_reference_value(&self, _name: &str) -> anyhow::Result<bool> {
        Err(anyhow!(
            "Attestation Service does not support reference value configuration."
        ))
    }
}

/// Attestation Service
#[derive(Clone)]
pub struct AttestationService {
    /// Attestation Module
    inner: Arc<dyn Attest>,

    /// A concurrent safe map to keep status of RCAR status
    session_map: Arc<SessionMap>,

    /// Maximum session expiration time.
    timeout: i64,

    workload: Option<Arc<WorkloadVerifier>>,
}

#[derive(Deserialize, Debug)]
pub struct SetPolicyInput {
    policy_id: String,
    policy: String,
}

impl AttestationService {
    pub async fn new(
        config: AttestationConfig,
        session_storage: Storage,
        storage_provider: Option<Arc<dyn StorageProvider>>,
    ) -> Result<Self> {
        let inner = match config.attestation_service {
            #[cfg(any(feature = "coco-as-builtin", feature = "coco-as-builtin-no-verifier"))]
            AttestationServiceConfig::CoCoASBuiltIn(cfg) => {
                let built_in_as =
                    super::coco::builtin::BuiltInCoCoAs::new(cfg, storage_provider.clone())
                        .await
                        .map_err(|e| Error::AttestationServiceInitialization { source: e })?;
                Arc::new(built_in_as) as _
            }
            #[cfg(feature = "coco-as-grpc")]
            AttestationServiceConfig::CoCoASGrpc(cfg) => {
                let grpc_coco_as = super::coco::grpc::GrpcClientPool::new(cfg)
                    .await
                    .map_err(|e| Error::AttestationServiceInitialization { source: e })?;
                Arc::new(grpc_coco_as) as _
            }
        };

        let session_map = Arc::new(SessionMap::new(session_storage));

        tokio::spawn({
            let session_map_clone = session_map.clone();
            async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    if let Err(error) = session_map_clone.purge_expired().await {
                        log::warn!("failed to purge expired KBS sessions: {error:#}");
                    }
                }
            }
        });
        Ok(Self {
            inner,
            timeout: config.timeout,
            session_map,
            workload: None,
        })
    }

    pub(crate) fn with_workload(
        mut self,
        config: Option<&WorkloadConfig>,
        tokens: &TokenVerifier,
    ) -> Result<Self> {
        if let Some(config) = config {
            let verifier = WorkloadVerifier::new(config, tokens.clone())
                .map_err(|source| Error::AttestationServiceInitialization { source })?;
            self.workload = Some(Arc::new(verifier));
        }
        Ok(self)
    }

    pub async fn set_policy(&self, request: &[u8]) -> Result<()> {
        self.__set_policy(request)
            .await
            .map_err(|e| Error::SetPolicy { source: e })
    }

    async fn __set_policy(&self, request: &[u8]) -> anyhow::Result<()> {
        let input: SetPolicyInput =
            serde_json::from_slice(request).context("parse set policy request")?;
        self.inner.set_policy(&input.policy_id, &input.policy).await
    }

    pub async fn get_policy(&self, policy_id: &str) -> Result<String> {
        self.inner
            .get_policy(policy_id)
            .await
            .map_err(|e| Error::GetPolicy { source: e })
    }

    pub async fn list_policies(&self) -> Result<HashMap<String, String>> {
        self.inner
            .list_policies()
            .await
            .map_err(|e| Error::ListPolicies { source: e })
    }

    pub async fn delete_policy(&self, policy_id: &str) -> Result<()> {
        self.inner
            .delete_policy(policy_id)
            .await
            .map_err(|e| Error::DeletePolicy { source: e })
    }

    pub async fn register_reference_value(&self, message: &str) -> Result<()> {
        self.inner
            .register_reference_value(message)
            .await
            .map_err(|e| Error::RegisterReferenceValue { source: e })
    }

    pub async fn set_reference_value_list(&self, payload: &str) -> Result<()> {
        self.inner
            .set_reference_value_list(payload)
            .await
            .map_err(|e| Error::SetReferenceValueList { source: e })
    }

    pub async fn query_reference_values(&self) -> Result<HashMap<String, serde_json::Value>> {
        self.inner
            .query_reference_values()
            .await
            .map_err(|e| Error::QueryReferenceValues { source: e })
    }

    pub async fn delete_reference_value(&self, name: &str) -> Result<()> {
        self.inner
            .delete_reference_value(name)
            .await
            .map_err(|e| Error::DeleteReferenceValue { source: e })?;
        Ok(())
    }

    pub async fn auth(&self, request: &[u8]) -> Result<HttpResponse> {
        self.__auth(request)
            .await
            .map_err(|e| Error::RcarAuthFailed { source: e })
    }

    async fn __auth(&self, request: &[u8]) -> anyhow::Result<HttpResponse> {
        let request: Request = serde_json::from_slice(request).context("deserialize Request")?;
        let version = Version::parse(&request.version).context("failed to parse KBS version")?;
        if !VERSION_REQ.matches(&version) {
            bail!(
                "KBS Client Protocol Version Mismatch: expect {} while the request is {}",
                *VERSION_REQ,
                request.version
            );
        }

        let profile = request.extra_params.get("workload-profile");
        if self.workload.is_some() {
            if request.tee != Tee::Tdx || profile.and_then(|p| p.as_str()) != Some(PROFILE) {
                bail!("workload mode requires TDX and the workload profile");
            }
        } else if profile.and_then(|p| p.as_str()) == Some(PROFILE) {
            bail!("workload mode is not enabled");
        }
        let mut challenge = self
            .inner
            .generate_challenge(request.tee, request.extra_params.clone())
            .await
            .context("Attestation Service generate challenge failed")?;

        let scope = self.workload.as_ref().map(|v| v.scope.clone());
        if scope.is_some() {
            challenge.extra_params = json!({"workload-profile": PROFILE});
        }
        let session = SessionStatus::auth(request, self.timeout, challenge, scope);

        let response = HttpResponse::Ok()
            .cookie(session.cookie())
            .json(session.challenge());

        self.session_map.insert(session).await?;

        Ok(response)
    }

    pub async fn attest(&self, attestation: &[u8], request: HttpRequest) -> Result<HttpResponse> {
        self.__attest(attestation, request)
            .await
            .map_err(|e| Error::RcarAttestFailed { source: e })
    }

    async fn __attest(
        &self,
        attestation: &[u8],
        request: HttpRequest,
    ) -> anyhow::Result<HttpResponse> {
        let cookie = request.cookie(KBS_SESSION_ID).context("cookie not found")?;

        let session_id = cookie.value();

        let attestation: Attestation =
            serde_json::from_slice(attestation).context("deserialize Attestation")?;
        if self.workload.is_none()
            && (attestation.runtime_data["workload"]["profile"] == PROFILE
                || attestation.runtime_data.get("workload-signature").is_some())
        {
            bail!("workload attestation is not enabled");
        }
        let session_record = self
            .session_map
            .get(session_id)
            .await?
            .ok_or(anyhow!("No cookie found"))?;
        let (tee, nonce) = {
            let session = &session_record.status;

            if session.is_expired()
                || session.workload().as_ref() != self.workload.as_ref().map(|v| &v.scope)
            {
                bail!("session expired or belongs to another mode");
            }

            if let SessionStatus::Attested { token, .. } = session {
                if self.workload.is_some() {
                    bail!("workload challenge already used");
                }
                let body = serde_json::to_string(&json!({
                    "token": token,
                }))
                .context("Serialize token failed")?;

                return Ok(HttpResponse::Ok()
                    .cookie(session.cookie())
                    .content_type("application/json")
                    .body(body));
            }

            (session.request().tee, session.challenge().nonce.to_string())
        };

        // deserialize evidence
        let composite_evidence: CompositeEvidence =
            serde_json::from_value(attestation.tee_evidence)
                .context("failed to parse composite evidence")?;
        let mut evidence_to_verify: Vec<IndependentEvidence> = vec![];

        let runtime_data = RuntimeData::deserialize(&attestation.runtime_data)
            .context("parse kbs protocol runtime data")?;

        if nonce != runtime_data.nonce {
            bail!("the nonce in the handshake session is different from the client side in KBS protocol's Attestation message");
        }

        let kbs_evidence_runtime_data = json!({
            "tee-pubkey": runtime_data.tee_pubkey,
            "nonce": nonce,
        });

        let mut primary_runtime_data = json!({
            "tee-pubkey": runtime_data.tee_pubkey,
            "nonce": nonce,
            "additional-evidence": composite_evidence.additional_evidence,
        });
        if let Some(workload) = &self.workload {
            if tee != Tee::Tdx {
                bail!("workload mode requires TDX");
            }
            workload.verify_request(
                &attestation.runtime_data,
                &composite_evidence,
                &mut primary_runtime_data,
            )?;
        }
        let expected_runtime = self.workload.as_ref().map(|_| primary_runtime_data.clone());

        let mut primary_evidence = IndependentEvidence {
            tee,
            tee_evidence: composite_evidence.primary_evidence,
            runtime_data: primary_runtime_data,
            init_data: None,
        };

        if let Some(init_data) = attestation.init_data {
            let initdata: InitData =
                serde_json::from_value(init_data).context("parse initdata failed")?;
            primary_evidence.init_data = Some(initdata);
        }

        // primary evidence
        evidence_to_verify.push(primary_evidence);

        // additional evidence
        if !composite_evidence.additional_evidence.is_empty() {
            let additional_evidence: HashMap<Tee, TeeEvidence> =
                serde_json::from_str(&composite_evidence.additional_evidence)?;
            for (tee, tee_evidence) in additional_evidence {
                evidence_to_verify.push(IndependentEvidence {
                    tee,
                    tee_evidence,
                    runtime_data: kbs_evidence_runtime_data.clone(),
                    init_data: None,
                });
            }
        }

        let token = self
            .inner
            .verify(evidence_to_verify)
            .await
            .context("verify TEE evidence failed")?;

        if let (Some(workload), Some(runtime)) = (&self.workload, expected_runtime) {
            workload.verify_attestation(&token, &runtime).await?;
        }
        let mut updated_session = session_record.status;
        updated_session.attest(token);
        if !self
            .session_map
            .update(&updated_session, session_record.revision)
            .await?
        {
            bail!("KBS session changed concurrently; start a new authentication session")
        }
        // The EAR is internal session state. Exposing it here would also
        // make it a portable credential for other relying parties.
        if self.workload.is_some() {
            return Ok(HttpResponse::Ok()
                .cookie(updated_session.cookie())
                .json(json!({})));
        }
        let SessionStatus::Attested { token, .. } = &updated_session else {
            unreachable!("attestation transition must produce an attested session")
        };
        let body =
            serde_json::to_string(&json!({ "token": token })).context("Serialize token failed")?;

        Ok(HttpResponse::Ok()
            .cookie(updated_session.cookie())
            .content_type("application/json")
            .body(body))
    }

    pub async fn get_attest_token_from_session(
        &self,
        request: &HttpRequest,
    ) -> anyhow::Result<String> {
        let cookie = request
            .cookie(KBS_SESSION_ID)
            .context("KBS session cookie not found")?;

        let session = self
            .session_map
            .get(cookie.value())
            .await?
            .context("session not found")?
            .status;

        if session.is_expired() || session.workload().is_some() || self.workload.is_some() {
            bail!("The session is expired or requires workload authorization");
        }

        let SessionStatus::Attested { token, .. } = session else {
            bail!("The session is not authorized");
        };

        Ok(token)
    }

    /// A workload cookie is never interchangeable with a caller-supplied EAR.
    /// Consume after authorization, before accessing the secret backend.
    pub(crate) async fn authorize_workload(
        &self,
        request: &HttpRequest,
        endpoint: &str,
        policy: &PolicyEngine,
    ) -> crate::Result<TeePubKey> {
        let verifier = self.workload.as_ref().ok_or(crate::Error::PolicyDeny)?;
        if request.headers().contains_key(header::AUTHORIZATION)
            || request.headers().contains_key("Attestation")
        {
            return Err(crate::Error::PolicyDeny);
        }
        let cookie = request
            .cookie(KBS_SESSION_ID)
            .ok_or(crate::Error::TokenNotFound)?;
        let record = self
            .session_map
            .get(cookie.value())
            .await
            .map_err(|_| crate::Error::TokenNotFound)?
            .ok_or(crate::Error::TokenNotFound)?;
        let SessionStatus::Attested {
            workload: Some(scope),
            token,
            ..
        } = &record.status
        else {
            return Err(crate::Error::PolicyDeny);
        };
        if record.status.is_expired() || *scope != verifier.scope {
            return Err(crate::Error::PolicyDeny);
        }
        let claims = verifier.tokens.verify(token.clone()).await?;
        let key = verifier
            .recipient(&claims, endpoint)
            .map_err(|_| crate::Error::PolicyDeny)?;
        if !policy
            .evaluate_workload(endpoint, &serde_json::to_string(&claims)?)
            .await?
            || !self
                .session_map
                .consume(&record)
                .await
                .map_err(|_| crate::Error::PolicyDeny)?
        {
            return Err(crate::Error::PolicyDeny);
        }
        Ok(key)
    }
}

#[cfg(test)]
mod workload_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_make_nonce() {
        const BITS_PER_BYTE: usize = 8;

        /// A base-64 encoded value is this many bits in length.
        const BASE64_BITS_CHUNK: usize = 6;

        /// Number of bytes that base64 encoding requires the result to align on.
        const BASE64_ROUNDING_MULTIPLE: usize = 4;

        /// The nominal base64 encoded length.
        const BASE64_NONCE_LENGTH_UNROUNDED_BYTES: usize =
            (NONCE_SIZE_BYTES * BITS_PER_BYTE) / BASE64_BITS_CHUNK;

        /// The actual base64 encoded length is rounded up to the specified multiple.
        const EXPECTED_LENGTH_BYTES: usize =
            BASE64_NONCE_LENGTH_UNROUNDED_BYTES.next_multiple_of(BASE64_ROUNDING_MULTIPLE);

        // Number of nonce tests to run (arbitrary)
        let nonce_count = 13;

        let mut nonces = vec![];

        for _ in 0..nonce_count {
            let nonce = make_nonce().await.unwrap();

            assert_eq!(nonce.len(), EXPECTED_LENGTH_BYTES);

            let found = nonces.contains(&nonce);

            // The nonces should be unique
            assert!(!found);

            nonces.push(nonce);
        }
    }
}
