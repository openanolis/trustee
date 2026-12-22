// Copyright (c) 2026 Alibaba.
// SPDX-License-Identifier: Apache-2.0

//! Workload-only RCAR. The broker authenticates the raw quote and the AS
//! checks that the quote binds our reconstructed, structured runtime data.

use anyhow::{ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use kbs_types::TeePubKey;
use openssl::{
    pkey::{Id, PKey, Public},
    sign::Verifier,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::backend::CompositeEvidence;
use crate::{config::WorkloadConfig, plugins::resource::ResourceDesc, token::TokenVerifier};

pub(super) use crate::config::WORKLOAD_PROFILE as PROFILE;

fn validate_recipient(key: &Value) -> Result<()> {
    let TeePubKey::EC { crv, alg, x, y } = serde_json::from_value(key.clone())? else {
        anyhow::bail!("expected a P-256 recipient key");
    };
    ensure!(
        crv == "P-256" && alg == "ECDH-ES+A256KW",
        "unsupported workload recipient"
    );
    let mut point = [0u8; 65];
    point[0] = 4;
    for (start, coordinate) in [(1, x), (33, y)] {
        let coord: [u8; 32] = URL_SAFE_NO_PAD
            .decode(coordinate)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid P-256 coordinate"))?;
        point[start..start + 32].copy_from_slice(&coord);
    }
    ensure!(
        p256::PublicKey::from_sec1_bytes(&point).is_ok(),
        "invalid P-256 public key"
    );
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Workload {
    profile: String,
    audience: String,
    resource: String,
    id: String,
    uid: u32,
    instance: String,
    exe_sha256: String,
}

fn valid_id(id: &str) -> bool {
    (1..=256).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_graphic())
}

impl Workload {
    fn validate(&self, audience: &str) -> Result<()> {
        ensure!(
            self.profile == PROFILE && self.audience == audience,
            "unexpected workload profile or audience"
        );
        ensure!(
            valid_id(&self.id) && valid_id(&self.instance),
            "invalid workload identity"
        );
        ensure!(
            self.exe_sha256.len() == 64
                && self
                    .exe_sha256
                    .bytes()
                    .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
            "invalid executable digest"
        );
        let path = self
            .resource
            .strip_prefix("resource/")
            .context("expected a resource path")?;
        ResourceDesc::try_from(path)?;
        Ok(())
    }
}

pub(super) struct WorkloadVerifier {
    audience: String,
    broker: PKey<Public>,
    pub(super) scope: String,
    pub(super) tokens: TokenVerifier,
}

impl WorkloadVerifier {
    pub(super) fn new(config: &WorkloadConfig, tokens: TokenVerifier) -> Result<Self> {
        ensure!(valid_id(&config.audience), "invalid workload audience");
        let pem =
            std::fs::read(&config.broker_public_key).context("read workload broker public key")?;
        let broker = PKey::public_key_from_pem(&pem).context("parse workload broker public key")?;
        ensure!(
            broker.id() == Id::ED25519,
            "expected an Ed25519 workload broker key"
        );
        // Scope both handshake states to the current trust root, even across
        // configuration changes and replicas sharing a session store.
        let scope = format!(
            "{PROFILE}:{}:{}",
            URL_SAFE_NO_PAD.encode(Sha256::digest(broker.public_key_to_der()?)),
            config.audience
        );
        Ok(Self {
            audience: config.audience.clone(),
            broker,
            scope,
            tokens,
        })
    }

    pub(super) fn verify_request(
        &self,
        raw: &Value,
        evidence: &CompositeEvidence,
        runtime: &mut Value,
    ) -> Result<()> {
        ensure!(
            evidence.additional_evidence.is_empty()
                && evidence.primary_evidence["gpu_evidence"].is_null(),
            "expected CPU-only TDX evidence"
        );
        ensure!(
            raw.as_object().is_some_and(|o| o.len() == 4)
                && raw["tee-pubkey"] == runtime["tee-pubkey"],
            "invalid workload runtime data"
        );
        validate_recipient(&raw["tee-pubkey"])?;
        let workload: Workload = serde_json::from_value(raw["workload"].clone())?;
        workload.validate(&self.audience)?;

        let signature = URL_SAFE_NO_PAD.decode(
            raw["workload-signature"]
                .as_str()
                .context("missing broker signature")?,
        )?;
        let quote = STANDARD.decode(
            evidence.primary_evidence["quote"]
                .as_str()
                .context("missing TDX quote")?,
        )?;
        ensure!(
            !quote.is_empty() && signature.len() == 64,
            "invalid quote or broker signature"
        );
        let mut message = PROFILE.as_bytes().to_vec();
        message.push(0);
        message.extend_from_slice(&quote);
        ensure!(
            Verifier::new_without_digest(&self.broker)?.verify_oneshot(&signature, &message)?,
            "invalid workload broker signature"
        );
        runtime["workload"] = serde_json::to_value(workload)?;
        Ok(())
    }

    pub(super) async fn verify_attestation(&self, token: &str, runtime: &Value) -> Result<()> {
        let claims = self.tokens.verify(token.to_owned()).await?;
        let evidence = &claims["submods"]["cpu0"]["ear.veraison.annotated-evidence"];
        ensure!(
            claims["submods"].as_object().is_some_and(|s| s.len() == 1)
                && evidence["tdx"].is_object()
                && evidence["runtime_data_claims"] == *runtime,
            "EAR did not bind the requested TDX workload"
        );
        Ok(())
    }

    pub(super) fn recipient(&self, claims: &Value, endpoint: &str) -> Result<TeePubKey> {
        let runtime =
            &claims["submods"]["cpu0"]["ear.veraison.annotated-evidence"]["runtime_data_claims"];
        let workload: Workload = serde_json::from_value(runtime["workload"].clone())?;
        workload.validate(&self.audience)?;
        ensure!(workload.resource == endpoint, "wrong workload resource");
        // Do not search other claims for a recipient key.
        Ok(serde_json::from_value(runtime["tee-pubkey"].clone())?)
    }
}
