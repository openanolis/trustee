// Copyright (c) 2026 Alibaba.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::{policy_engine::PolicyEngineConfig, token::AttestationTokenVerifierConfig};
use actix_web::{body::to_bytes, cookie::Cookie, test::TestRequest};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use key_value_storage::memory::MemoryStorage;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    sign::Signer,
    x509::{X509NameBuilder, X509},
};
use p256::{elliptic_curve::sec1::ToEncodedPoint, pkcs8::EncodePrivateKey};
use serde_json::Value;
use std::fs;

const RESOURCE: &str = "resource/demo/key/a";

// The AS is a test double. It signs the runtime data it received from
// KBS, but it does not verify a hardware quote.
struct MockAs {
    key: EncodingKey,
    header: Header,
    change_recipient: bool,
}

#[async_trait]
impl Attest for MockAs {
    async fn verify(&self, mut requests: Vec<IndependentEvidence>) -> anyhow::Result<String> {
        assert_eq!(requests.len(), 1);
        let request = requests.pop().unwrap();
        assert_eq!(request.tee, Tee::Tdx);
        let mut runtime = request.runtime_data;
        assert_eq!(runtime["additional-evidence"], "");
        assert!(runtime.get("workload-signature").is_none());
        if let Some(context) = runtime.get("workload") {
            assert_eq!(context["uid"], 21001);
        }
        if self.change_recipient {
            runtime["tee-pubkey"] = recipient();
        }
        let claims = json!({
            "exp": 99_999_999_999_u64,
            "submods": {"cpu0": {"ear.veraison.annotated-evidence": {
                "tdx": {}, "runtime_data_claims": runtime
            }}}
        });
        Ok(encode(&self.header, &claims, &self.key)?)
    }
}

fn recipient() -> Value {
    let key = p256::SecretKey::random(&mut rand::thread_rng());
    let point = key.public_key().to_encoded_point(false);
    json!({"kty":"EC", "crv":"P-256", "alg":"ECDH-ES+A256KW",
        "x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),
        "y":URL_SAFE_NO_PAD.encode(point.y().unwrap())})
}

// Use an ephemeral certificate as a local test anchor. Exercise the same
// ES256 and x5c verification path as the built-in EAR signer.
fn mock_as(change_recipient: bool) -> anyhow::Result<(MockAs, X509)> {
    let signing = p256::SecretKey::random(&mut rand::thread_rng());
    let point = signing.public_key().to_encoded_point(false);
    let der = signing.to_pkcs8_der()?;
    let key = PKey::private_key_from_der(der.as_bytes())?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "KBS test AS")?;
    let name = name.build();
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    cert.set_serial_number(BigNum::from_u32(1)?.to_asn1_integer()?.as_ref())?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    cert.set_pubkey(&key)?;
    cert.sign(&key, MessageDigest::sha256())?;
    let cert = cert.build();
    let mut header = Header::new(Algorithm::ES256);
    header.jwk = Some(serde_json::from_value(json!({
        "alg":"ES256", "kty":"EC", "crv":"P-256",
        "x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),
        "y":URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        "x5c":[URL_SAFE_NO_PAD.encode(cert.to_der()?)]
    }))?);
    Ok((
        MockAs {
            key: EncodingKey::from_ec_der(der.as_bytes()),
            header,
            change_recipient,
        },
        cert,
    ))
}

async fn services(
    change_recipient: bool,
) -> (AttestationService, AttestationService, PKey<Private>) {
    let dir = tempfile::tempdir().unwrap();
    let (inner, cert) = mock_as(change_recipient).unwrap();
    let anchor = dir.path().join("ear.pem");
    fs::write(&anchor, cert.to_pem().unwrap()).unwrap();
    let tokens = TokenVerifier::from_config(AttestationTokenVerifierConfig {
        trusted_certs_paths: vec![anchor.display().to_string()],
        ..Default::default()
    })
    .await
    .unwrap();
    let service = AttestationService {
        inner: Arc::new(inner),
        session_map: Arc::new(SessionMap::new(Arc::new(MemoryStorage::default()))),
        timeout: 5,
        workload: None,
    };
    let broker = PKey::generate_ed25519().unwrap();
    let config = WorkloadConfig {
        audience: "demo".into(),
        broker_public_key: dir.path().join("broker.pem"),
    };
    fs::write(
        &config.broker_public_key,
        broker.public_key_to_pem().unwrap(),
    )
    .unwrap();
    let dedicated = service
        .clone()
        .with_workload(Some(&config), &tokens)
        .unwrap();
    (service, dedicated, broker)
}

fn auth(tee: &str, extra: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"version":"0.4.0","tee":tee,"extra-params":extra})).unwrap()
}

async fn handshake(
    service: &AttestationService,
    broker: &PKey<Private>,
) -> (Cookie<'static>, Value) {
    let response = service
        .auth(&auth("tdx", json!({"workload-profile":PROFILE})))
        .await
        .unwrap();
    let cookie = response.cookies().next().unwrap().into_owned();
    let raw = to_bytes(response.into_body()).await.unwrap();
    let challenge: Challenge = serde_json::from_slice(&raw).unwrap();
    assert_eq!(challenge.extra_params["workload-profile"], PROFILE);
    let bytes = b"synthetic quote";
    let signature = Signer::new_without_digest(broker)
        .unwrap()
        .sign_oneshot_to_vec(b"tdx-workload-v1\0synthetic quote")
        .unwrap();
    let attestation = json!({
        "runtime-data": {
            "nonce":challenge.nonce, "tee-pubkey":recipient(),
            "workload":{"profile":PROFILE,"id":"pay","audience":"demo","uid":21001,
                "instance":"127-8192","exe_sha256":"a".repeat(64),"resource":RESOURCE},
            "workload-signature":URL_SAFE_NO_PAD.encode(signature)
        },
        "tee-evidence":{"primary_evidence":{"quote":STANDARD.encode(bytes), "gpu_evidence":null},"additional_evidence":""}
    });
    (cookie, attestation)
}

fn request(cookie: &Cookie<'static>) -> HttpRequest {
    TestRequest::get().cookie(cookie.clone()).to_http_request()
}

#[tokio::test]
async fn mutual_profile_negotiation_and_session_separation() {
    let (legacy, workload, broker) = services(false).await;
    let profile = json!({"workload-profile":PROFILE});
    assert!(legacy.auth(&auth("tdx", profile.clone())).await.is_err());
    assert!(workload.auth(&auth("sgx", profile)).await.is_err());
    assert!(workload.auth(&auth("tdx", json!({}))).await.is_err());
    let (cookie, body) = handshake(&workload, &broker).await;
    let old = legacy.auth(&auth("tdx", json!({}))).await.unwrap();
    let old_cookie = old.cookies().next().unwrap().into_owned();
    let message = serde_json::to_vec(&body).unwrap();
    assert!(legacy.attest(&message, request(&cookie)).await.is_err());
    assert!(workload
        .attest(&message, request(&old_cookie))
        .await
        .is_err());

    // Ordinary RCAR still returns its token, including on a retry. The
    // dedicated service must not export or authorize that legacy session.
    let raw = to_bytes(old.into_body()).await.unwrap();
    let challenge: Challenge = serde_json::from_slice(&raw).unwrap();
    let mut ordinary = body;
    ordinary["runtime-data"] = json!({
        "nonce": challenge.nonce,
        "tee-pubkey": recipient(),
        "workload": {"profile": "application-defined"}
    });
    let message = serde_json::to_vec(&ordinary).unwrap();
    for _ in 0..2 {
        let result = legacy.attest(&message, request(&old_cookie)).await.unwrap();
        let data = to_bytes(result.into_body()).await.unwrap();
        let body: Value = serde_json::from_slice(&data).unwrap();
        assert!(body["token"].is_string());
    }
    assert!(workload
        .get_attest_token_from_session(&request(&old_cookie))
        .await
        .is_err());
    let policy = PolicyEngine::new(
        &PolicyEngineConfig::default(),
        Some(Arc::new(MemoryStorage::default())),
    )
    .await
    .unwrap();
    assert!(matches!(
        workload
            .authorize_workload(&request(&old_cookie), RESOURCE, &policy)
            .await,
        Err(crate::Error::PolicyDeny)
    ));
}

#[tokio::test]
async fn workload_rejects_an_ear_signed_by_an_untrusted_as() {
    let (_, mut workload, broker) = services(false).await;
    workload.inner = Arc::new(mock_as(false).unwrap().0);
    let (cookie, body) = handshake(&workload, &broker).await;
    assert!(workload
        .attest(&serde_json::to_vec(&body).unwrap(), request(&cookie))
        .await
        .is_err());
}

#[tokio::test]
async fn signed_quote_rejects_invalid_workload_and_recipient_substitution() {
    let (_, workload, broker) = services(false).await;
    let (cookie, body) = handshake(&workload, &broker).await;
    for (pointer, replacement) in [
        ("/runtime-data/nonce", json!("stale")),
        ("/runtime-data/workload-signature", json!(null)),
        ("/runtime-data/workload/id", json!("")),
        ("/runtime-data/workload/uid", json!(-1)),
        ("/runtime-data/workload/profile", json!("v2")),
        ("/runtime-data/workload/audience", json!("other")),
        (
            "/runtime-data/workload/resource",
            json!("resource/../key/a"),
        ),
        ("/runtime-data/workload/exe_sha256", json!("A".repeat(64))),
        ("/runtime-data/tee-pubkey/crv", json!("P-384")),
        ("/runtime-data/tee-pubkey/x", json!("bad")),
        (
            "/tee-evidence/primary_evidence/quote",
            json!(STANDARD.encode("substituted")),
        ),
        ("/tee-evidence/primary_evidence/gpu_evidence", json!({})),
        ("/tee-evidence/additional_evidence", json!("{}")),
    ] {
        let mut invalid = body.clone();
        *invalid.pointer_mut(pointer).unwrap() = replacement;
        assert!(
            workload
                .attest(&serde_json::to_vec(&invalid).unwrap(), request(&cookie))
                .await
                .is_err(),
            "{pointer}"
        );
    }
    // Even a correctly signed EAR must identify the exact recipient.
    let (_, workload, broker) = services(true).await;
    let (cookie, body) = handshake(&workload, &broker).await;
    assert!(workload
        .attest(&serde_json::to_vec(&body).unwrap(), request(&cookie))
        .await
        .is_err());
}

#[tokio::test]
async fn only_one_policy_approved_read_with_the_bound_key_and_cookie() {
    let (legacy, workload, broker) = services(false).await;
    let (cookie, body) = handshake(&workload, &broker).await;
    let message = serde_json::to_vec(&body).unwrap();
    let response = workload.attest(&message, request(&cookie)).await.unwrap();
    assert_eq!(response.status(), actix_web::http::StatusCode::OK);
    assert!(response.cookies().any(|c| c.value() == cookie.value()));
    let result = to_bytes(response.into_body()).await.unwrap();
    assert_eq!(result, b"{}".as_slice());
    assert!(workload
        .get_attest_token_from_session(&request(&cookie))
        .await
        .is_err());
    assert!(workload.attest(&message, request(&cookie)).await.is_err());
    assert!(legacy
        .get_attest_token_from_session(&request(&cookie))
        .await
        .is_err());
    let policy = PolicyEngine::new(
        &PolicyEngineConfig::default(),
        Some(Arc::new(MemoryStorage::default())),
    )
    .await
    .unwrap();
    let policy_json =
        |rego: &str| serde_json::to_vec(&json!({"policy":URL_SAFE_NO_PAD.encode(rego)})).unwrap();
    policy
        .set_policy(&policy_json("package policy\nallow := true"))
        .await
        .unwrap();
    assert!(workload
        .authorize_workload(&request(&cookie), RESOURCE, &policy)
        .await
        .is_err());
    policy
        .set_policy(&policy_json("package policy\nworkload_allow := true"))
        .await
        .unwrap();
    for header in ["Authorization", "Attestation"] {
        let mixed = TestRequest::get()
            .cookie(cookie.clone())
            .insert_header((header, "invalid"))
            .to_http_request();
        assert!(workload
            .authorize_workload(&mixed, RESOURCE, &policy)
            .await
            .is_err());
    }
    assert!(workload
        .authorize_workload(&request(&cookie), "resource/demo/key/b", &policy)
        .await
        .is_err());
    let result = workload
        .authorize_workload(&request(&cookie), RESOURCE, &policy)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(result).unwrap(),
        body["runtime-data"]["tee-pubkey"]
    );
    assert!(workload
        .authorize_workload(&request(&cookie), RESOURCE, &policy)
        .await
        .is_err());
}
