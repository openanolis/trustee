#![cfg(feature = "fs")]

use attestation_service::{
    config::Config, AttestationService, HashAlgorithm, Tee, VerificationRequest,
};
use serde_json::json;

#[tokio::test]
async fn reject_test_evidence_before_verification() {
    let dir = tempfile::tempdir().unwrap();
    let config: Config = serde_json::from_value(json!({
        "work_dir": dir.path(),
        "challenge_key_path": dir.path().join("challenge.pem"),
        "rvps_config": {
            "type": "BuiltIn",
            "storage": {"type": "LocalFs", "file_path": dir.path().join("rv")}
        },
        "attestation_token_broker": {
            "type": "Simple",
            "policy_dir": dir.path().join("policies")
        }
    }))
    .unwrap();
    assert!(!config.allow_sample_attestation);
    let service = AttestationService::new(config).await.unwrap();
    let request = |tee| VerificationRequest {
        tee,
        evidence: json!({}),
        runtime_data: None,
        runtime_data_hash_algorithm: HashAlgorithm::Sha384,
        init_data: None,
        additional_data: None,
    };
    for requests in [
        vec![request(Tee::Sample)],
        vec![request(Tee::SampleDevice)],
        vec![request(Tee::Tdx), request(Tee::SampleDevice)],
    ] {
        let err = service
            .evaluate(requests, vec!["default".into()])
            .await
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<attestation_service::AttestationError>(),
            Some(attestation_service::AttestationError::UnsupportedTee { .. })
        ));
    }
}
