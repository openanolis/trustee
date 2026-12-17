// Copyright (c) 2024 by Alibaba.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use crate::rvps::ReferenceValueResolver;
use anyhow::Result;
use base64::Engine;
use log::warn;
use sha2::{Digest, Sha384};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::policy_engine::{EvaluationResult, PolicyDigest, PolicyEngine, PolicyError};

#[derive(Debug, Clone)]
pub struct OPA {
    policy_dir_path: PathBuf,

    #[cfg(feature = "policy-artifact-server")]
    artifact_server_client: Arc<artifact_resolve_sdk::Client>,

    /// Compiled-RVM-program cache shared across `evaluate` calls, keyed by
    /// `policy_id` with the content hash carried as a validation checksum.
    /// The affected entry is dropped on `set_policy`/`delete_policy`. Cloned
    /// cheaply (the `Arc` is shared, not the cache contents).
    #[cfg(feature = "regorus-regovm")]
    program_cache: Arc<super::ProgramCache>,
}

impl OPA {
    pub fn new(
        work_dir: PathBuf,
        default_policy: &str,
        default_policy_id: &str,
        artifact_server_address: &str,
    ) -> Result<Self, PolicyError> {
        let mut policy_dir_path = work_dir;

        policy_dir_path.push("opa");
        if !policy_dir_path.as_path().exists() {
            std::fs::create_dir_all(&policy_dir_path)
                .map_err(PolicyError::CreatePolicyDirFailed)?;
        }

        let mut default_policy_path = PathBuf::from(
            &policy_dir_path
                .to_str()
                .ok_or_else(|| PolicyError::PolicyDirPathToStringFailed)?,
        );
        default_policy_path.push(default_policy_id);
        if !default_policy_path.as_path().exists() {
            std::fs::write(&default_policy_path, default_policy)
                .map_err(PolicyError::WriteDefaultPolicyFailed)?;
        } else {
            warn!("Default policy file is already populated. Existing policy file will be used.");
        }

        #[cfg(feature = "policy-artifact-server")]
        {
            let client = artifact_resolve_sdk::Client::new(artifact_server_address)
                .map_err(PolicyError::ArtifactServerClientCreationFailed)?;
            Ok(Self {
                policy_dir_path,
                artifact_server_client: Arc::new(client),
                #[cfg(feature = "regorus-regovm")]
                program_cache: Arc::new(super::ProgramCache::default()),
            })
        }

        #[cfg(not(feature = "policy-artifact-server"))]
        {
            Ok(Self {
                policy_dir_path,
                #[cfg(feature = "regorus-regovm")]
                program_cache: Arc::new(super::ProgramCache::default()),
            })
        }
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
impl PolicyEngine for OPA {
    async fn evaluate(
        &self,
        input: &str,
        policy_id: &str,
        evaluation_rules: Vec<String>,
        reference_value_resolver: Arc<ReferenceValueResolver>,
    ) -> Result<EvaluationResult, PolicyError> {
        let policy_dir_path = self
            .policy_dir_path
            .to_str()
            .ok_or_else(|| PolicyError::PolicyDirPathToStringFailed)?;

        let policy_file_path = format!("{policy_dir_path}/{policy_id}.rego");

        let policy =
            std::fs::read_to_string(policy_file_path).map_err(PolicyError::ReadPolicyFileFailed)?;

        super::common_evaluate(
            policy,
            input.to_string(),
            policy_id.to_string(),
            evaluation_rules,
            reference_value_resolver,
            #[cfg(feature = "policy-artifact-server")]
            self.artifact_server_client.clone(),
            // fs-backed OPA has no caller-injected extension functions.
            None,
            #[cfg(feature = "regorus-regovm")]
            &self.program_cache,
        )
        .await
    }

    async fn set_policy(&self, policy_id: String, policy: String) -> Result<(), PolicyError> {
        let policy_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(policy)?;

        if !super::is_valid_policy_id(&policy_id) {
            return Err(PolicyError::InvalidPolicyId);
        }

        // Check if the policy is valid
        {
            let policy_content = String::from_utf8(policy_bytes.clone())
                .map_err(|e| PolicyError::InvalidPolicy(e.into()))?;
            let mut engine = regorus::Engine::new();
            // regorus 0.11 defaults to rego.v1; keep accepting legacy
            // `allow { ... }` (rego.v0) policies that were saved before the
            // rego.v1 migration. `import rego.v1` policies still work.
            engine.set_rego_v0(true);
            engine
                .add_policy(policy_id.clone(), policy_content)
                .map_err(PolicyError::InvalidPolicy)?;
        }

        // Policy content changed: drop this policy_id's cached programs so the
        // next evaluation recompiles against the new source on disk. The
        // hash-validation check would catch staleness anyway, but dropping the
        // slot here frees the memory eagerly.
        #[cfg(feature = "regorus-regovm")]
        self.program_cache.write().await.remove(&policy_id);

        let mut policy_file_path = PathBuf::from(
            &self
                .policy_dir_path
                .to_str()
                .ok_or_else(|| PolicyError::PolicyDirPathToStringFailed)?,
        );

        policy_file_path.push(format!("{policy_id}.rego"));

        std::fs::write(&policy_file_path, policy_bytes).map_err(PolicyError::WritePolicyFileFailed)
    }

    async fn list_policies(&self) -> Result<HashMap<String, PolicyDigest>, PolicyError> {
        let mut policy_ids = Vec::new();
        let entries = std::fs::read_dir(&self.policy_dir_path)?;
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) == Some("rego") {
                if let Some(filename) = path.file_stem() {
                    if let Some(filename_str) = filename.to_str() {
                        policy_ids.push(filename_str.to_owned());
                    }
                }
            }
        }

        let mut policy_list = HashMap::new();

        for id in policy_ids.iter() {
            let policy_file_path = self.policy_dir_path.join(format!("{id}.rego"));
            let policy =
                std::fs::read(policy_file_path).map_err(PolicyError::ReadPolicyFileFailed)?;

            let mut hasher = Sha384::new();
            hasher.update(policy);
            let digest = hasher.finalize().to_vec();
            policy_list.insert(
                id.to_string(),
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest),
            );
        }

        Ok(policy_list)
    }

    async fn get_policy(&self, policy_id: String) -> Result<String, PolicyError> {
        let policy_file_path = self.policy_dir_path.join(format!("{policy_id}.rego"));
        let policy = std::fs::read(policy_file_path).map_err(PolicyError::ReadPolicyFileFailed)?;
        let base64_policy = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(policy);
        Ok(base64_policy)
    }

    async fn delete_policy(&self, policy_id: String) -> Result<(), PolicyError> {
        if !super::is_valid_policy_id(&policy_id) {
            return Err(PolicyError::InvalidPolicyId);
        }

        // Prevent deletion of default policy
        if policy_id == "default" {
            return Err(PolicyError::CannotDeleteDefaultPolicy);
        }

        let policy_file_path = self.policy_dir_path.join(format!("{policy_id}.rego"));

        if !policy_file_path.exists() {
            return Err(PolicyError::ReadPolicyFileFailed(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Policy {policy_id} not found"),
            )));
        }

        // A deleted policy's cached programs must not outlive it.
        #[cfg(feature = "regorus-regovm")]
        self.program_cache.write().await.remove(&policy_id);

        std::fs::remove_file(policy_file_path).map_err(PolicyError::IOError)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        config::DEFAULT_ARTIFACT_SERVER_ADDRESS,
        rvps::{RvpsApi, RvpsError},
    };
    use anyhow::anyhow;
    use ear::TrustVector;
    use rstest::rstest;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn dummy_reference(svn: u64, launch_digest: String) -> Arc<ReferenceValueResolver> {
        crate::rvps::test_resolver(HashMap::from([
            ("svn".to_string(), json!([svn.to_string()])),
            ("launch_digest".to_string(), json!([launch_digest])),
        ]))
    }

    fn dummy_input(svn: u64, launch_digest: String) -> String {
        json!({
            "sample": {
                "svn": svn.to_string(),
                "launch_digest": launch_digest
            }
        })
        .to_string()
    }

    #[cfg(feature = "policy-rvps")]
    const EAR_POLICIES: [(&str, &str); 3] = [
        ("built-in", crate::token::ear_broker::DEFAULT_POLICY),
        (
            "helm",
            include_str!("../../../../helm-chart/trustee/files/ear_default_policy_cpu.rego"),
        ),
        (
            "rpm",
            include_str!("../../../../rpm/challenge-ra-policy.rego"),
        ),
    ];

    #[cfg(feature = "policy-rvps")]
    #[tokio::test]
    async fn csv_ear_requires_one_enrolled_identity_and_configuration() {
        use crate::rvps::builtin::BuiltinRvps;
        use reference_value_provider_service::{storage::ReferenceValueStorageConfig, Config};

        let profile = json!({
            "vm_id": "01".repeat(16), "vm_version": "02".repeat(16),
            "serial_number": "device-a", "cek_body_sha256": "03".repeat(32),
            "user_pubkey_digest": "04".repeat(32),
            "policy": {
                "nodbg": 1, "noks": 1, "es": 1, "nosend": 1, "domain": 0, "csv": 1,
                "csv3": 1, "asid_reuse": 0, "hsk_version": 1, "cek_version": 2,
                "api_major": 1, "api_minor": 4
            }
        });
        let mut csv = profile.clone();
        csv["version"] = json!("2");
        csv["uefi_event_logs"] = json!([{
            "type_name": "EV_IPL", "details": {"string": "kernel_cmdline"},
            "digests": [{"alg": "SM-3", "digest": "cmdline"}]
        }]);
        csv["verified_aael"] = json!([{
            "details": {"data": {"domain": "file", "operation": "/etc/test", "content": "digest"}}
        }]);
        let approved = json!([profile]);
        let mut cases = vec![
            ("approved", csv.clone(), approved.clone(), [2, 2]),
            ("missing", csv.clone(), json!(null), [97, 36]),
            ("empty", csv.clone(), json!([]), [97, 36]),
            ("wrong type", csv.clone(), profile.clone(), [97, 36]),
        ];
        let mut v1 = profile.clone();
        v1["version"] = json!("1");
        cases.push(("v1 without logs", v1, approved.clone(), [2, 36]));
        for (field, value) in [
            ("version", json!("3")),
            ("vm_id", json!("05".repeat(16))),
            ("vm_version", json!("06".repeat(16))),
            ("serial_number", json!("device-b")),
            ("cek_body_sha256", json!("07".repeat(32))),
            ("cek_body_sha256", json!(null)),
        ] {
            let mut changed = csv.clone();
            changed[field] = value;
            cases.push((field, changed, approved.clone(), [97, 36]));
        }
        let mut other = profile.clone();
        other["serial_number"] = json!("device-b");
        other["user_pubkey_digest"] = json!("08".repeat(32));
        let mut mixed = csv.clone();
        mixed["user_pubkey_digest"] = other["user_pubkey_digest"].clone();
        cases.push(("mixed profiles", mixed, json!([profile, other]), [2, 36]));
        for (field, value) in profile["policy"].as_object().unwrap() {
            let mut changed = csv.clone();
            changed["policy"][field] = json!(value.as_u64().unwrap() ^ 1);
            let mut references = approved.clone();
            // A reference must never override either mandatory restriction.
            if matches!(field.as_str(), "nodbg" | "noks") {
                references[0]["policy"][field] = json!(0);
            }
            cases.push((field, changed, references, [2, 36]));
        }
        for (field, value) in [
            ("es", None),
            ("domain", Some(json!("0"))),
            ("cek_version", Some(json!(16))),
            ("api_minor", Some(json!(256))),
        ] {
            let mut changed = csv.clone();
            if let Some(value) = value {
                changed["policy"][field] = value;
            } else {
                changed["policy"].as_object_mut().unwrap().remove(field);
            }
            let mut invalid = profile.clone();
            invalid["policy"] = changed["policy"].clone();
            cases.push((field, changed, json!([invalid]), [2, 36]));
        }

        let dimensions = ["hardware", "configuration"];
        for (template, policy) in EAR_POLICIES {
            let dir = tempfile::tempdir().unwrap();
            let opa = OPA::new(
                dir.path().to_path_buf(),
                policy,
                "default.rego",
                DEFAULT_ARTIFACT_SERVER_ADDRESS,
            )
            .unwrap();
            for (case, csv, profiles, expected) in &cases {
                let claims = json!({"csv": csv});
                let mut references = json!({
                    "measurement.kernel_cmdline.SM-3": ["cmdline"],
                    "aael.csv.required_etc_files": ["/etc/test"],
                    "measurement.file./etc/test": ["digest"]
                });
                if !profiles.is_null() {
                    references["csv.profiles"] = profiles.clone();
                }
                // Exercise both keyed and bulk lookups with structured RVPS records.
                let rvps = BuiltinRvps::new(Config {
                    storage: ReferenceValueStorageConfig::InMemory(Default::default()),
                    ..Default::default()
                })
                .unwrap();
                let message = json!({
                    "type": "sample",
                    "payload": base64::engine::general_purpose::STANDARD.encode(references.to_string())
                });
                rvps.verify_and_extract(&message.to_string()).await.unwrap();
                let result = opa
                    .evaluate(
                        &claims.to_string(),
                        "default",
                        dimensions.map(str::to_owned).to_vec(),
                        Arc::new(ReferenceValueResolver::new(Arc::new(rvps))),
                    )
                    .await
                    .unwrap();
                for (dimension, value) in dimensions.into_iter().zip(expected) {
                    assert_eq!(
                        result.rules_result.get(dimension),
                        Some(&json!(value)),
                        "{template}: {case}: {dimension}"
                    );
                }
            }
        }
    }

    #[cfg(feature = "policy-rvps")]
    #[tokio::test]
    async fn sgx_ear_appraises_enclave_without_claiming_file_integrity() {
        let measurement = "1".repeat(64);
        let claims = json!({
            "sgx": {
                "header": {
                    "version": "0300",
                    "att_key_type": "0200",
                    "vendor_id": "939a7233f79c4ca9940a0db3957f0607",
                },
                "body": {
                    "mr_enclave": measurement,
                    "attributes.flags": "0500000000000000",
                },
                "tcb_verification": {"tcb_status_code": 0, "collateral_expired": false},
            }
        });
        let with_claim = |path: &str, value: serde_json::Value| {
            let mut changed = claims.clone();
            *changed.pointer_mut(path).unwrap() = value;
            changed
        };
        let approved = json!([measurement]);
        let cases = [
            (
                "approved enclave",
                claims.clone(),
                approved.clone(),
                [2, 2, 3, 0],
            ),
            (
                "uninitialized enclave",
                with_claim("/sgx/body/attributes.flags", json!("0400000000000000")),
                approved.clone(),
                [2, 36, 3, 0],
            ),
            (
                "debug enclave",
                with_claim("/sgx/body/attributes.flags", json!("0700000000000000")),
                approved.clone(),
                [2, 36, 3, 0],
            ),
            (
                "bad attributes",
                with_claim("/sgx/body/attributes.flags", json!("05")),
                approved.clone(),
                [2, 36, 3, 0],
            ),
            (
                "unapproved enclave",
                claims.clone(),
                json!(["2".repeat(64)]),
                [2, 2, 33, 0],
            ),
            (
                "missing reference",
                claims.clone(),
                json!(null),
                [2, 2, 33, 0],
            ),
            (
                "malformed reference",
                claims.clone(),
                json!(measurement),
                [2, 2, 33, 0],
            ),
            (
                "out-of-date TCB",
                with_claim("/sgx/tcb_verification/tcb_status_code", json!(0xa002)),
                approved.clone(),
                [97, 2, 3, 0],
            ),
            (
                "expired collateral",
                with_claim("/sgx/tcb_verification/collateral_expired", json!(true)),
                approved.clone(),
                [97, 2, 3, 0],
            ),
            (
                "missing TCB verdict",
                with_claim("/sgx/tcb_verification", json!(null)),
                approved.clone(),
                [97, 2, 3, 0],
            ),
            (
                "unexpected quote format",
                with_claim("/sgx/header/version", json!("0400")),
                approved,
                [97, 2, 3, 0],
            ),
        ];
        let dimensions = ["hardware", "configuration", "executables", "file_system"];

        for (template, policy) in EAR_POLICIES {
            let dir = tempfile::tempdir().unwrap();
            let opa = OPA::new(
                dir.path().to_path_buf(),
                policy,
                "default.rego",
                DEFAULT_ARTIFACT_SERVER_ADDRESS,
            )
            .unwrap();
            for (case, claims, reference, expected) in &cases {
                let references = if reference.is_null() {
                    HashMap::new()
                } else {
                    HashMap::from([("sgx.mr_enclave".to_string(), reference.clone())])
                };
                let result = opa
                    .evaluate(
                        &claims.to_string(),
                        "default",
                        dimensions.map(str::to_owned).to_vec(),
                        crate::rvps::test_resolver(references),
                    )
                    .await
                    .unwrap();
                for (dimension, value) in dimensions.into_iter().zip(expected) {
                    assert_eq!(
                        result.rules_result.get(dimension),
                        Some(&json!(value)),
                        "{template}: {case}: {dimension}"
                    );
                }
            }
        }
    }

    #[cfg(feature = "policy-rvps")]
    #[tokio::test]
    async fn default_ear_requires_verified_aael_and_all_required_files() {
        let dir = tempfile::tempdir().unwrap();
        let opa = OPA::new(
            dir.path().to_path_buf(),
            crate::token::ear_broker::DEFAULT_POLICY,
            "default.rego",
            DEFAULT_ARTIFACT_SERVER_ADDRESS,
        )
        .unwrap();
        let boot_file = json!({
            "details": {"data": {"domain": "file", "operation": "/etc/boot.conf", "content": "boot-digest"}}
        });
        let security_file = json!({
            "details": {"data": {"domain": "file", "operation": "/etc/security.conf", "content": "security-digest"}}
        });
        let verified_events = json!([boot_file, security_file]);
        let required = json!(["/etc/boot.conf", "/etc/security.conf"]);
        let cases = [
            (
                "no evidence",
                json!({"tdx": {}}),
                required.clone(),
                true,
                35,
            ),
            (
                "raw log",
                json!({"tdx": {"uefi_event_logs": verified_events}}),
                required.clone(),
                true,
                35,
            ),
            (
                "empty log",
                json!({"tdx": {"verified_aael": []}}),
                required.clone(),
                true,
                35,
            ),
            (
                "missing file",
                json!({"tdx": {"verified_aael": [boot_file]}}),
                required.clone(),
                true,
                35,
            ),
            (
                "empty manifest",
                json!({"tdx": {"verified_aael": verified_events}}),
                json!([]),
                true,
                35,
            ),
            (
                "missing reference",
                json!({"tdx": {"verified_aael": verified_events}}),
                required.clone(),
                false,
                35,
            ),
            (
                "complete manifest",
                json!({"tdx": {"verified_aael": verified_events}}),
                required,
                true,
                2,
            ),
        ];
        for (label, claims, required, with_security_reference, expected) in cases {
            let mut references = HashMap::from([
                ("aael.tdx.required_files".to_string(), required),
                (
                    "measurement.file./etc/boot.conf".to_string(),
                    json!(["boot-digest"]),
                ),
            ]);
            if with_security_reference {
                references.insert(
                    "measurement.file./etc/security.conf".to_string(),
                    json!(["security-digest"]),
                );
            }
            let result = opa
                .evaluate(
                    &claims.to_string(),
                    "default",
                    vec!["file_system".into()],
                    crate::rvps::test_resolver(references),
                )
                .await
                .unwrap();
            assert_eq!(
                result.rules_result.get("file_system"),
                Some(&json!(expected)),
                "{label}"
            );
        }

        let result = opa
            .evaluate(
                r#"{"system":{}}"#,
                "default",
                vec![
                    "hardware".into(),
                    "configuration".into(),
                    "executables".into(),
                    "file_system".into(),
                ],
                crate::rvps::empty_test_resolver(),
            )
            .await
            .unwrap();
        for (dimension, expected) in [
            ("hardware", 97),
            ("configuration", 36),
            ("executables", 33),
            ("file_system", 35),
        ] {
            assert_eq!(result.rules_result.get(dimension), Some(&json!(expected)));
        }
    }

    #[rstest]
    // #[case(1,1,"aac43bb3".to_string(),"aac43bb3".to_string(),3,2)]
    //#[case(2,1,"aac43bb3".to_string(),"aac43bb3".to_string(),3,97)]
    //#[case(1,1,"aac43bb4".to_string(),"aac43bb3".to_string(),33,2)]
    #[case(2,1,"aac43bb4".to_string(),"aac43bb3".to_string(),33,97)]
    #[tokio::test]
    async fn test_evaluate(
        #[case] svn_a: u64,
        #[case] svn_b: u64,
        #[case] digest_a: String,
        #[case] digest_b: String,
        #[case] ex_exp: i8,
        #[case] hw_exp: i8,
    ) {
        let opa = OPA {
            policy_dir_path: PathBuf::from("./src/token/"),
            #[cfg(feature = "policy-artifact-server")]
            artifact_server_client: Arc::new(
                artifact_resolve_sdk::Client::new(DEFAULT_ARTIFACT_SERVER_ADDRESS).unwrap(),
            ),
            #[cfg(feature = "regorus-regovm")]
            program_cache: Arc::new(crate::policy_engine::opa::ProgramCache::default()),
        };
        let default_policy_id = "ear_default_policy_cpu".to_string();

        let ear_rules = TrustVector::new()
            .into_iter()
            .map(|c| c.tag().to_string().replace("-", "_"))
            .collect();

        let output = opa
            .evaluate(
                &dummy_input(svn_b, digest_b),
                &default_policy_id,
                ear_rules,
                dummy_reference(svn_a, digest_a),
            )
            .await
            .unwrap();

        assert_eq!(
            hw_exp,
            output
                .rules_result
                .get("hardware")
                .unwrap()
                .as_i64()
                .unwrap() as i8
        );
        assert_eq!(
            ex_exp,
            output
                .rules_result
                .get("executables")
                .unwrap()
                .as_i64()
                .unwrap() as i8
        );
    }

    // The fs-backed `OPA` reads the policy file fresh on every `evaluate`, so
    // an external overwrite of `{policy_id}.rego` must be picked up by the next
    // appraisal, not served from a stale cached program. Under `regorus-regovm`
    // this is the real exerciser of `resolve_programs`' hash-mismatch branch
    // (the cache is keyed by `policy_id`, so a changed source must evict via the
    // content-hash check, since no `set_policy` ran to evict eagerly); under the
    // interpreter backend there is no cache and this pins the read-fresh
    // contract directly.
    #[cfg(feature = "fs")]
    #[tokio::test]
    async fn evaluate_picks_up_external_policy_file_change() {
        use crate::rvps::test_resolver;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let policy_a = "package policy\nimport rego.v1\nallow := true\n";
        std::fs::write(dir.join("p.rego"), policy_a).unwrap();

        let opa = OPA {
            policy_dir_path: dir.clone(),
            #[cfg(feature = "policy-artifact-server")]
            artifact_server_client: Arc::new(
                artifact_resolve_sdk::Client::new(DEFAULT_ARTIFACT_SERVER_ADDRESS).unwrap(),
            ),
            #[cfg(feature = "regorus-regovm")]
            program_cache: Arc::new(crate::policy_engine::opa::ProgramCache::default()),
        };
        let rvps = test_resolver(HashMap::new());

        let r1 = opa
            .evaluate("{}", "p", vec!["allow".into()], rvps.clone())
            .await
            .unwrap();
        assert_eq!(r1.rules_result.get("allow"), Some(&serde_json::json!(true)));

        // Overwrite the on-disk policy with a contradicting source. No
        // `set_policy`: the change is external, bypassing eager eviction, so
        // the next evaluate must detect the new content (and, on regovm,
        // invalidate the cached program via the hash mismatch).
        let policy_b = "package policy\nimport rego.v1\nallow := false\n";
        std::fs::write(dir.join("p.rego"), policy_b).unwrap();

        let r2 = opa
            .evaluate("{}", "p", vec!["allow".into()], rvps.clone())
            .await
            .unwrap();
        assert_eq!(
            r2.rules_result.get("allow"),
            Some(&serde_json::json!(false))
        );
    }

    #[tokio::test]
    async fn test_policy_management() {
        let opa = OPA::new(
            PathBuf::from("tests/tmp"),
            "default",
            "default.rego",
            DEFAULT_ARTIFACT_SERVER_ADDRESS,
        )
        .unwrap();
        let policy = "package policy
default allow = true"
            .to_string();

        let get_policy_output = "cGFja2FnZSBwb2xpY3kKZGVmYXVsdCBhbGxvdyA9IHRydWU".to_string();

        assert!(opa
            .set_policy(
                "test".to_string(),
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(policy)
            )
            .await
            .is_ok());
        let policy_list = opa.list_policies().await.unwrap();
        assert_eq!(policy_list.len(), 2);
        let test_policy = opa.get_policy("test".to_string()).await.unwrap();
        assert_eq!(test_policy, get_policy_output);
        assert!(opa.list_policies().await.is_ok());
    }

    #[cfg(feature = "policy-rvps")]
    struct CountingRvps {
        keyed_queries: AtomicUsize,
        bulk_queries: AtomicUsize,
    }

    #[cfg(feature = "policy-rvps")]
    #[async_trait::async_trait]
    impl RvpsApi for CountingRvps {
        async fn verify_and_extract(&self, _message: &str) -> std::result::Result<(), RvpsError> {
            unreachable!()
        }

        async fn set_reference_value_list(
            &self,
            _payload: &str,
        ) -> std::result::Result<(), RvpsError> {
            unreachable!()
        }

        async fn query_reference_value(
            &self,
            reference_value_id: &str,
        ) -> std::result::Result<Option<serde_json::Value>, RvpsError> {
            self.keyed_queries.fetch_add(1, Ordering::SeqCst);
            Ok(match reference_value_id {
                "svn" => Some(json!([7])),
                "minimum" => Some(json!(3)),
                _ => None,
            })
        }

        async fn get_reference_values(
            &self,
        ) -> std::result::Result<HashMap<String, serde_json::Value>, RvpsError> {
            self.bulk_queries.fetch_add(1, Ordering::SeqCst);
            Ok(HashMap::new())
        }

        async fn delete_reference_value(
            &self,
            _name: &str,
        ) -> std::result::Result<bool, RvpsError> {
            unreachable!()
        }
    }

    #[cfg(feature = "policy-rvps")]
    #[tokio::test]
    async fn query_extension_is_keyed_cached_and_returns_null_for_missing() {
        let policy = r#"package policy
default allow = false
allow {
    query_reference_value("svn") == [7]
    query_reference_value("missing") == null
}
minimum = query_reference_value("minimum")
svn_again = query_reference_value("svn")
"#;
        let tmp = tempfile::tempdir().unwrap();
        let opa = OPA::new(
            tmp.path().to_path_buf(),
            policy,
            "query.rego",
            DEFAULT_ARTIFACT_SERVER_ADDRESS,
        )
        .unwrap();
        let rvps = Arc::new(CountingRvps {
            keyed_queries: AtomicUsize::new(0),
            bulk_queries: AtomicUsize::new(0),
        });
        let resolver = Arc::new(ReferenceValueResolver::new(
            Arc::clone(&rvps) as Arc<dyn RvpsApi>
        ));

        let result = opa
            .evaluate(
                "{}",
                "query",
                vec![
                    "allow".to_string(),
                    "minimum".to_string(),
                    "svn_again".to_string(),
                ],
                resolver,
            )
            .await
            .unwrap();

        assert!(result.rules_result.get("allow").unwrap().as_bool().unwrap());
        assert_eq!(
            result
                .rules_result
                .get("minimum")
                .unwrap()
                .as_i64()
                .unwrap(),
            3
        );
        assert_eq!(result.rules_result.get("svn_again").unwrap(), &json!([7]));
        assert_eq!(rvps.keyed_queries.load(Ordering::SeqCst), 3);
        assert_eq!(rvps.bulk_queries.load(Ordering::SeqCst), 0);
    }

    #[cfg(feature = "policy-rvps")]
    struct UnavailableRvps {
        timeout: bool,
    }

    #[cfg(feature = "policy-rvps")]
    #[async_trait::async_trait]
    impl RvpsApi for UnavailableRvps {
        async fn verify_and_extract(&self, _message: &str) -> std::result::Result<(), RvpsError> {
            unreachable!()
        }

        async fn set_reference_value_list(
            &self,
            _payload: &str,
        ) -> std::result::Result<(), RvpsError> {
            unreachable!()
        }

        async fn query_reference_value(
            &self,
            _reference_value_id: &str,
        ) -> std::result::Result<Option<serde_json::Value>, RvpsError> {
            if self.timeout {
                std::future::pending::<()>().await;
                unreachable!()
            }
            Err(RvpsError::Anyhow(anyhow!("RVPS backend unavailable")))
        }

        async fn get_reference_values(
            &self,
        ) -> std::result::Result<HashMap<String, serde_json::Value>, RvpsError> {
            unreachable!()
        }

        async fn delete_reference_value(
            &self,
            _name: &str,
        ) -> std::result::Result<bool, RvpsError> {
            unreachable!()
        }
    }

    #[cfg(feature = "policy-rvps")]
    async fn evaluate_unavailable_rvps(timeout: bool) -> String {
        let policy = r#"package policy
allow = query_reference_value("svn") == [7]
"#;
        let tmp = tempfile::tempdir().unwrap();
        let opa = OPA::new(
            tmp.path().to_path_buf(),
            policy,
            "query.rego",
            DEFAULT_ARTIFACT_SERVER_ADDRESS,
        )
        .unwrap();
        let resolver = Arc::new(ReferenceValueResolver::new(Arc::new(UnavailableRvps {
            timeout,
        })));

        opa.evaluate("{}", "query", vec!["allow".to_string()], resolver)
            .await
            .unwrap_err()
            .to_string()
    }

    #[cfg(feature = "policy-rvps")]
    #[tokio::test]
    async fn query_extension_preserves_backend_errors() {
        let error = evaluate_unavailable_rvps(false).await;
        assert!(error.contains("RVPS backend unavailable"), "{error}");
    }

    #[cfg(feature = "policy-rvps")]
    #[tokio::test]
    async fn query_extension_times_out() {
        let error = evaluate_unavailable_rvps(true).await;
        assert!(error.contains("timed out"), "{error}");
    }
}
