// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0

use super::*;
use ::eventlog::CcEventLog;
use async_trait::async_trait;
use base64::Engine;
use log::{debug, info, warn};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::x509::X509;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sm3::{Digest as Sm3Digest, Sm3};
use std::collections::HashMap;
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::structures::{Attest, AttestInfo, Signature};
use tss_esapi::traits::UnMarshall;

use crate::tpm::boot::{BootLog, PcrBank};
use crate::tpm_registrar;

const TPM_REPORT_DATA_SIZE: usize = 32;
const PCR_BANK_SM3: &str = "SM3";

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HygonSm2PublicKey {
    pub x: String,
    pub y: String,
}

#[derive(Debug, Serialize, Clone, Deserialize)]
pub struct HygonTpmQuote {
    pub attest_body: String,
    pub attest_sig: String,
    pub pcrs: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HygonTpmEvidence {
    pub ek_cert: Option<String>,
    pub ak_pubkey: HygonSm2PublicKey,
    pub keylime_agent_uuid: Option<String>,
    pub quote: HashMap<String, HygonTpmQuote>,
    pub eventlog: Option<String>,
    pub aa_eventlog: Option<String>,
}

#[derive(Debug, Default)]
pub struct HygonTpmVerifier {}

#[async_trait]
impl Verifier for HygonTpmVerifier {
    async fn evaluate(
        &self,
        evidence: TeeEvidence,
        expected_report_data: &ReportData,
        _expected_init_data_hash: &InitDataHash,
    ) -> Result<(TeeEvidenceParsedClaim, TeeClass)> {
        let hygon_tpm_evidence = serde_json::from_value::<HygonTpmEvidence>(evidence)
            .context("Deserialize Hygon TPM evidence failed.")?;

        let registrar_trust = if let Some(uuid) = &hygon_tpm_evidence.keylime_agent_uuid {
            verify_registrar_binding(&hygon_tpm_evidence, uuid).await?
        } else {
            tpm_registrar::RegistrarTrust::Unverified
        };

        for (algorithm, quote) in &hygon_tpm_evidence.quote {
            quote.verify_signature(&hygon_tpm_evidence.ak_pubkey)?;
            quote.check_pcrs(algorithm)?;
            if let ReportData::Value(expected_report_data) = expected_report_data {
                quote.check_report_data(expected_report_data)?;
            }
        }

        let binding_accepted = registrar_trust != tpm_registrar::RegistrarTrust::Unverified
            && !hygon_tpm_evidence.quote.is_empty();
        let verified_aael = match binding_accepted
            .then(|| {
                let log = hygon_tpm_evidence.aa_eventlog.as_deref()?;
                let quote = hygon_tpm_evidence.quote.get(PCR_BANK_SM3)?;
                Some(crate::tpm::verified_tpm_aael(
                    log,
                    &quote.attest_body,
                    &quote.pcrs,
                    HashingAlgorithm::Sm3_256,
                ))
            })
            .flatten()
        {
            Some(std::result::Result::Ok(entries)) => entries,
            Some(Err(error)) => {
                warn!("Hygon TPM AAEL cannot be appraised: {error}");
                None
            }
            None => None,
        };
        let raw = hygon_tpm_evidence
            .eventlog
            .as_ref()
            .map(|encoded| base64::engine::general_purpose::STANDARD.decode(encoded))
            .transpose()?;
        let boot = raw.as_deref().map(BootLog::parse).transpose()?;
        let mut verified_boot = None;
        if let (true, Some(log), Some(quote)) = (
            binding_accepted,
            boot.as_ref(),
            hygon_tpm_evidence.quote.get(PCR_BANK_SM3),
        ) {
            match log.appraise_hygon(&quote.pcrs) {
                Result::Ok(value) => verified_boot = Some(value),
                Err(error) => warn!("Hygon TPM boot log cannot be appraised: {error}"),
            }
        }
        let mut claims = parse_hygon_tpm_evidence(hygon_tpm_evidence, boot.as_ref())?;
        if let Some(boot) = verified_boot {
            claims["verified_boot"] = Value::Array(vec![boot]);
        }
        if binding_accepted {
            registrar_trust.annotate(&mut claims);
        }
        if let Some(entries) = verified_aael {
            claims["verified_aael"] = entries;
        }
        Ok((claims, "cpu".to_string()))
    }
}

fn create_sm2_pkey(ak_pubkey: &HygonSm2PublicKey) -> Result<PKey<openssl::pkey::Public>> {
    let nid = Nid::from_raw(openssl_sys::NID_sm2);
    let group = EcGroup::from_curve_name(nid)?;
    let mut ctx = BigNumContext::new()?;
    let bx = BigNum::from_hex_str(&ak_pubkey.x)?;
    let by = BigNum::from_hex_str(&ak_pubkey.y)?;
    let mut ec_point = EcPoint::new(&group)?;
    ec_point.set_affine_coordinates_gfp(&group, &bx, &by, &mut ctx)?;
    let ec_key = EcKey::from_public_key(&group, &ec_point)?;
    Ok(PKey::from_ec_key(ec_key)?)
}

fn extract_sm2_signature_components(sig_b64: &str) -> Result<(BigNum, BigNum)> {
    let sig_bytes = base64::engine::general_purpose::STANDARD.decode(sig_b64)?;
    let signature = Signature::unmarshall(&sig_bytes)?;
    let Signature::Sm2(sm2_sig) = signature else {
        bail!("Unexpected TPM signature type, expected SM2");
    };

    let r = BigNum::from_slice(sm2_sig.signature_r().value())?;
    let s = BigNum::from_slice(sm2_sig.signature_s().value())?;
    Ok((r, s))
}

async fn verify_registrar_binding(
    evidence: &HygonTpmEvidence,
    uuid: &str,
) -> Result<tpm_registrar::RegistrarTrust> {
    let registrar = tpm_registrar::registrar_url();

    // Fetched over a shared, pooled HTTP client and cached per-UUID so that
    // repeated attestations for the same agent do not hit the registrar.
    let (results, trust) = tpm_registrar::get_agent_results_with_trust(&registrar, uuid).await?;
    let get_str = |k: &str| -> Result<String> {
        results
            .get(k)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!(format!("Missing '{k}' in registrar results")))
    };

    let ekcert_b64 = get_str("ekcert")?;
    let aik_tpm_b64 = get_str("aik_tpm")?;

    let evidence_ek_pem = evidence.ek_cert.as_ref().ok_or_else(|| {
        anyhow!("EK certificate missing in evidence while Keylime UUID is provided")
    })?;
    let evidence_ek_der = X509::from_pem(evidence_ek_pem.as_bytes())
        .map_err(|e| anyhow!(format!("parse evidence EK cert (PEM): {e}")))?
        .to_der()
        .map_err(|e| anyhow!(format!("encode evidence EK cert (DER): {e}")))?;
    let engine = base64::engine::general_purpose::STANDARD;
    let registrar_ek_der = engine
        .decode(ekcert_b64)
        .map_err(|e| anyhow!(format!("decode registrar EK cert (base64 DER): {e}")))?;
    if registrar_ek_der != evidence_ek_der {
        bail!("EK certificate mismatch with keylime registrar");
    }

    let registrar_ak_raw = engine
        .decode(aik_tpm_b64)
        .map_err(|e| anyhow!(format!("decode registrar AK (TPM2B_PUBLIC base64): {e}")))?;
    if registrar_ak_raw.len() <= 2 {
        bail!("Invalid registrar AK (TPM2B_PUBLIC) length (<= 2)");
    }
    let ak_bytes = &registrar_ak_raw[2..];
    let registrar_ak = pkey_from_tpm2b_public(ak_bytes)
        .map_err(|e| anyhow!(format!("parse registrar AK (TPM2B_PUBLIC): {e}")))?;
    let evidence_ak = create_sm2_pkey(&evidence.ak_pubkey)?;
    if registrar_ak.public_key_to_der()? != evidence_ak.public_key_to_der()? {
        bail!("AK public key mismatch with keylime registrar");
    }

    Ok(trust)
}

fn parse_hygon_tpm_evidence(
    hygon_tpm_evidence: HygonTpmEvidence,
    boot: Option<&BootLog<'_>>,
) -> Result<TeeEvidenceParsedClaim> {
    let mut parsed_claims = Map::new();
    let engine = base64::engine::general_purpose::STANDARD;

    if let Some(ek_cert) = hygon_tpm_evidence.ek_cert {
        let ek_cert_x509 = X509::from_pem(ek_cert.as_bytes())?;
        let ek_issuer_name = ek_cert_x509.issuer_name();

        let mut ek_issuer_info = Map::new();
        for entry in ek_issuer_name.entries() {
            ek_issuer_info.insert(
                String::from_utf8_lossy(entry.object().nid().short_name()?.as_bytes()).to_string(),
                serde_json::Value::String(
                    String::from_utf8_lossy(entry.data().as_slice()).to_string(),
                ),
            );
        }

        parsed_claims.insert(
            "EK_cert_issuer".to_string(),
            serde_json::Value::Object(ek_issuer_info),
        );
    }

    for quote in hygon_tpm_evidence.quote.values() {
        let tpm_quote = Attest::unmarshall(&engine.decode(quote.attest_body.clone())?)?;
        parsed_claims.insert(
            "quote.signer".to_string(),
            serde_json::Value::String(hex::encode(tpm_quote.qualified_signer().value())),
        );
        parsed_claims.insert(
            "quote.clock_info".to_string(),
            serde_json::Value::String(tpm_quote.clock_info().clock().to_string()),
        );
        parsed_claims.insert(
            "quote.firmware_version".to_string(),
            serde_json::Value::String(tpm_quote.firmware_version().to_string()),
        );
        parsed_claims.insert(
            "report_data".to_string(),
            serde_json::Value::String(hex::encode(tpm_quote.extra_data().value())),
        );
    }

    if let Some(log) = boot {
        log.raw_claims(&mut parsed_claims, true)?;
    }

    if let Some(aael) = hygon_tpm_evidence.aa_eventlog {
        let aa_ccel_data = base64::engine::general_purpose::STANDARD.decode(aael)?;
        let aa_ccel = CcEventLog::try_from(aa_ccel_data)?;
        let result = serde_json::to_value(aa_ccel.clone().log)?;
        parsed_claims.insert("uefi_event_logs".to_string(), result);
    }

    Ok(Value::Object(parsed_claims) as TeeEvidenceParsedClaim)
}

impl HygonTpmQuote {
    fn verify_signature(&self, ak_pubkey: &HygonSm2PublicKey) -> Result<()> {
        let (sig_r, sig_s) = extract_sm2_signature_components(&self.attest_sig)?;
        let attest_body = base64::engine::general_purpose::STANDARD.decode(&self.attest_body)?;

        // TPM2 SM2 quotes sign SM3(attest_body) directly per the TPM2 spec —
        // there is no GB/T 32918 ZA pre-processing. OpenSSL's EVP_DigestVerify
        // path either applies ZA (digest mismatch) or, on a plain EC PKey,
        // dispatches to ECDSA verify (wrong algorithm). Run the SM2 verify
        // equation (GB/T 32918.2 §7.1) directly against e = SM3(attest_body).
        let mut hasher = Sm3::new();
        hasher.update(&attest_body);
        let e_bytes = hasher.finalize();
        let e = BigNum::from_slice(&e_bytes)?;

        let nid = Nid::from_raw(openssl_sys::NID_sm2);
        let group = EcGroup::from_curve_name(nid)?;
        let mut ctx = BigNumContext::new()?;
        let mut order = BigNum::new()?;
        group.order(&mut order, &mut ctx)?;

        let one = BigNum::from_u32(1)?;
        if sig_r < one || sig_r >= order || sig_s < one || sig_s >= order {
            bail!("Verify Hygon TPM quote signature failed");
        }

        let mut t = BigNum::new()?;
        t.mod_add(&sig_r, &sig_s, &order, &mut ctx)?;
        if t.num_bits() == 0 {
            bail!("Verify Hygon TPM quote signature failed");
        }

        let bx = BigNum::from_hex_str(&ak_pubkey.x)?;
        let by = BigNum::from_hex_str(&ak_pubkey.y)?;
        let mut q = EcPoint::new(&group)?;
        q.set_affine_coordinates_gfp(&group, &bx, &by, &mut ctx)?;

        let mut p = EcPoint::new(&group)?;
        p.mul_full(&group, &sig_s, &q, &t, &mut ctx)?;

        let mut x1 = BigNum::new()?;
        let mut y1 = BigNum::new()?;
        p.affine_coordinates_gfp(&group, &mut x1, &mut y1, &mut ctx)?;

        let mut r_check = BigNum::new()?;
        r_check.mod_add(&e, &x1, &order, &mut ctx)?;

        if r_check != sig_r {
            bail!("Verify Hygon TPM quote signature failed");
        }

        info!("Verify Hygon TPM quote signature successfully");
        Ok(())
    }

    fn check_report_data(&self, expected_report_data: &[u8]) -> Result<()> {
        let engine = base64::engine::general_purpose::STANDARD;
        let quote_data = Attest::unmarshall(&engine.decode(&self.attest_body)?)?
            .extra_data()
            .value()
            .to_vec();

        let expected_report_data = if expected_report_data.len() > TPM_REPORT_DATA_SIZE {
            &expected_report_data[..TPM_REPORT_DATA_SIZE]
        } else {
            expected_report_data
        };
        let quote_data = if quote_data.len() > TPM_REPORT_DATA_SIZE {
            &quote_data[..TPM_REPORT_DATA_SIZE]
        } else {
            &quote_data
        };

        if !quote_data.starts_with(expected_report_data) {
            debug!(
                "Expect REPORT_DATA: {}, Quote report data: {}",
                hex::encode(expected_report_data),
                hex::encode(quote_data)
            );
            bail!("Expected REPORT_DATA is different from that in Hygon TPM quote");
        }

        Ok(())
    }

    fn check_pcrs(&self, pcr_algorithm: &str) -> Result<()> {
        let attest = Attest::unmarshall(
            &base64::engine::general_purpose::STANDARD.decode(&self.attest_body)?,
        )?;
        let AttestInfo::Quote { info } = attest.attested() else {
            bail!("Invalid Hygon TPM quote");
        };

        ensure!(
            pcr_algorithm == PCR_BANK_SM3,
            "Unsupported Hygon TPM PCR bank"
        );
        PcrBank::Sm3.check_selection(info.pcr_selection(), &self.pcrs)?;
        let quote_pcr_digest = info.pcr_digest();
        let mut hasher = Sm3::new();
        for pcr in self.pcrs.iter() {
            hasher.update(hex::decode(pcr)?);
        }
        let pcr_digest = hasher.finalize().to_vec();

        if quote_pcr_digest[..] != pcr_digest[..] {
            bail!(
                "[{pcr_algorithm}] Digest in quote ({}) is unmatched to digest of PCR ({})",
                hex::encode(&quote_pcr_digest[..]),
                hex::encode(&pcr_digest),
            );
        }

        info!("Check Hygon TPM {pcr_algorithm} PCRs successfully");
        Ok(())
    }
}

fn pkey_from_tpm2b_public(tpm2b_public: &[u8]) -> Result<PKey<openssl::pkey::Public>> {
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::structures::Public;

    let public = Public::unmarshall(tpm2b_public)
        .map_err(|e| anyhow!(format!("unmarshall TPM2B_PUBLIC: {e}")))?;

    match public {
        Public::Ecc {
            parameters, unique, ..
        } => {
            let nid = match parameters.ecc_curve() {
                EccCurve::NistP256 => Nid::X9_62_PRIME256V1,
                EccCurve::NistP384 => Nid::SECP384R1,
                EccCurve::NistP521 => Nid::SECP521R1,
                EccCurve::Sm2P256 => Nid::from_raw(openssl_sys::NID_sm2),
                _ => bail!("Unsupported ECC curve in TPM2B_PUBLIC"),
            };
            let group = EcGroup::from_curve_name(nid)?;
            let mut ctx = BigNumContext::new()?;
            let bx = BigNum::from_slice(unique.x().value())?;
            let by = BigNum::from_slice(unique.y().value())?;
            let mut ec_point = EcPoint::new(&group)?;
            ec_point.set_affine_coordinates_gfp(&group, &bx, &by, &mut ctx)?;
            let ec_key = EcKey::from_public_key(&group, &ec_point)?;
            Ok(PKey::from_ec_key(ec_key)?)
        }
        _ => bail!("Unsupported or invalid TPM public key"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_aggregate_cannot_be_relabelled_or_repartitioned() {
        // TPMS_ATTEST with empty signer and qualifying data. Test only
        // the PCR checks performed after signature verification.
        let quote = |alg: u16, selection: [u8; 3]| {
            let mut body = 0xff544347u32.to_be_bytes().to_vec();
            body.extend(0x8018u16.to_be_bytes());
            body.extend([0; 2 + 2 + 17 + 8]);
            body.extend(1u32.to_be_bytes());
            body.extend(alg.to_be_bytes());
            body.push(3);
            body.extend(selection);
            body.extend(32u16.to_be_bytes());
            body.extend(Sm3::digest([0; 24 * 32]));
            HygonTpmQuote {
                attest_body: base64::engine::general_purpose::STANDARD.encode(body),
                attest_sig: String::new(),
                pcrs: vec!["00".repeat(32); 24],
            }
        };
        let mut valid = quote(0x12, [0xff; 3]);
        valid.check_pcrs("SM3").unwrap();
        assert!(valid.check_pcrs("SHA256").is_err());
        assert!(valid.check_report_data(&[1; 32]).is_err());
        assert!(quote(0x0b, [0xff; 3]).check_pcrs("SM3").is_err());
        assert!(quote(0x12, [0xfe, 0xff, 0xff]).check_pcrs("SM3").is_err());
        valid.pcrs[4] = "00".repeat(31);
        valid.pcrs[5] = "00".repeat(33);
        assert!(valid.check_pcrs("SM3").is_err());
    }
}
