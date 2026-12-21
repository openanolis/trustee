// Copyright (c) 2024 Alibaba Cloud
// Copyright (c) 2025 Intel Corporation.
//
// SPDX-License-Identifier: Apache-2.0
//

use crate::ccel::tcg_enum::{TcgAlgorithm, TcgEventType};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use scroll::{Pread, LE};
use serde::{Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};
use sm3::Sm3;
use std::collections::HashMap;
use std::convert::TryFrom;
use std::mem::size_of;

pub mod ccel;

pub const GUID_SIZE: usize = 16;

#[derive(Clone, Serialize)]
pub struct CcEventLog {
    #[serde(rename = "uefi_event_logs")]
    pub log: Vec<EventlogEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventlogEntry {
    pub details: EventDetails,
    pub digests: Vec<ElDigest>,
    pub event: String,
    pub index: u32,
    #[serde(rename = "type_name")]
    pub event_type: TcgEventType,
}

/// A boot digest covered by RTMR replay. Event labels and device paths help
/// select the reference value, but are not themselves signed by the quote.
#[derive(Debug, Serialize)]
pub struct ReplayedBootEvent<'a> {
    component: &'static str,
    index: u32,
    #[serde(rename = "type_name")]
    event_type: TcgEventType,
    digests: [&'a ElDigest; 1],
}

#[derive(Debug, Clone, Serialize)]
pub struct ElDigest {
    pub alg: TcgAlgorithm,
    #[serde(serialize_with = "serialize_digest_as_hex")]
    pub digest: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct EventDetails {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub unicode_name: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub unicode_name_length: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub variable_data: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub variable_data_length: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub variable_name: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_paths: Option<Vec<String>>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct ReferenceMeasurement {
    pub index: u32,
    pub algorithm: TcgAlgorithm,
    pub reference: Vec<u8>,
}

impl EventDetails {
    pub fn from_string(s: String) -> Self {
        Self {
            string: Some(s),
            unicode_name: None,
            unicode_name_length: None,
            variable_data: None,
            variable_data_length: None,
            variable_name: None,
            device_paths: None,
            data: None,
        }
    }

    pub fn empty() -> Self {
        Self {
            string: None,
            unicode_name: None,
            unicode_name_length: None,
            variable_data: None,
            variable_data_length: None,
            variable_name: None,
            device_paths: None,
            data: None,
        }
    }
}

fn serialize_digest_as_hex<S>(digest: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&hex::encode(digest))
}

#[derive(Default)]
struct BootComponents<'a> {
    shim: Option<&'a [u8]>,
    grub: Option<&'a [u8]>,
    linux: Option<&'a str>,
    cmdline: Option<&'a str>,
    kernel: bool,
    initrd: bool,
}

impl<'a> BootComponents<'a> {
    // File descriptions identify which RVPS reference to consult. GRUB
    // commands, unlike image descriptions, also have a measurable payload.
    fn component(
        &mut self,
        entry: &'a EventlogEntry,
        digest: &'a ElDigest,
    ) -> Result<Option<&'static str>> {
        if entry.index == 2 {
            let mut component = None;
            for path in entry.details.device_paths.iter().flatten() {
                let Some(file) = path.strip_prefix("File(").and_then(|s| s.strip_suffix(')'))
                else {
                    continue;
                };
                let name = file.rsplit(['/', '\\']).next().unwrap_or_default();
                ensure!(
                    !(name.contains("grub") && name.contains("shim")),
                    "Ambiguous EFI application"
                );
                if let Some(role) = ["shim", "grub"]
                    .into_iter()
                    .find(|role| name.starts_with(role))
                {
                    ensure!(component.is_none(), "Ambiguous EFI application");
                    component = Some(role);
                }
            }
            let seen = match component {
                Some("shim") => &mut self.shim,
                Some("grub") => &mut self.grub,
                _ => return Ok(None),
            };
            if let Some(previous) = seen.replace(&digest.digest) {
                ensure!(previous == digest.digest, "Conflicting EFI images");
                return Ok(None);
            }
            return Ok(component);
        }
        // The RTMR authenticates digests, not event types. Once the kernel
        // load begins, an unrecognized event could conceal a conflicting
        // command line. Earlier records can include firmware and shim data.
        let loading = self.linux.is_some() || self.cmdline.is_some() || self.kernel || self.initrd;
        if entry.event_type != TcgEventType::EvIpl {
            ensure!(
                !loading,
                "Unexpected event in the kernel measurement stream"
            );
            return Ok(None);
        }
        let label = entry.details.string.as_deref().unwrap_or_default();
        let (text, command) = if let Some(text) = label.strip_prefix("grub_cmd ") {
            (text, true)
        } else if let Some(text) = label
            .strip_prefix("grub_kernel_cmdline ")
            .or_else(|| label.strip_prefix("kernel_cmdline "))
            .or_else(|| label.strip_prefix("kernel_cmdline: "))
        {
            (text, false)
        } else {
            ensure!(
                !["grub_cmd", "grub_kernel_cmdline", "kernel_cmdline"]
                    .iter()
                    .any(|prefix| label.starts_with(prefix)),
                "Malformed GRUB command label"
            );
            let (component, seen) = match label.split_ascii_whitespace().next_back() {
                Some("Kernel") if !label.contains("Initrd") => ("kernel", &mut self.kernel),
                Some("Initrd") if !label.contains("Kernel") => ("initrd", &mut self.initrd),
                _ => {
                    ensure!(!loading, "Unrecognized kernel measurement");
                    return Ok(None);
                }
            };
            ensure!(!*seen, "Ambiguous {component} measurement");
            *seen = true;
            return Ok(Some(component));
        };

        // Both GRUB fixtures have an extra padding byte after the first NUL.
        // The command digest covers the NUL. The final cmdline digest does not.
        let raw = STANDARD.decode(&entry.event)?;
        let suffix = raw
            .strip_prefix(label.as_bytes())
            .context("Invalid GRUB label")?;
        ensure!(
            !text.is_empty() && matches!(suffix, [] | [0] | [0, _]),
            "Invalid GRUB payload"
        );
        let measured = if command {
            ensure!(!suffix.is_empty(), "Unterminated GRUB command");
            &raw[label.len() - text.len()..=label.len()]
        } else {
            text.as_bytes()
        };
        let expected = match digest.alg {
            TcgAlgorithm::Sha384 => Sha384::digest(measured).to_vec(),
            TcgAlgorithm::Sm3 => Sm3::digest(measured).to_vec(),
            _ => bail!("Unsupported boot algorithm"),
        };
        ensure!(expected == digest.digest, "GRUB payload digest mismatch");
        if command {
            let mut words = text
                .trim_ascii_start()
                .splitn(2, |c: char| c.is_ascii_whitespace());
            if !matches!(words.next(), Some("linux" | "linuxefi" | "linux16")) {
                return Ok(None);
            }
            let args = words.next().context("Missing Linux arguments")?;
            ensure!(
                !args.is_empty() && self.linux.is_none(),
                "Ambiguous Linux command"
            );
            self.linux = Some(args);
        } else {
            ensure!(self.cmdline.is_none(), "Ambiguous final command line");
            self.cmdline = Some(text);
        }
        if let (Some(linux), Some(cmdline)) = (self.linux, self.cmdline) {
            ensure!(linux == cmdline, "GRUB and kernel command lines differ");
        }
        Ok(Some("kernel_cmdline"))
    }
}

impl CcEventLog {
    pub fn replay_and_match(&self, data: Vec<ReferenceMeasurement>) -> Result<()> {
        self.match_registers(&data)
    }

    fn match_registers(&self, data: &[ReferenceMeasurement]) -> Result<()> {
        let digest_map = collect_digests_by_index(&self.log);

        for item in data.iter() {
            let calculated_ccel_rtmr = replay(&digest_map, item.index, item.algorithm)?;
            if calculated_ccel_rtmr != item.reference {
                bail!(
                    "CCEL eventlog does not pass RTMR [{}] check. CCEL value: {}, Quote value: {}",
                    item.index,
                    hex::encode(calculated_ccel_rtmr),
                    hex::encode(&item.reference)
                );
            }
        }
        Ok(())
    }

    /// Replay the signed TDX or CSV registers before exposing the boot events
    /// used by the default policy. Both platforms use CCEL index 2 for EFI
    /// applications and 3 for GRUB measurements. Index 4 is reserved for AAEL.
    pub fn replay_and_extract_boot(
        &self,
        data: &[ReferenceMeasurement],
    ) -> Result<Vec<ReplayedBootEvent<'_>>> {
        self.match_registers(data)?;
        let mut components = BootComponents::default();
        let mut boot = Vec::new();
        for entry in &self.log {
            if !matches!(
                (entry.index, entry.event_type),
                (2, TcgEventType::EvEfiBootServicesApplication) | (3, _)
            ) {
                continue;
            }
            let mut replayed = entry.digests.iter().filter(|digest| {
                matches!(digest.alg, TcgAlgorithm::Sha384 | TcgAlgorithm::Sm3)
                    && data.iter().any(|reference| {
                        reference.index == entry.index && reference.algorithm == digest.alg
                    })
            });
            let Some(digest) = replayed.next() else {
                continue;
            };
            if replayed.next().is_some() {
                bail!("Ambiguous boot digest in register {}", entry.index);
            }
            let component = match components.component(entry, digest) {
                Ok(Some(component)) => component,
                Ok(None) => continue,
                Err(error) => {
                    log::warn!("Boot events cannot be appraised: {error}");
                    return Ok(Vec::new());
                }
            };
            boot.push(ReplayedBootEvent {
                component,
                index: entry.index,
                event_type: entry.event_type,
                digests: [digest],
            });
        }
        Ok(boot)
    }

    /// Project AAEL entries from registers already replayed against a signed
    /// quote. Use only registers dedicated to AAEL. Every entry in those
    /// registers must bind its tagged payload to the digest used for replay.
    pub fn aael_from_replayed_registers(
        &self,
        algorithm: TcgAlgorithm,
        registers: &[u32],
    ) -> Result<Vec<&EventlogEntry>> {
        self.log
            .iter()
            .filter(|entry| registers.contains(&entry.index))
            .map(|entry| {
                anyhow::ensure!(
                    entry.event_type == TcgEventType::EvEventTag
                        && entry.details.unicode_name.as_deref() == Some("AAEL"),
                    "Unexpected event type in AAEL register {}",
                    entry.index
                );
                let data = STANDARD.decode(&entry.event)?;
                let payload_digest = match algorithm {
                    TcgAlgorithm::Sha256 => Sha256::digest(&data).to_vec(),
                    TcgAlgorithm::Sha384 => Sha384::digest(&data).to_vec(),
                    TcgAlgorithm::Sm3 => Sm3::digest(&data).to_vec(),
                    _ => bail!("Unsupported AAEL hash algorithm {algorithm:?}"),
                };
                let mut digests = entry
                    .digests
                    .iter()
                    .filter(|digest| digest.alg == algorithm);
                anyhow::ensure!(
                    digests
                        .next()
                        .is_some_and(|digest| digest.digest == payload_digest)
                        && digests.next().is_none(),
                    "AAEL payload digest mismatch in register {}",
                    entry.index
                );
                Ok(entry)
            })
            .collect()
    }
}

fn collect_digests_by_index(ccel: &[EventlogEntry]) -> HashMap<u32, Vec<ElDigest>> {
    let mut result: HashMap<u32, Vec<ElDigest>> = HashMap::new();

    for entry in ccel.iter() {
        let digests = result.entry(entry.index).or_default();
        for digest in entry.digests.iter() {
            digests.push(digest.clone());
        }
    }

    result
}

fn replay(
    digest_map: &HashMap<u32, Vec<ElDigest>>,
    index: u32,
    alg: TcgAlgorithm,
) -> Result<Vec<u8>> {
    let digest_size = alg.get_digest_size(alg)?;
    let mut materials = vec![0u8; digest_size];

    if let Some(digests) = digest_map.get(&index) {
        for digest in digests.iter().filter(|d| d.alg == alg) {
            materials = accumulate_hash(alg, materials, &digest.digest)?;
        }
    }

    Ok(materials)
}

fn accumulate_hash(alg: TcgAlgorithm, materials: Vec<u8>, digest: &[u8]) -> Result<Vec<u8>> {
    let result = match alg {
        TcgAlgorithm::Sha256 => hash_with::<Sha256>(&materials, digest),
        TcgAlgorithm::Sha384 => hash_with::<Sha384>(&materials, digest),
        TcgAlgorithm::Sha512 => hash_with::<Sha512>(&materials, digest),
        TcgAlgorithm::Sm3 => hash_with::<Sm3>(&materials, digest),
        _ => bail!("Unsupported Hash algorithm {alg:?}"),
    };

    Ok(result)
}

fn hash_with<D: Digest + Default>(materials: &[u8], digest: &[u8]) -> Vec<u8> {
    let mut hasher = D::default();
    hasher.update(materials);
    hasher.update(digest);
    hasher.finalize().to_vec()
}

impl TryFrom<Vec<u8>> for CcEventLog {
    type Error = anyhow::Error;

    fn try_from(data: Vec<u8>) -> Result<Self> {
        let mut index = 0;
        let mut event_log = Vec::new();
        let mut digest_size_map = HashMap::new();

        parse_initial_entry(&data, &mut index, &mut digest_size_map)?;

        while index < data.len() {
            let entry_opt;
            (entry_opt, index) = parse_eventlog_entry(&data, index, &mut digest_size_map)?;
            if let Some(entry) = entry_opt {
                event_log.push(entry);
            } else if index == 0 {
                break;
            }
        }

        Ok(CcEventLog { log: event_log })
    }
}

/// Parse the first event in the event log which is the informational event
/// TCG_EfiSpecIdEvent (See Section 10.4.5.1 Specification ID Version Event)
/// Docs: <https://trustedcomputinggroup.org/wp-content/uploads/TCG-PC-Client-Platform-Firmware-Profile-Version-1.06-Revision-52_pub-3.pdf>
fn parse_initial_entry(
    data: &[u8],
    index: &mut usize,
    digest_size_map: &mut HashMap<TcgAlgorithm, u16>,
) -> Result<()> {
    let _pcr_index = data
        .gread_with::<u32>(index, LE)
        .map_err(|_| anyhow!("Cannot read PCR index"))?;
    let event_type_num = data
        .gread_with::<u32>(index, LE)
        .map_err(|_| anyhow!("Cannot read event type number"))?;

    let event_type = TcgEventType::try_from(event_type_num)
        .map_err(|_| anyhow!("Unknown event type detected: {event_type_num:#x}"))?;

    *index += 20;
    let event_data_size = data
        .gread_with::<u32>(index, LE)
        .map_err(|_| anyhow!("Cannot read event data size"))?;

    if TcgEventType::EvNoAction == event_type {
        let start = *index;
        let end = start
            .checked_add(event_data_size as usize)
            .ok_or_else(|| anyhow!("Overflow in calculating digest_data range"))?;
        let digest_data = data
            .get(start..end)
            .ok_or_else(|| anyhow!("Out of bounds while reading digest_data"))?;
        *index = end;
        let actual_size = parse_digest_sizes(digest_data, digest_size_map)?;
        if actual_size != event_data_size as usize {
            bail!("Unexpected data size consumed for detecting digests");
        }
    }

    Ok(())
}

fn parse_eventlog_entry(
    data: &[u8],
    mut index: usize,
    digest_size_map: &mut HashMap<TcgAlgorithm, u16>,
) -> Result<(Option<EventlogEntry>, usize)> {
    let stop_flag = data
        .gread_with::<u64>(&mut index, LE)
        .map_err(|e| anyhow::anyhow!("Failed to read potential stop flag: {e:?}"))?;
    index -= size_of::<u64>();
    if stop_flag == 0xFFFFFFFFFFFFFFFF || stop_flag == 0x0000000000000000 {
        return Ok((None, 0));
    }

    let target_measurement_registry = data
        .gread_with::<u32>(&mut index, LE)
        .map_err(|_| anyhow!("Cannot read target measurement registry"))?;

    let event_type_num = data
        .gread_with::<u32>(&mut index, LE)
        .map_err(|_| anyhow!("Cannot read event type number"))?;

    let event_type = TcgEventType::try_from(event_type_num)
        .map_err(|_| anyhow!("Unknown event type detected: {event_type_num:#x}"))?;

    let digests;
    (digests, index) = parse_digests(data, index, digest_size_map)?;

    let event_data_size = data
        .gread_with::<u32>(&mut index, LE)
        .map_err(|_| anyhow!("Cannot read event data size"))? as usize;

    let event_data_raw = data
        .get(index..)
        .and_then(|remaining| remaining.get(..event_data_size))
        .ok_or_else(|| anyhow!("Data is too short: expected at least {event_data_size} bytes"))?
        .to_vec();
    index += event_data_size;

    let event = STANDARD.encode(&event_data_raw);
    let event_result = event_type.get_parser().parse(event_data_raw)?;

    Ok((
        Some(EventlogEntry {
            index: target_measurement_registry,
            event_type,
            digests,
            event,
            details: event_result,
        }),
        index,
    ))
}

fn parse_digest_sizes(
    data: &[u8],
    digest_size_map: &mut HashMap<TcgAlgorithm, u16>,
) -> Result<usize> {
    let mut struct_index = 24;
    let algo_size = data
        .gread_with::<u32>(&mut struct_index, LE)
        .map_err(|_| anyhow!("Cannot read algorithm array size"))?;

    for _ in 0..algo_size {
        let algo_id = data
            .gread_with::<u16>(&mut struct_index, LE)
            .map_err(|_| anyhow!("Cannot read algorithm id"))?;
        let size = data
            .gread_with::<u16>(&mut struct_index, LE)
            .map_err(|_| anyhow!("Cannot read algorithm size"))?;

        let algorithm = TcgAlgorithm::try_from(algo_id as u32)
            .map_err(|_| anyhow!("Unknown algorithm type detected: {algo_id:x}"))?;

        if usize::from(size) != algorithm.get_digest_size(algorithm)? {
            bail!("Invalid digest size for {algorithm:?}: {size}");
        }
        if digest_size_map.insert(algorithm, size).is_some() {
            bail!("Duplicate digest algorithm {algorithm:?} in Spec ID event");
        }
    }

    let vendor_size = *data
        .get(struct_index)
        .ok_or_else(|| anyhow!("Missing vendor info size in Spec ID event"))?
        as usize;
    struct_index += vendor_size + 1;
    Ok(struct_index)
}

fn parse_digests(
    data: &[u8],
    mut index: usize,
    digest_size_map: &HashMap<TcgAlgorithm, u16>,
) -> Result<(Vec<ElDigest>, usize)> {
    let digest_count = data
        .gread_with::<u32>(&mut index, LE)
        .map_err(|_| anyhow!("Cannot read digest count"))?;

    let mut digests: Vec<ElDigest> = Vec::new();
    for _ in 0..digest_count {
        let algo_id = data
            .gread_with::<u16>(&mut index, LE)
            .map_err(|_| anyhow!("Cannot read algorithm id"))?;

        let algorithm = TcgAlgorithm::try_from(algo_id as u32)
            .map_err(|_| anyhow!("Unknown algorithm type detected: {algo_id:x}"))?;

        let size = *digest_size_map
            .get(&algorithm)
            .ok_or_else(|| anyhow!("Missing digest size for algorithm: {algo_id:x}"))?
            as usize;

        if digests.iter().any(|digest| digest.alg == algorithm) {
            bail!("Duplicate digest algorithm {algorithm:?} in event");
        }
        let digest = data
            .get(index..)
            .and_then(|remaining| remaining.get(..size))
            .ok_or_else(|| anyhow!("Truncated {algorithm:?} digest"))?
            .to_vec();
        index += size;

        digests.push(ElDigest {
            alg: algorithm,
            digest,
        });
    }

    Ok((digests, index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ccel::tcg_enum::TcgAlgorithm;
    use crate::CcEventLog;
    use assert_json_diff::assert_json_eq;
    use rstest::rstest;
    use std::fs;
    use std::str::from_utf8;

    #[rstest]
    #[case("./test_data/CCEL_data", "./test_data/CCEL_data_out.json")]
    #[case("./test_data/CCEL_data_ovmf", "./test_data/CCEL_data_ovmf_out.json")]
    #[case("./test_data/CCEL_data_grub", "./test_data/CCEL_data_grub_out.json")]
    #[case(
        "./test_data/CCEL_data_grub_gke",
        "./test_data/CCEL_data_grub_gke_out.json"
    )]
    #[case(
        "./test_data/CCEL_AAEL_alibabacloud",
        "./test_data/CCEL_AAEL_alibabacloud_out.json"
    )]
    #[case("./test_data/CCEL_data_csv", "./test_data/CCEL_data_csv_out.json")]
    fn test_query_digest(#[case] test_data: &str, #[case] expected_data: &str) {
        let ccel_bin = fs::read(test_data).expect("open test data");
        let ccel = CcEventLog::try_from(ccel_bin).expect("parse CCEL eventlog");
        let json = serde_json::to_value(&ccel).unwrap();
        let expected_json_str =
            fs::read_to_string(expected_data).expect("read expected json output failed");
        let expected: Value =
            serde_json::from_str(&expected_json_str).expect("parsing expected json failed");

        assert_json_eq!(expected, json);
    }

    #[test]
    fn aael_projection_requires_matching_event_payload_and_register_bank() {
        let raw = fs::read("./test_data/CCEL_AAEL_alibabacloud").unwrap();
        let mut log = CcEventLog::try_from(raw).unwrap();
        let entries = log
            .aael_from_replayed_registers(TcgAlgorithm::Sha384, &[4])
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert!(log
            .aael_from_replayed_registers(TcgAlgorithm::Sha256, &[4])
            .is_err());
        let entry = log.log.iter_mut().find(|entry| entry.index == 4).unwrap();
        entry.event = STANDARD.encode(b"invalid tagged payload");
        assert!(log
            .aael_from_replayed_registers(TcgAlgorithm::Sha384, &[4])
            .is_err());
    }

    #[rstest]
    #[case::tdx(
        "CCEL_AAEL_alibabacloud", TcgAlgorithm::Sha384, "SHA-384",
        "3b0b906140fcea689c8774ac1eafcf0fef8e22ba81a047fd750ebd7df3235c2704df6106a758e31e5645e9838ff37406",
        "35f2801338c1b5fce96518f058c37e0fe9ed247a12dcd5f50d9c18fe4b6c71311bb63fca2640c7915817b6aa412a8480"
    )]
    #[case::csv(
        "CCEL_data_csv",
        TcgAlgorithm::Sm3,
        "SM3",
        "0559c2040dc2045fe06015787de4d4b4d8636a99d298046c52700a100f1fdb64",
        "287078930b845b372d7a9504f34d09db7a1ca65c17f59c86fb388bdb4a2bb994"
    )]
    fn boot_projection_uses_only_replayed_digests(
        #[case] fixture: &str,
        #[case] algorithm: TcgAlgorithm,
        #[case] label: &str,
        #[case] efi: &str,
        #[case] ipl: &str,
    ) {
        let mut log =
            CcEventLog::try_from(fs::read(format!("./test_data/{fixture}")).unwrap()).unwrap();
        let references = [(2, efi), (3, ipl)].map(|(index, value)| ReferenceMeasurement {
            index,
            algorithm,
            reference: hex::decode(value).unwrap(),
        });
        let boot = log.replay_and_extract_boot(&references).unwrap();
        assert_eq!(
            boot.iter().map(|event| event.component).collect::<Vec<_>>(),
            [
                "shim",
                "grub",
                "kernel_cmdline",
                "kernel",
                "kernel_cmdline",
                "initrd"
            ]
        );
        let expected = serde_json::to_value(&boot).unwrap();
        assert_eq!(expected[0]["index"], 2);
        assert_eq!(expected[0]["type_name"], "EV_EFI_BOOT_SERVICES_APPLICATION");
        assert_eq!(expected[3]["index"], 3);
        assert_eq!(expected[3]["type_name"], "EV_IPL");
        assert_eq!(expected[3]["component"], "kernel");
        assert_eq!(expected[3]["digests"][0]["alg"], label);
        assert_eq!(
            log.replay_and_extract_boot(&references[..1]).unwrap().len(),
            2
        );

        // RTMRs must never retry a TPM-specific double extension.
        for register in &references {
            let mut doubled = vec![0; register.reference.len()];
            for entry in log.log.iter().filter(|entry| entry.index == register.index) {
                let digest = &entry.digests[0].digest;
                doubled = accumulate_hash(algorithm, doubled, digest).unwrap();
                if matches!(
                    entry.event_type,
                    TcgEventType::EvEfiAction | TcgEventType::EvSeparator | TcgEventType::EvIpl
                ) {
                    doubled = accumulate_hash(algorithm, doubled, digest).unwrap();
                }
            }
            let mut invalid = register.clone();
            invalid.reference = doubled;
            assert!(log.replay_and_extract_boot(&[invalid]).is_err());
        }

        // Changing the description leaves the RTMRs untouched. It cannot
        // authenticate a different command line or select a different bank.
        let mut changed = log.clone();
        let line = changed
            .log
            .iter_mut()
            .find(|entry| {
                entry
                    .details
                    .string
                    .as_deref()
                    .is_some_and(|s| s.starts_with("grub_kernel_cmdline "))
            })
            .unwrap();
        let text = line.details.string.as_mut().unwrap();
        text.push_str(" changed");
        line.event = STANDARD.encode(text.as_bytes());
        assert!(changed
            .replay_and_extract_boot(&references)
            .unwrap()
            .is_empty());

        let mut efi = log.clone();
        let image = efi
            .log
            .iter()
            .find(|entry| entry.event_type == TcgEventType::EvEfiBootServicesApplication)
            .unwrap()
            .clone();
        efi.log.push(image);
        let images = |log: &CcEventLog| {
            let reference = replay(&collect_digests_by_index(&log.log), 2, algorithm).unwrap();
            log.replay_and_extract_boot(&[ReferenceMeasurement {
                index: 2,
                algorithm,
                reference,
            }])
            .unwrap()
            .len()
        };
        assert_eq!(images(&efi), 2);
        efi.log.last_mut().unwrap().digests[0].digest[0] ^= 1;
        assert_eq!(images(&efi), 0);

        let kernel = log
            .log
            .iter_mut()
            .find(|entry| entry.details.string.as_deref() == Some("grub_linuxefi Kernel"))
            .unwrap();
        let mut unrelated = kernel.clone();
        unrelated.index = 4;
        kernel.digests.insert(
            0,
            ElDigest {
                alg: TcgAlgorithm::Sha256,
                digest: vec![0xab; 32],
            },
        );
        let mut wrong_bank = kernel.clone();
        wrong_bank.digests.truncate(1);
        log.log.extend([unrelated, wrong_bank]);
        let projected = log.replay_and_extract_boot(&references).unwrap();
        assert_eq!(serde_json::to_value(projected).unwrap(), expected);
        assert!(log.log.iter().any(|entry| entry.digests.len() == 2));

        let mut invalid = references;
        invalid[1].reference[0] ^= 1;
        assert!(log.replay_and_extract_boot(&invalid).is_err());
    }

    #[test]
    fn boot_projection_handles_cmdline_variants_and_rejects_conflicting_commands() {
        let algorithm = TcgAlgorithm::Sha384;
        let event = |prefix: &str, data: &str| {
            let label = format!("{prefix}{data}");
            let mut measured = data.as_bytes().to_vec();
            if prefix == "grub_cmd " {
                measured.push(0);
            }
            EventlogEntry {
                index: 3,
                event_type: TcgEventType::EvIpl,
                event: STANDARD.encode(format!("{label}\0")),
                details: EventDetails::from_string(label),
                digests: vec![ElDigest {
                    alg: algorithm,
                    digest: Sha384::digest(measured).to_vec(),
                }],
            }
        };
        let components = |log: Vec<EventlogEntry>| {
            let reference = replay(&collect_digests_by_index(&log), 3, algorithm).unwrap();
            CcEventLog { log }
                .replay_and_extract_boot(&[ReferenceMeasurement {
                    index: 3,
                    algorithm,
                    reference,
                }])
                .unwrap()
                .into_iter()
                .map(|event| event.component)
                .collect::<Vec<_>>()
        };
        let linux = event("grub_cmd ", "linuxefi /vmlinuz quiet");
        let line = event("kernel_cmdline ", "/vmlinuz quiet");
        assert_eq!(components(vec![linux.clone()]), ["kernel_cmdline"]);
        assert_eq!(components(vec![line.clone()]), ["kernel_cmdline"]);
        let mut disguised = event("grub_kernel_cmdline ", "/vmlinuz changed");
        disguised.details = EventDetails::from_string("MokList".to_owned());
        disguised.event = STANDARD.encode(b"MokList\0");
        assert!(components(vec![linux.clone(), disguised.clone()]).is_empty());
        disguised.event_type = TcgEventType::EvEfiBootServicesApplication;
        assert!(components(vec![linux.clone(), disguised]).is_empty());
        assert_eq!(
            components(vec![
                event("grub_cmd ", "echo Kernel"),
                line.clone(),
                linux.clone()
            ]),
            ["kernel_cmdline", "kernel_cmdline"]
        );
        assert!(components(vec![line.clone(), line]).is_empty());
        assert!(components(vec![
            linux,
            event("grub_kernel_cmdline ", "/vmlinuz changed")
        ])
        .is_empty());
        assert!(components(vec![event("grub_cmd ", "linux_invalid /vmlinuz")]).is_empty());
    }

    #[test]
    fn reject_malformed_digest_lists() {
        let mut spec = vec![0; 24];
        spec.extend(1_u32.to_le_bytes());
        spec.extend([0x0c, 0, 48, 0]);
        assert!(parse_digest_sizes(&spec, &mut HashMap::new()).is_err());
        spec.push(0);
        spec[30] = 47;
        assert!(parse_digest_sizes(&spec, &mut HashMap::new()).is_err());
        spec[30] = 48;
        spec[24] = 2;
        spec.splice(32..32, [0x0c, 0, 48, 0]);
        assert!(parse_digest_sizes(&spec, &mut HashMap::new()).is_err());

        let sizes = HashMap::from([(TcgAlgorithm::Sha384, 48)]);
        let mut event = vec![1, 0, 0, 0, 0x0c, 0];
        event.extend([0; 47]);
        assert!(parse_digests(&event, 0, &sizes).is_err());
        event.push(0);
        event[0] = 2;
        event.extend_from_within(4..);
        assert!(parse_digests(&event, 0, &sizes).is_err());
    }

    #[rstest]
    #[case("./test_data/CCEL_data",
        b"2dc712306a963eadb894ad47dbaa17df44814151555aee11cbb843becca88950ffd079664902e6f22c66f7c8213543f4",
        b"0fa3be56af61208bbd179dc7b124988eb929319154663c539d6f46445ecac2fec287075047ff7bd1922829fec28cd3cf",
        b"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        b"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    )]
    #[case("./test_data/CCEL_data_ovmf",
        b"8566f998798db09443b244c62de9a3041fb02e2e6936c4396d784bba2e90177329ec5aba3bb484404f2ab9cc90abe193",
        b"775b9f6bfe99f8a31396f0d0218e67ffa796d3b96ccf961cbb0deba48c79c00f082cda1a5567c1c16305f1fc210c13c6",
        b"94eaf7a7bf398ed8d888c91057ae0261802e4f3df084213a76ca7f0b5055ac9d2241de43cd58d9e8b49c503bbf25f34a",
        b"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    )]
    #[case("./test_data/CCEL_data_grub",
        b"cec0a104f691f60da2387fea3c2de00c4ac035e2bb479ff02edcce69039d9e9907f0b3e55031da3dc7038f423adebd79",
        b"6c289e0c62182d41ebe97bdbc9872d10998a08eaa86adcdc684001a363207ee72942c7522cdf00a4bbc3d784bed7b670",
        b"08919d017ba0e52cd6d966351c7de16fe76c1d3d3d3da4554239e4c7d16cb8b82a94e7eaea3a0e6e18eb690b999fd31e",
        b"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    )]
    #[case("./test_data/CCEL_data_gcp",
        b"3300980705adf09d28b707b79699d9874892164280832be2c386a715b6e204e0897fb564a064f810659207ba862b304f",
        b"204d49f78d29918fe7b2f694e76653861a0c2a018987d2c3a54266eff737232524cf0af68c4d180e2f8c2c0937f21967",
        b"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        b"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    )]
    #[case::gke_with_rtmr_0_no_action("./test_data/CCEL_data_grub_gke",
        b"bc9945139042cf2cc75caf920aa57f14884ecfd7e893bccc51250c8ce90eb53ce72741e6adaa18183eb1331a87d4544a",
        b"c17cb288a4dee302bb9ed8d27257a168f3264ad68cab53757f37eeaa7039657fa887cad65cf910e0fdc435ff110f8a7b",
        b"334aeba2c985f8886cea97d1ecffbd512769d528b9a94009583db667ad7d2faa7d37fa145d75b192ceee2d2f10b2eb6d",
        b"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    )]
    fn test_rtmr_integrity(
        #[case] test_data: &str,
        #[case] rtmr0: &[u8],
        #[case] rtmr1: &[u8],
        #[case] rtmr2: &[u8],
        #[case] rtmr3: &[u8],
    ) {
        let ccel_bin = fs::read(test_data).unwrap();
        let ccel = CcEventLog::try_from(ccel_bin).unwrap();

        let compare_obj: Vec<ReferenceMeasurement> = vec![
            ReferenceMeasurement {
                index: 1,
                algorithm: TcgAlgorithm::Sha384,
                reference: hex::decode(rtmr0).unwrap(),
            },
            ReferenceMeasurement {
                index: 2,
                algorithm: TcgAlgorithm::Sha384,
                reference: hex::decode(rtmr1).unwrap(),
            },
            ReferenceMeasurement {
                index: 3,
                algorithm: TcgAlgorithm::Sha384,
                reference: hex::decode(rtmr2).unwrap(),
            },
            ReferenceMeasurement {
                index: 4,
                algorithm: TcgAlgorithm::Sha384,
                reference: hex::decode(rtmr3).unwrap(),
            },
        ];

        let rtmr_result = ccel.replay_and_match(compare_obj);

        assert!(rtmr_result.is_ok());
    }

    #[rstest]
    #[case("./test_data/CCEL_data_gcp",
        b"3300980705adf09d28b707b79699d9874892164280832be2c386a715b6e204e0897fb564a064f810659207ba862b304d",
        b"204d49f78d29918fe7b2f694e76653861a0c2a018987d2c3a54266eff737232524cf0af68c4d180e2f8c2c0937f21967",
        true,
        String::from("3300980705adf09d28b707b79699d9874892164280832be2c386a715b6e204e0897fb564a064f810659207ba862b304f"
        )
    )]
    #[case("./test_data/CCEL_data",
        b"2dc712306a963eadb894ad47dbaa17df44814151555aee11cbb843becca88950ffd079664902e6f22c66f7c8213543f4",
        b"2fa3be56af61208bbd179dc7b124988eb929319154663c539d6f46445ecac2fec287075047ff7bd1922829fec28cd3cf",
        false,
        String::from("0fa3be56af61208bbd179dc7b124988eb929319154663c539d6f46445ecac2fec287075047ff7bd1922829fec28cd3cf"
        )
    )]
    fn test_rtmr_integrity_error(
        #[case] test_data: &str,
        #[case] rtmr0: &[u8],
        #[case] rtmr1: &[u8],
        #[case] first_wrong: bool,
        #[case] ccel_wrong_rtmr_value: String,
    ) {
        let ccel_bin = fs::read(test_data).unwrap();
        let ccel = CcEventLog::try_from(ccel_bin).unwrap();

        let compare_obj: Vec<ReferenceMeasurement> = vec![
            ReferenceMeasurement {
                index: 1,
                algorithm: TcgAlgorithm::Sha384,
                reference: hex::decode(rtmr0).unwrap(),
            },
            ReferenceMeasurement {
                index: 2,
                algorithm: TcgAlgorithm::Sha384,
                reference: hex::decode(rtmr1).unwrap(),
            },
        ];

        let rtmr_result = ccel.replay_and_match(compare_obj);

        assert!(rtmr_result.is_err());

        let wrong_index = if first_wrong { 1 } else { 2 };
        let expected = if first_wrong { rtmr0 } else { rtmr1 };
        let expected_err_msg = format!(
            "CCEL eventlog does not pass RTMR [{}] check. CCEL value: {}, Quote value: {}",
            wrong_index,
            ccel_wrong_rtmr_value,
            from_utf8(expected).expect("utf8 error"),
        );

        assert_eq!(rtmr_result.unwrap_err().to_string(), expected_err_msg);
    }
}
