// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0

//! TPM event data describes a measurement. It is generally *not* the data
//! extended into a PCR. Keep the legacy, descriptive claims separate from
//! the ordered digest streams which can be authenticated by a quote.

use super::*;
use byteorder::{LittleEndian, ReadBytesExt};
use sm3::Sm3;
use tss_esapi::structures::PcrSelectionList;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PcrBank {
    Sha1,
    Sha256,
    Sm3,
}

impl PcrBank {
    pub(crate) fn quote_key(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sm3 => "SM3",
        }
    }

    fn tcg(self) -> TcgAlgorithm {
        match self {
            Self::Sha1 => TcgAlgorithm::Sha1,
            Self::Sha256 => TcgAlgorithm::Sha256,
            Self::Sm3 => TcgAlgorithm::Sm3,
        }
    }

    pub(super) fn digest_len(self) -> usize {
        if self == Self::Sha1 {
            20
        } else {
            32
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sm3 => Sm3::digest(data).to_vec(),
        }
    }

    pub(super) fn extend(self, current: &[u8], digest: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            current.len() == self.digest_len() && digest.len() == self.digest_len(),
            "Invalid {} PCR or digest length",
            self.quote_key()
        );
        Ok(self.hash(&[current, digest].concat()))
    }

    // The attester serializes a flat, PCR-number-indexed array per quote.
    // The aggregate digest alone cannot authenticate the array indices or bank.
    pub(crate) fn check_selection(self, list: &PcrSelectionList, pcrs: &[String]) -> Result<()> {
        let [selection] = list.get_selections() else {
            bail!("Expected one signed PCR selection per quote");
        };
        let bank = match self {
            Self::Sha1 => HashingAlgorithm::Sha1,
            Self::Sha256 => HashingAlgorithm::Sha256,
            Self::Sm3 => HashingAlgorithm::Sm3_256,
        };
        let selected = selection.selected();
        ensure!(
            selection.hashing_algorithm() == bank
                && !selected.is_empty()
                && selected.len() == pcrs.len()
                && selected
                    .iter()
                    .enumerate()
                    .all(|(i, slot)| u32::from(*slot).trailing_zeros() as usize == i)
                && pcrs.iter().all(|pcr| pcr.len() == 2 * self.digest_len()),
            "PCR values do not match the signed {} selection",
            self.quote_key()
        );
        Ok(())
    }
}

struct BootEvent<'a> {
    index: u32,
    ty: u32,
    digests: Vec<(TcgAlgorithm, &'a [u8])>,
    data: &'a [u8],
}

pub(crate) struct BootLog<'a> {
    events: Vec<BootEvent<'a>>,
    tcg2: bool,
}

fn take<'a>(bytes: &mut &'a [u8], size: usize) -> Result<&'a [u8]> {
    let (value, rest) = bytes
        .split_at_checked(size)
        .context("Truncated TPM event log")?;
    *bytes = rest;
    Ok(value)
}

fn event_data<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8]> {
    let size = bytes.read_u32::<LittleEndian>()?;
    take(bytes, size as usize)
}

// A TPM boot log may include opaque vendor events which have no CCEL
// details parser. Parse just the measured records, including such events,
// without interpreting vendor payloads or guessing a bank from digest size.
impl<'a> BootLog<'a> {
    pub(crate) fn parse(mut bytes: &'a [u8]) -> Result<Self> {
        let mut sizes = HashMap::new();
        let mut events = Vec::new();
        let mut tcg2 = false;
        while !bytes.is_empty() {
            let index = bytes.read_u32::<LittleEndian>()?;
            let ty = bytes.read_u32::<LittleEndian>()?;
            if index == ty
                && matches!(index, 0 | u32::MAX)
                && bytes.iter().all(|&b| b == index as u8)
            {
                break;
            }
            let mut digests = Vec::new();
            if tcg2 {
                let count = bytes.read_u32::<LittleEndian>()?;
                ensure!(count as usize <= sizes.len(), "Excess TPM event digests");
                for _ in 0..count {
                    let id = bytes.read_u16::<LittleEndian>()?;
                    let &(alg, size) = sizes.get(&id).context("Undeclared TPM digest algorithm")?;
                    ensure!(
                        !digests.iter().any(|(a, _)| *a == alg),
                        "Duplicate TPM event digest"
                    );
                    digests.push((alg, take(&mut bytes, size)?));
                }
            } else {
                digests.push((TcgAlgorithm::Sha1, take(&mut bytes, 20)?));
            }
            let mut data = event_data(&mut bytes)?;
            if !tcg2
                && events.is_empty()
                && ty == TcgEventType::EvNoAction as u32
                && data.starts_with(b"Spec ID Event03\0")
            {
                ensure!(
                    index == 0 && digests[0].1 == [0; 20],
                    "Invalid TPM Spec ID event"
                );
                take(&mut data, 24)?;
                let count = data.read_u32::<LittleEndian>()?;
                ensure!(count != 0, "Empty TPM algorithm list");
                for _ in 0..count {
                    let id = data.read_u16::<LittleEndian>()?;
                    let size = data.read_u16::<LittleEndian>()? as usize;
                    let (alg, expected) = match id {
                        0x04 => (TcgAlgorithm::Sha1, 20),
                        0x0b => (TcgAlgorithm::Sha256, 32),
                        0x0c => (TcgAlgorithm::Sha384, 48),
                        0x0d => (TcgAlgorithm::Sha512, 64),
                        0x12 => (TcgAlgorithm::Sm3, 32),
                        _ => bail!("Unsupported TPM digest algorithm {id:#x}"),
                    };
                    ensure!(
                        size == expected && sizes.insert(id, (alg, size)).is_none(),
                        "Unexpected or duplicate TPM algorithm size"
                    );
                }
                let vendor_size = data.read_u8()?;
                ensure!(
                    data.len() == vendor_size as usize,
                    "Invalid TPM vendor information length"
                );
                tcg2 = true;
                continue;
            }
            events.push(BootEvent {
                index,
                ty,
                digests,
                data,
            });
        }
        Ok(Self { events, tcg2 })
    }

    pub(super) fn replay(&self, bank: PcrBank, strict: bool) -> Result<ReplayedPcrs> {
        let mut pcrs = ReplayedPcrs::new();
        // StartupLocality is informational and can itself have no digest.
        // Apply it to every active bank, without requiring a SHA-1 quote
        // on hardware where only SHA-256 was measured.
        if !strict
            && !self
                .events
                .iter()
                .any(|event| event.digests.iter().any(|(a, _)| *a == bank.tcg()))
        {
            return Ok(pcrs);
        }
        for event in &self.events {
            if event.ty == TcgEventType::EvNoAction as u32 {
                if event.index == 0 {
                    startup_locality(&mut pcrs, bank, event.data)?;
                }
                continue;
            }
            if let Some((_, digest)) = event.digests.iter().find(|(a, _)| *a == bank.tcg()) {
                extend_replayed_pcr(&mut pcrs, event.index, bank, digest)?;
            } else if strict {
                bail!(
                    "Missing {} digest for PCR {}",
                    bank.quote_key(),
                    event.index
                );
            }
        }
        Ok(pcrs)
    }

    /// Only call after verifying the signature, PCR selection, aggregate
    /// digest and AK registration. No paths or labels are used to identify
    /// an executable. Policy maps the ordered digests to enrolled components.
    pub(crate) fn appraise(&self, bank: PcrBank, pcrs: &[String]) -> Result<Value> {
        ensure!(pcrs.len() == 24, "Boot appraisal requires signed PCRs 0-23");
        let mut replayed = self.replay(bank, true)?;
        self.check_boot_pcrs(bank, pcrs, &mut replayed)?;
        self.project_boot(bank, false)
    }

    fn check_boot_pcrs(
        &self,
        bank: PcrBank,
        pcrs: &[String],
        replayed: &mut ReplayedPcrs,
    ) -> Result<()> {
        // Detect omission of a whole boot register, even if no entry for
        // that register remains in the submitted log. PCR10+ can include
        // runtime measurements which are outside the firmware event log.
        for index in 0..=9 {
            replayed
                .entry(index)
                .or_insert_with(|| vec![0; bank.digest_len()]);
        }
        check_replayed_pcrs(pcrs, bank, replayed)
    }

    /// A Hygon host may record a subset of the actual extensions once
    /// per pair. Select between two complete profiles, never between
    /// individual event multiplicities or individual PCRs.
    pub(crate) fn appraise_hygon(&self, pcrs: &[String]) -> Result<Value> {
        self.appraise(PcrBank::Sm3, pcrs).or_else(|_| {
            let bank = PcrBank::Sm3;
            let paired = self.replay_paired_ipl(bank, pcrs)?;
            check_replayed_pcrs(pcrs, bank, &paired)?;
            self.project_boot(bank, true)
        })
    }

    // Conventional TPM evidence also has mandatory checks for every
    // other logged PCR. Keep these, and require complete bank coverage.
    pub(super) fn appraise_paired_tpm(
        &self,
        bank: PcrBank,
        pcrs: &[String],
    ) -> Result<(ReplayedPcrs, Value)> {
        let mut replayed = self.replay(bank, true)?;
        replayed.extend(self.replay_paired_ipl(bank, pcrs)?);
        self.check_boot_pcrs(bank, pcrs, &mut replayed)?;
        Ok((replayed, self.project_boot(bank, true)?))
    }

    // On Hygon firmware only PCR4/8/9 were characterized. Apply the same
    // fixed shape to all three banks and never infer counts from the log.
    fn replay_paired_ipl(&self, bank: PcrBank, pcrs: &[String]) -> Result<ReplayedPcrs> {
        use TcgEventType::{EvEfiAction, EvEfiBootServicesApplication, EvIpl, EvSeparator};
        ensure!(self.tcg2 && pcrs.len() == 24, "Incomplete paired TPM bank");
        let mut replayed = ReplayedPcrs::new();
        let mut applications = 0;
        let mut files = 0;
        for event in &self.events {
            let (expected, repeats) = match event.index {
                4 => {
                    let rule = match applications {
                        0 => (EvEfiAction, 2),
                        1 => (EvSeparator, 2),
                        2 | 3 => (EvEfiBootServicesApplication, 1),
                        _ => bail!("Unexpected additional paired PCR4 measurement"),
                    };
                    applications += 1;
                    rule
                }
                8 => (EvIpl, 2),
                9 => {
                    files += 1;
                    (EvIpl, 2)
                }
                _ => continue,
            };
            ensure!(
                event.ty == expected as u32,
                "Unexpected paired PCR{} event",
                event.index
            );
            let (_, digest) = event
                .digests
                .iter()
                .find(|(alg, _)| *alg == bank.tcg())
                .context("Missing paired TPM measurement")?;
            if matches!(expected, EvEfiAction | EvSeparator) {
                ensure!(
                    bank.hash(event.data) == *digest,
                    "Unbound paired firmware action"
                );
            }
            for _ in 0..repeats {
                extend_replayed_pcr(&mut replayed, event.index, bank, digest)?;
            }
        }
        ensure!(
            applications == 4 && files == 2 && replayed.contains_key(&8),
            "Incomplete paired boot log"
        );
        Ok(replayed)
    }

    fn project_boot(&self, bank: PcrBank, paired: bool) -> Result<Value> {
        let mut streams = HashMap::<u32, Vec<String>>::new();
        let mut cmdline = Commands::default();
        let mut valid_commands = true;
        for event in &self.events {
            if event.ty == TcgEventType::EvNoAction as u32 || !matches!(event.index, 4 | 8 | 9) {
                continue;
            }
            let (_, digest) = event
                .digests
                .iter()
                .find(|(alg, _)| *alg == bank.tcg())
                .context("Missing boot measurement")?;
            streams
                .entry(event.index)
                .or_default()
                .push(hex::encode(digest));
            if event.index == 8
                && (event.ty != TcgEventType::EvIpl as u32
                    || cmdline.record(bank, event.data, digest).is_err())
            {
                valid_commands = false;
            }
        }
        ensure!(!streams.is_empty(), "No boot measurements");
        // A two-image policy may allow a firmware prefix only when both
        // digests are exactly the known EFI action and zero separator.
        // An arbitrary pair of earlier EFI images must never be ignored.
        if let Some(stream) = streams.get(&4) {
            if stream.len() == 4 {
                ensure!(
                    stream[0]
                        == hex::encode(bank.hash(b"Calling EFI Application from Boot Option"))
                        && stream[1] == hex::encode(bank.hash(&[0; 4])),
                    "Unexpected PCR4 firmware prefix"
                );
            }
        }
        if paired {
            ensure!(
                valid_commands
                    && cmdline.linux.is_some()
                    && cmdline.cmdline.is_some()
                    && cmdline.digest().is_some(),
                "Unauthenticated or ambiguous paired IPL commands"
            );
        }
        let mut result = serde_json::json!({
            "replay_profile": match (paired, bank) {
                (false, _) => "standard",
                (true, PcrBank::Sm3) => "hygon-paired-ipl",
                (true, _) => "paired-ipl",
            },
            "algorithm": algorithm_label(bank.tcg()),
            "pcrs": streams,
        });
        if valid_commands {
            if let Some(digest) = cmdline.digest() {
                result["kernel_cmdline_digest"] = Value::String(hex::encode(digest));
            }
        }
        Ok(result)
    }

    /// Compatibility only. Neither these labels nor the display string are
    /// consumed by the default boot policy.
    pub(crate) fn raw_claims(&self, claims: &mut Map<String, Value>, hygon: bool) -> Result<()> {
        for event in &self.events {
            if event.ty == TcgEventType::EvNoAction as u32 {
                continue;
            }
            let data = std::str::from_utf8(event.data).unwrap_or_default();
            for (i, (alg, digest)) in event.digests.iter().enumerate() {
                let mut names = vec![algorithm_label(*alg)];
                if *alg == TcgAlgorithm::Sm3 {
                    names.push("SM3");
                    if hygon && i == 0 {
                        // The previous eventlog-rs version had no name for 0x12.
                        names.push("UNKNOWN-ALGORITHM: 12");
                    }
                } else if hygon && !self.tcg2 {
                    names = vec!["SM3"];
                }
                for name in names {
                    let mut add = |component: &str| {
                        claims.insert(
                            format!("measurement.{component}.{name}"),
                            Value::String(hex::encode(digest)),
                        );
                    };
                    if event.ty == TcgEventType::EvEfiBootServicesApplication as u32 {
                        let mut bytes = event.data;
                        take(&mut bytes, 24)?;
                        let length = bytes.read_u64::<LittleEndian>()?;
                        let path = take(&mut bytes, length.try_into()?)?;
                        let path: String = path
                            .iter()
                            .copied()
                            .filter(u8::is_ascii_graphic)
                            .map(|byte| byte.to_ascii_lowercase() as char)
                            .collect();
                        for component in ["shim", "grub"] {
                            if path.contains(component) {
                                add(component);
                            }
                        }
                    }
                    if data.contains("Kernel") || data.starts_with("/boot/vmlinuz") {
                        add("kernel");
                    }
                    if data.contains("Initrd") || data.starts_with("/boot/initramfs") {
                        add("initrd");
                    }
                    if data.starts_with("grub_cmd linux")
                        || data.starts_with("kernel_cmdline")
                        || data.starts_with("grub_kernel_cmdline")
                    {
                        add("kernel_cmdline");
                        claims.insert("kernel_cmdline".into(), Value::String(data.into()));
                    }
                }
            }
        }
        Ok(())
    }
}

fn algorithm_label(alg: TcgAlgorithm) -> &'static str {
    match alg {
        TcgAlgorithm::Sha1 => "SHA-1",
        TcgAlgorithm::Sha256 => "SHA-256",
        TcgAlgorithm::Sha384 => "SHA-384",
        TcgAlgorithm::Sha512 => "SHA-512",
        TcgAlgorithm::Sm3 => "SM-3",
        _ => unreachable!("BootLog only accepts supported digest algorithms"),
    }
}

pub(super) fn startup_locality(pcrs: &mut ReplayedPcrs, bank: PcrBank, data: &[u8]) -> Result<()> {
    if let Some(locality) = data.strip_prefix(b"StartupLocality\0") {
        ensure!(
            locality.len() == 1 && !pcrs.contains_key(&0),
            "Invalid or misplaced TPM StartupLocality"
        );
        let mut initial = vec![0; bank.digest_len()];
        initial[bank.digest_len() - 1] = locality[0];
        pcrs.insert(0, initial);
    }
    Ok(())
}

// GRUB measures its commands including the terminating NUL and the final
// kernel command line without it. The textual log prefix and a trailing
// padding byte are not measured. Authenticate *all* the commands so that
// rewriting a description cannot hide a second, conflicting linux command.
#[derive(Default)]
struct Commands<'a> {
    colon_format: Option<bool>,
    linux: Option<(&'a [u8], &'a [u8])>,
    cmdline: Option<(&'a [u8], &'a [u8])>,
}

impl<'a> Commands<'a> {
    fn record(&mut self, bank: PcrBank, data: &'a [u8], digest: &'a [u8]) -> Result<()> {
        let mut parts = data.splitn(2, |&c| c == b' ');
        let label = parts.next().context("Missing GRUB label")?;
        let body = parts.next().context("Missing GRUB command")?;
        let colon = label.ends_with(b":");
        ensure!(
            self.colon_format.get_or_insert(colon) == &colon,
            "Mixed GRUB log formats"
        );
        let is_command = match label.strip_suffix(b":").unwrap_or(label) {
            b"grub_cmd" => true,
            b"grub_kernel_cmdline" | b"kernel_cmdline" => false,
            _ => bail!("Unrecognized PCR8 command"),
        };
        let end = body.iter().position(|b| *b == 0).unwrap_or(body.len());
        ensure!(
            end > 0 && body.len() - end <= 2,
            "Invalid GRUB command length"
        );
        let text = &body[..end];
        // In the colon dialect both records omit the NUL. Require a
        // corresponding measured linux command and reject path arguments
        // re-labelled as commands. Other GRUB versions include the NUL
        // for commands only, so their encodings are already disjoint.
        let measured = if is_command && !colon {
            body.get(..=end).context("Unterminated GRUB command")?
        } else {
            text
        };
        ensure!(bank.hash(measured) == digest, "Unbound GRUB command data");
        if colon {
            let kernel_path = matches!(text.trim_ascii_start().first(), Some(b'(' | b'/'));
            ensure!(
                is_command != kernel_path,
                "Ambiguous GRUB command or kernel path"
            );
        }
        if is_command {
            let mut words = text.trim_ascii_start().splitn(2, u8::is_ascii_whitespace);
            if matches!(words.next(), Some(b"linux" | b"linuxefi" | b"linux16")) {
                let args = words.next().context("Missing linux arguments")?;
                ensure!(
                    !args.is_empty() && self.linux.is_none(),
                    "Ambiguous linux command"
                );
                self.linux = Some((args, digest));
            }
        } else {
            ensure!(self.cmdline.is_none(), "Ambiguous kernel command line");
            self.cmdline = Some((text, digest));
        }
        Ok(())
    }

    fn digest(&self) -> Option<&'a [u8]> {
        if self.colon_format == Some(true) && (self.linux.is_none() || self.cmdline.is_none()) {
            return None;
        }
        match (self.linux, self.cmdline) {
            (Some((linux, _)), Some((args, _))) if linux != args => None,
            (_, Some((_, digest))) | (Some((_, digest)), None) => Some(digest),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tss_esapi::structures::{PcrSelectionListBuilder, PcrSlot};

    // Reproduce an agile firmware log in which SM3 is the third bank.
    const BANKS: [PcrBank; 3] = [PcrBank::Sha1, PcrBank::Sha256, PcrBank::Sm3];

    fn header(banks: &[PcrBank]) -> Vec<u8> {
        let mut header = b"Spec ID Event03\0".to_vec();
        header.extend([0, 0, 0, 0, 0, 2, 0, 2]);
        header.extend((banks.len() as u32).to_le_bytes());
        for bank in banks {
            header.extend((bank.tcg() as u16).to_le_bytes());
            header.extend((bank.digest_len() as u16).to_le_bytes());
        }
        header.push(0);
        let mut bytes = vec![0; 28];
        bytes[4] = TcgEventType::EvNoAction as u8;
        bytes.extend((header.len() as u32).to_le_bytes());
        bytes.extend(header);
        bytes
    }

    fn append(
        bytes: &mut Vec<u8>,
        pcr: u32,
        ty: TcgEventType,
        banks: &[PcrBank],
        measured: &[u8],
        data: &[u8],
    ) {
        bytes.extend(pcr.to_le_bytes());
        bytes.extend((ty as u32).to_le_bytes());
        bytes.extend((banks.len() as u32).to_le_bytes());
        for bank in banks {
            bytes.extend((bank.tcg() as u16).to_le_bytes());
            bytes.extend(bank.hash(measured));
        }
        bytes.extend((data.len() as u32).to_le_bytes());
        bytes.extend(data);
    }

    fn fixture(bank: PcrBank) -> (Vec<u8>, Vec<String>) {
        let mut bytes = header(&BANKS);
        assert_eq!(bytes.len(), 73);
        let mut pcrs = vec![vec![0; bank.digest_len()]; 24];
        append(
            &mut bytes,
            0,
            TcgEventType::EvNoAction,
            &BANKS,
            b"",
            b"StartupLocality\0\x03",
        );
        *pcrs[0].last_mut().unwrap() = 3;
        let mut extend = |pcr: usize, ty, measured: &[u8], data: &[u8]| {
            append(&mut bytes, pcr as u32, ty, &BANKS, measured, data);
            pcrs[pcr].extend(bank.hash(measured));
            pcrs[pcr] = bank.hash(&pcrs[pcr]);
        };
        extend(0, TcgEventType::EvPostCode, b"firmware", b"firmware");
        for name in [b"shim".as_slice(), b"grub"] {
            let mut image = vec![0; 24];
            image.extend((name.len() as u64).to_le_bytes());
            image.extend(name);
            extend(4, TcgEventType::EvEfiBootServicesApplication, name, &image);
        }
        extend(
            8,
            TcgEventType::EvIpl,
            b"set pager=1\0",
            b"grub_cmd set pager=1\0\0",
        );
        extend(
            8,
            TcgEventType::EvIpl,
            b"linux /vmlinuz ro\0",
            b"grub_cmd linux /vmlinuz ro\0",
        );
        extend(
            8,
            TcgEventType::EvIpl,
            b"/vmlinuz ro",
            b"grub_kernel_cmdline /vmlinuz ro\0",
        );
        extend(9, TcgEventType::EvIpl, b"kernel image", b"Kernel");
        extend(9, TcgEventType::EvIpl, b"initrd image", b"Initrd");
        (bytes, pcrs.into_iter().map(hex::encode).collect())
    }

    #[test]
    fn replays_the_selected_bank_and_keeps_descriptions_out_of_verified_claims() {
        for bank in BANKS {
            let (bytes, pcrs) = fixture(bank);
            let mut log = BootLog::parse(&bytes).unwrap();
            let claims = log.appraise(bank, &pcrs).unwrap();
            assert_eq!(claims["algorithm"], algorithm_label(bank.tcg()));
            assert_eq!(claims["pcrs"]["4"][0], hex::encode(bank.hash(b"shim")));
            assert_eq!(claims["pcrs"]["4"][1], hex::encode(bank.hash(b"grub")));
            assert_eq!(
                claims["pcrs"]["9"][0],
                hex::encode(bank.hash(b"kernel image"))
            );
            assert_eq!(
                claims["pcrs"]["9"][1],
                hex::encode(bank.hash(b"initrd image"))
            );
            assert_eq!(
                claims["kernel_cmdline_digest"],
                hex::encode(bank.hash(b"/vmlinuz ro"))
            );
            let mut raw = Map::new();
            log.raw_claims(&mut raw, true).unwrap();
            assert_eq!(
                raw["measurement.shim.SM-3"],
                hex::encode(Sm3::digest(b"shim"))
            );
            assert_eq!(
                raw["measurement.kernel.SHA-256"],
                hex::encode(Sha256::digest(b"kernel image"))
            );
            log.events[2].data = log.events[3].data;
            log.events[7].data = b"Initrd";
            assert_eq!(log.appraise(bank, &pcrs).unwrap(), claims);
            log.events.swap(2, 3);
            assert!(log.appraise(bank, &pcrs).is_err());
        }
    }

    #[test]
    fn replay_does_not_skip_missing_banks_entire_registers_or_firmware() {
        let bank = PcrBank::Sm3;
        let (bytes, mut pcrs) = fixture(bank);
        let mut log = BootLog::parse(&bytes).unwrap();
        assert!(log.appraise(PcrBank::Sha256, &pcrs).is_err());
        assert!(log.appraise(bank, &pcrs[..23]).is_err());
        pcrs[6] = "11".repeat(32);
        assert!(log.appraise(bank, &pcrs).is_err());
        pcrs[6] = "00".repeat(32);
        log.events[1].digests.pop();
        assert!(log.appraise(bank, &pcrs).is_err());
        log.events.drain(..2);
        assert!(log.appraise(bank, &pcrs).is_err());
        pcrs[0] = "00".repeat(32);
        log.events.retain(|event| event.index != 9);
        assert!(log.appraise(bank, &pcrs).is_err());
    }

    #[test]
    fn command_projection_requires_authenticated_unambiguous_arguments() {
        for bank in BANKS {
            let (mut bytes, mut pcrs) = fixture(bank);
            let mut log = BootLog::parse(&bytes).unwrap();
            log.events[6].data = b"grub_kernel_cmdline /vmlinuz rw\0";
            assert!(log
                .appraise(bank, &pcrs)
                .unwrap()
                .get("kernel_cmdline_digest")
                .is_none());
            log.events[6].data = b"grub_cmd /vmlinuz ro";
            assert!(log
                .appraise(bank, &pcrs)
                .unwrap()
                .get("kernel_cmdline_digest")
                .is_none());
            let bad = b"/vmlinuz rw";
            append(
                &mut bytes,
                8,
                TcgEventType::EvIpl,
                &BANKS,
                bad,
                b"kernel_cmdline /vmlinuz rw\0",
            );
            let mut pcr = hex::decode(&pcrs[8]).unwrap();
            pcr.extend(bank.hash(bad));
            pcrs[8] = hex::encode(bank.hash(&pcr));
            let log = BootLog::parse(&bytes).unwrap();
            assert!(log
                .appraise(bank, &pcrs)
                .unwrap()
                .get("kernel_cmdline_digest")
                .is_none());
            let mut commands = Commands::default();
            let linux_digest = bank.hash(b"linux /vmlinuz ro\0");
            let bad_digest = bank.hash(bad);
            commands
                .record(bank, b"grub_cmd linux /vmlinuz ro\0", &linux_digest)
                .unwrap();
            assert_eq!(commands.digest(), Some(linux_digest.as_slice()));
            commands
                .record(bank, b"kernel_cmdline /vmlinuz rw\0", &bad_digest)
                .unwrap();
            assert!(commands.digest().is_none());
        }
    }

    #[test]
    fn invalid_or_duplicate_agile_records_are_rejected_without_fallback() {
        let (mut bytes, _) = fixture(PcrBank::Sm3);
        assert!(BootLog::parse(&bytes[..bytes.len() - 1]).is_err());
        bytes[70] = 20; // SM3 length in the Spec ID event
        assert!(BootLog::parse(&bytes).is_err());
        assert!(BootLog::parse(&header(&[PcrBank::Sm3, PcrBank::Sm3])).is_err());
        let mut bytes = header(&BANKS);
        append(
            &mut bytes,
            8,
            TcgEventType::EvIpl,
            &[PcrBank::Sm3, PcrBank::Sm3],
            b"two",
            b"two",
        );
        assert!(BootLog::parse(&bytes).is_err());
    }

    fn paired_fixture(bank: PcrBank) -> (Vec<u8>, Vec<String>) {
        use TcgEventType::{EvEfiAction, EvEfiBootServicesApplication, EvIpl, EvSeparator};
        let mut bytes = header(&BANKS);
        let mut pcrs = vec![vec![0; bank.digest_len()]; 24];
        let mut record = |pcr: usize, ty, measured: &[u8], data: &[u8], count| {
            append(&mut bytes, pcr as u32, ty, &BANKS, measured, data);
            let digest = bank.hash(measured);
            for _ in 0..count {
                pcrs[pcr].extend(&digest);
                pcrs[pcr] = bank.hash(&pcrs[pcr]);
            }
        };
        let action = b"Calling EFI Application from Boot Option";
        record(4, EvEfiAction, action, action, 2);
        record(4, EvSeparator, &[0; 4], &[0; 4], 2);
        record(4, EvEfiBootServicesApplication, b"shim", &[0; 32], 1);
        record(4, EvEfiBootServicesApplication, b"grub", &[0; 32], 1);
        for i in 0..49 {
            let value = format!("set i={i}\0");
            let desc = format!("grub_cmd {value}");
            record(8, EvIpl, value.as_bytes(), desc.as_bytes(), 2);
        }
        record(
            8,
            EvIpl,
            b"linux /vmlinuz ro\0",
            b"grub_cmd linux /vmlinuz ro\0",
            2,
        );
        record(
            8,
            EvIpl,
            b"/vmlinuz ro",
            b"grub_kernel_cmdline /vmlinuz ro\0",
            2,
        );
        record(9, EvIpl, b"kernel image", b"grub_linuxefi Kernel\0", 2);
        record(9, EvIpl, b"initrd image", b"grub_linuxefi Initrd\0", 2);
        if bank == PcrBank::Sm3 {
            // The Hygon paired profile never vouches for PCR0.
            pcrs[0] = vec![0x11; 32];
        }
        (bytes, pcrs.into_iter().map(hex::encode).collect())
    }

    #[test]
    fn hygon_paired_profile_authenticates_three_whole_streams_together() {
        let (bytes, pcrs) = paired_fixture(PcrBank::Sm3);
        let log = BootLog::parse(&bytes).unwrap();
        assert!(log.appraise(PcrBank::Sm3, &pcrs).is_err());
        let claimed = log.appraise_hygon(&pcrs).unwrap();
        assert_eq!(claimed["replay_profile"], "hygon-paired-ipl");
        assert_eq!(claimed["algorithm"], "SM-3");
        assert_eq!(claimed["pcrs"].as_object().unwrap().len(), 3);
        assert_eq!(claimed["pcrs"]["4"].as_array().unwrap().len(), 4);
        assert_eq!(claimed["pcrs"]["8"].as_array().unwrap().len(), 51);
        assert_eq!(claimed["pcrs"]["9"].as_array().unwrap().len(), 2);
        assert_eq!(
            claimed["kernel_cmdline_digest"],
            hex::encode(Sm3::digest(b"/vmlinuz ro"))
        );
        assert!(log.appraise_hygon(&pcrs[..23]).is_err());

        let single = log.replay(PcrBank::Sm3, true).unwrap();
        for index in [4, 8, 9] {
            let mut mixed = pcrs.clone();
            mixed[index] = hex::encode(&single[&(index as u32)]);
            assert!(log.appraise_hygon(&mixed).is_err());
        }
        let (bytes, standard) = fixture(PcrBank::Sm3);
        let log = BootLog::parse(&bytes).unwrap();
        assert_eq!(
            log.appraise_hygon(&standard).unwrap()["replay_profile"],
            "standard"
        );
    }

    #[test]
    fn standard_profile_never_ignores_two_arbitrary_earlier_images() {
        let (bytes, _) = paired_fixture(PcrBank::Sm3);
        for bank in BANKS {
            let mut log = BootLog::parse(&bytes).unwrap();
            let values = |log: &BootLog| {
                let mut pcrs = vec!["00".repeat(bank.digest_len()); 24];
                for (i, value) in log.replay(bank, true).unwrap() {
                    pcrs[i as usize] = hex::encode(value);
                }
                pcrs
            };
            assert!(log.appraise(bank, &values(&log)).is_ok());
            log.events.swap(0, 2);
            assert!(log.appraise(bank, &values(&log)).is_err());
        }
    }

    #[test]
    fn hygon_paired_profile_does_not_accept_metadata_as_proof() {
        let (bytes, pcrs) = paired_fixture(PcrBank::Sm3);
        let mut log = BootLog::parse(&bytes).unwrap();
        let expected = log.appraise_hygon(&pcrs).unwrap();
        log.events.last_mut().unwrap().data = b"grub_linuxefi Kernel";
        assert_eq!(log.appraise_hygon(&pcrs).unwrap(), expected);
        log.events[4].data = b"grub_cmd fake\0";
        assert!(log.appraise_hygon(&pcrs).is_err());
        let mut log = BootLog::parse(&bytes).unwrap();
        log.events[0].ty = TcgEventType::EvIpl as u32;
        assert!(log.appraise_hygon(&pcrs).is_err());
        let mut log = BootLog::parse(&bytes).unwrap();
        log.events[0].data = b"not the measured action";
        assert!(log.appraise_hygon(&pcrs).is_err());
        let mut log = BootLog::parse(&bytes).unwrap();
        log.events[4].digests.pop();
        assert!(log.appraise_hygon(&pcrs).is_err());
        let mut log = BootLog::parse(&bytes).unwrap();
        log.events.pop();
        assert!(log.appraise_hygon(&pcrs).is_err());
    }

    #[test]
    fn conventional_bios_uses_sha1_and_cannot_be_appraised_as_sm3() {
        let mut bytes = 9u32.to_le_bytes().to_vec();
        bytes.extend((TcgEventType::EvIpl as u32).to_le_bytes());
        let digest = Sha1::digest(b"kernel image");
        bytes.extend(digest);
        bytes.extend(6u32.to_le_bytes());
        bytes.extend(b"Kernel");
        let log = BootLog::parse(&bytes).unwrap();
        let mut pcrs = vec!["00".repeat(20); 24];
        pcrs[9] = hex::encode(Sha1::digest([&[0u8; 20][..], &digest].concat()));
        let value = log.appraise(PcrBank::Sha1, &pcrs).unwrap();
        assert_eq!(value["algorithm"], "SHA-1");
        assert_eq!(value["pcrs"]["9"][0], hex::encode(digest));
        assert!(log.appraise_hygon(&pcrs).is_err());
    }

    fn evidence(quotes: &[(PcrBank, Vec<String>)]) -> TpmEvidence {
        let quote = quotes
            .iter()
            .map(|(bank, pcrs)| {
                (
                    bank.quote_key().into(),
                    TpmQuote {
                        pcrs: pcrs.clone(),
                        attest_body: String::new(),
                        attest_sig: String::new(),
                    },
                )
            })
            .collect();
        TpmEvidence {
            ek_pubkey: None,
            ek_cert: None,
            ak_pubkey: String::new(),
            keylime_agent_uuid: None,
            quote,
            eventlog: None,
            aa_eventlog: None,
        }
    }

    #[test]
    fn ordinary_paired_ipl_never_relaxes_firmware_or_cross_bank_checks() {
        let (bytes, sha256) = paired_fixture(PcrBank::Sha256);
        let (_, sha1) = paired_fixture(PcrBank::Sha1);
        let log = BootLog::parse(&bytes).unwrap();
        let mut evidence = evidence(&[(PcrBank::Sha256, sha256), (PcrBank::Sha1, sha1)]);
        let verify = |evidence: &TpmEvidence| verify_eventlog_integrity(evidence, Some(&log), true);
        let claims = verify(&evidence).unwrap();
        assert_eq!(claims.len(), 2);
        assert!(claims
            .iter()
            .all(|claim| claim["replay_profile"] == "paired-ipl"));
        assert!(verify_eventlog_integrity(&evidence, Some(&log), false).is_err());
        evidence.quote.get_mut("SHA256").unwrap().pcrs[0] = "11".repeat(32);
        assert!(verify(&evidence).is_err());
        evidence.quote.get_mut("SHA256").unwrap().pcrs[0] = "00".repeat(32);
        // A bank that would individually pass standard replay cannot
        // coexist with a paired bank for this same event log.
        for (i, v) in log.replay(PcrBank::Sha1, true).unwrap() {
            evidence.quote.get_mut("SHA1").unwrap().pcrs[i as usize] = hex::encode(v);
        }
        assert!(verify(&evidence).is_err());
    }

    #[test]
    fn sha256_only_log_accepts_authenticated_grub_colon_commands() {
        let bank = PcrBank::Sha256;
        let mut bytes = header(&[bank]);
        let mut pcr = vec![0; 32];
        for (label, body) in [
            ("grub_cmd:", "set i=1"),
            ("grub_cmd:", "linuxefi (hd0)/vmlinuz ro"),
            ("kernel_cmdline:", "(hd0)/vmlinuz ro"),
        ] {
            let event = format!("{label} {body}\0");
            append(
                &mut bytes,
                8,
                TcgEventType::EvIpl,
                &[bank],
                body.as_bytes(),
                event.as_bytes(),
            );
            pcr.extend(Sha256::digest(body.as_bytes()));
            pcr = Sha256::digest(pcr).to_vec();
        }
        let mut pcrs = vec!["00".repeat(32); 24];
        pcrs[8] = hex::encode(pcr);
        let evidence = evidence(&[(bank, pcrs)]);
        let mut log = BootLog::parse(&bytes).unwrap();
        let claims = verify_eventlog_integrity(&evidence, Some(&log), true).unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(
            claims[0]["kernel_cmdline_digest"],
            hex::encode(Sha256::digest(b"(hd0)/vmlinuz ro"))
        );
        log.events[2].data = b"grub_cmd: (hd0)/vmlinuz ro\0";
        let claims = verify_eventlog_integrity(&evidence, Some(&log), true).unwrap();
        assert!(claims[0].get("kernel_cmdline_digest").is_none());
    }

    #[test]
    fn ordinary_tpm_retains_integrity_checks_for_both_logged_banks() {
        let (bytes, sha256) = fixture(PcrBank::Sha256);
        let (_, sha1) = fixture(PcrBank::Sha1);
        let log = BootLog::parse(&bytes).unwrap();
        let mut evidence = evidence(&[(PcrBank::Sha256, sha256), (PcrBank::Sha1, sha1)]);
        let sha1 = evidence.quote.remove("SHA1").unwrap();
        assert!(verify_eventlog_integrity(&evidence, Some(&log), true).is_err());
        evidence.quote.insert("SHA1".into(), sha1);
        verify_eventlog_integrity(&evidence, Some(&log), true).unwrap();
        evidence.quote.get_mut("SHA1").unwrap().pcrs[4] = "00".repeat(20);
        assert!(verify_eventlog_integrity(&evidence, Some(&log), true).is_err());
    }

    #[test]
    fn signed_selection_rejects_wrong_bank_sparse_slots_and_wrong_lengths() {
        let selection = |slots: &[PcrSlot]| {
            PcrSelectionListBuilder::new()
                .with_selection(HashingAlgorithm::Sm3_256, slots)
                .build()
                .unwrap()
        };
        let values = vec!["ab".repeat(32); 2];
        let valid = selection(&[PcrSlot::Slot0, PcrSlot::Slot1]);
        PcrBank::Sm3.check_selection(&valid, &values).unwrap();
        assert!(PcrBank::Sha256.check_selection(&valid, &values).is_err());
        assert!(PcrBank::Sm3.check_selection(&valid, &values[..1]).is_err());
        let split = ["ab".repeat(31), "ab".repeat(33)];
        assert!(PcrBank::Sm3.check_selection(&valid, &split).is_err());
        let sparse = selection(&[PcrSlot::Slot0, PcrSlot::Slot2]);
        assert!(PcrBank::Sm3.check_selection(&sparse, &values).is_err());
    }
}
