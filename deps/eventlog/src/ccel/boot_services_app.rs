// Copyright (c) 2025 Intel Corporation.
//
// SPDX-License-Identifier: Apache-2.0
//

use super::{EventDataParser, EventDetails};
use crate::ccel::device_paths::DevicePath;
use anyhow::{bail, Result};
use std::mem::size_of;

pub struct EvBootServicesAppParser;

/// Parser for EV_IPL event EV_EFI_BOOT_SERVICES_APPLICATION
/// Defined in section 10.2.3 of <https://trustedcomputinggroup.org/wp-content/uploads/TCG_PCClient_PFP_r1p05_v23_pub.pdf>
/// ```text
/// UEFI_IMAGE_LOAD_EVENT {
///     UEFI_PHYSICAL_ADDRESS ImageLocationInMemory; // PE/COFF image
///     UINT64 ImageLengthInMemory;
///     UINT64 ImageLinkTimeAddress;
///     UINT64 LengthOfDevicePath;
///     BYTE DevicePath[LengthOfDevicePath]; // See UEFI spec Section EFI Device Path Protocol
/// }
/// ```
/// UEFI device path specification: <https://uefi.org/specs/UEFI/2.10/10_Protocols_Device_Path_Protocol.html#generic-device-path-node-structure>
impl EventDataParser for EvBootServicesAppParser {
    fn parse(&self, data: Vec<u8>) -> Result<EventDetails> {
        let dev_path_offset_start = size_of::<u64>() * 3;
        let dev_path_offset_end = dev_path_offset_start + size_of::<u64>();

        if data.len() < dev_path_offset_end {
            bail!("Data is too short: expected at least {dev_path_offset_end} bytes");
        }

        let dev_path_len =
            u64::from_le_bytes(data[dev_path_offset_start..dev_path_offset_end].try_into()?);

        if dev_path_len == 0 {
            return Ok(EventDetails::empty());
        }

        // The final four bytes are the device path end node.
        let path = data[dev_path_offset_end..]
            .get(..usize::try_from(dev_path_len)?)
            .ok_or_else(|| anyhow::anyhow!("Truncated device path"))?;
        if path.len() < 8 {
            bail!("Device path is too short for a node and terminator");
        }
        get_nested_paths(&path[..path.len() - 4])
    }
}

/// Reads nested device paths which should follow section 10.3.1 of <https://uefi.org/specs/UEFI/2.10/10_Protocols_Device_Path_Protocol.html#generic-device-path-node-structure>
fn get_nested_paths(mut path: &[u8]) -> Result<EventDetails> {
    let mut nodes = Vec::new();
    while !path.is_empty() {
        let [efi_type, efi_sub_type, lo, hi, ..] = path else {
            bail!("Truncated device path node");
        };
        let length = u16::from_le_bytes([*lo, *hi]) as usize;
        let data = path
            .get(4..length)
            .ok_or_else(|| anyhow::anyhow!("Invalid device path node length: {length}"))?;
        nodes.push(print_path(*efi_type, *efi_sub_type, data));
        path = &path[length..];
    }
    let mut result = EventDetails::empty();
    result.device_paths = Some(nodes);
    Ok(result)
}

/// Prints device path based on type and subtype.
/// For unsupported paths default formatter will be used: Path(type,subtype,hex_data).
fn print_path(efi_type: u8, efi_sub_type: u8, vendor_data: &[u8]) -> String {
    DevicePath::from_u8(efi_type)
        .and_then(|dev_path| dev_path.parse(efi_sub_type, vendor_data))
        .unwrap_or_else(|_| {
            format!(
                "Path({},{},{})",
                efi_type,
                efi_sub_type,
                hex::encode(vendor_data)
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[test]
    fn reject_invalid_device_path_lengths() {
        for length in [1, 4, u64::MAX] {
            let mut event = vec![0; 24];
            event.extend(length.to_le_bytes());
            assert!(EvBootServicesAppParser.parse(event).is_err());
        }
        for path in [&[1, 1, 0, 0][..], &[1, 1, 4, 0, 1], &[1, 1, 9, 0]] {
            assert!(get_nested_paths(path).is_err());
        }
    }

    #[rstest]
    #[case("1800b37c0000000000a2a5000000000000000000000000002a000000000000000403140072f728144ab61e44b8c39ebdd7f893c7040412006b00650072006e0065006c0000007fff0400",
        EventDetails { string: None, unicode_name: None, unicode_name_length: None, variable_data: None, variable_data_length: None, variable_name: None, device_paths: Some(vec!["VenMedia(1428F772-B64A-441E-B8C3-9EBDD7F893C7,)".to_string(), "File(kernel)".to_string()]), data: None }
    )]
    #[case("18406a7d0000000008c00e00000000000000000000000000820000000000000002010c00d041030a0000000001010600000101010600000001010600000101010600000004012a000f000000002800000000000000500300000000005e27f1007553d5439eb5de2add4c99320202040430005c004500460049005c0042004f004f0054005c0042004f004f0054005800360034002e0045004600490000007fff0400",
        EventDetails { string: None, unicode_name: None, unicode_name_length: None, variable_data: None, variable_data_length: None, variable_name: None, device_paths: Some(vec!["ACPI(PNP0A03,0)".to_string(), "Pci(0,1)".to_string(), "Pci(0,0)".to_string(), "Pci(0,1)".to_string(), "Pci(0,0)".to_string(), "HD(15,GPT,00F1275E-5375-43D5-9EB5-DE2ADD4C9932,0x2800,0x35000)".to_string(), "File(\\EFI\\BOOT\\BOOTX64.EFI)".to_string()]), data: None }
    )]
    #[case(
        "009d9b7a000000008879e4000000000000000000000000000000000000000000",
       EventDetails { string: None, unicode_name: None, unicode_name_length: None, variable_data: None, variable_data_length: None, variable_name: None, device_paths: None, data: None }
    )]
    #[case("0060d8570100000068a90401000000000000000000000000180000000000000004031400f8d1c555cd04b5468a20e56cbb3052d07fff0400",
       EventDetails { string: None, unicode_name: None, unicode_name_length: None, variable_data: None, variable_data_length: None, variable_name: None, device_paths: Some(vec!["VenMedia(55C5D1F8-04CD-46B5-8A20-E56CBB3052D0,)".to_string()]), data: None }
    )]
    fn test_boot_services_parser(#[case] test_data: &str, #[case] expected_result: EventDetails) {
        let parser = EvBootServicesAppParser;
        let actual_result = parser.parse(hex::decode(test_data).unwrap());

        assert!(actual_result.is_ok());
        assert_eq!(actual_result.unwrap(), expected_result);
    }
}
