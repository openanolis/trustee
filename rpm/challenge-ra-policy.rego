package policy

import rego.v1

default executables := 33
default hardware := 97
default configuration := 36
default file_system := 35

##### Common Helper Functions

# Generic function to validate measurements for any platform and algorithm
validate_boot_measurements(measurements_data) if {
	some algorithm in {"SHA-1", "SHA-256", "SHA-384"}
	components := ["grub", "shim", "initrd", "kernel"]
	every component in components {
		measurement_key := sprintf("measurement.%s.%s", [component, algorithm])
		measurements_data[measurement_key] in data.reference[measurement_key]
	}
}

# Generic function to validate kernel cmdline for any platform and algorithm
validate_kernel_cmdline(measurements_data, cmdline_data) if {
	some algorithm in {"SHA-1", "SHA-256", "SHA-384"}
	measurement_key := sprintf("measurement.kernel_cmdline.%s", [algorithm])
	measurements_data[measurement_key] in data.reference[measurement_key]
}

### The following functions are for parsing UEFI event logs
### These functions are chosen when the related verifier is using `deps/eventlog`
### crate

# Parse grub algorithm and digest
parse_grub(uefi_event_logs) := grub if {
	some i, j
	uefi_event_logs[i].type_name == "EV_EFI_BOOT_SERVICES_APPLICATION"
	contains(uefi_event_logs[i].details.device_paths[j], "grub")
	grub := {
		"alg": uefi_event_logs[i].digests[0].alg,
		"value": uefi_event_logs[i].digests[0].digest,
	}
}

# Parse shim algorithm and digest
parse_shim(uefi_event_logs) := shim if {
	some i, j
	uefi_event_logs[i].type_name == "EV_EFI_BOOT_SERVICES_APPLICATION"
	contains(uefi_event_logs[i].details.device_paths[j], "shim")
	shim := {
		"alg": uefi_event_logs[i].digests[0].alg,
		"value": uefi_event_logs[i].digests[0].digest,
	}
}

# Parse kernel algorithm and digest
parse_kernel(uefi_event_logs) := kernel if {
	some i
	uefi_event_logs[i].type_name == "EV_IPL"
	contains(uefi_event_logs[i].details.string, "Kernel")
	kernel := {
		"alg": uefi_event_logs[i].digests[0].alg,
		"value": uefi_event_logs[i].digests[0].digest,
	}
}

# Parse initrd algorithm and digest
parse_initrd(uefi_event_logs) := initrd if {
	some i
	uefi_event_logs[i].type_name == "EV_IPL"
	contains(uefi_event_logs[i].details.string, "Initrd")
	initrd := {
		"alg": uefi_event_logs[i].digests[0].alg,
		"value": uefi_event_logs[i].digests[0].digest,
	}
}

# Generic function to validate measurements for any platform and algorithm
# that recorded via uefi eventlog format
validate_boot_measurements_uefi_event_log(uefi_event_logs) if {
	grub := parse_grub(uefi_event_logs)
	shim := parse_shim(uefi_event_logs)
	initrd := parse_initrd(uefi_event_logs)
	kernel := parse_kernel(uefi_event_logs)
	components := [
		{"name": "grub", "value": grub.value, "alg": grub.alg},
		{"name": "shim", "value": shim.value, "alg": shim.alg},
		{"name": "initrd", "value": initrd.value, "alg": initrd.alg},
		{"name": "kernel", "value": kernel.value, "alg": kernel.alg},
	]
	every component in components {
		measurement_key := sprintf("measurement.%s.%s", [component.name, component.alg])
		component.value in data.reference[measurement_key]
	}
}

# Generic function to validate kernel cmdline for any platform and algorithm
validate_kernel_cmdline_uefi(uefi_event_logs) if {
	some prefix in ["grub_cmd linux", "kernel_cmdline", "grub_kernel_cmdline"]
	some i
	uefi_event_logs[i].type_name == "EV_IPL"
	startswith(uefi_event_logs[i].details.string, prefix)
	measurement_key := sprintf("measurement.kernel_cmdline.%s", [uefi_event_logs[i].digests[0].alg])
	uefi_event_logs[i].digests[0].digest in data.reference[measurement_key]
}

# Function to check the cryptpilot load config
validate_cryptpilot_config(uefi_event_logs) if {
	some i
	uefi_event_logs[i].type_name == "EV_EVENT_TAG"
	uefi_event_logs[i].details.unicode_name == "AAEL"
	uefi_event_logs[i].details.data.domain == "cryptpilot.alibabacloud.com"
	uefi_event_logs[i].details.data.operation == "load_config"
	uefi_event_logs[i].details.data.content in data.reference["AA.eventlog.cryptpilot.alibabacloud.com.load_config"]
}

# Function to check the cryptpilot fde rootfs integrity
validate_cryptpilot_fde(uefi_event_logs) if {
	some i
	uefi_event_logs[i].type_name == "EV_EVENT_TAG"
	uefi_event_logs[i].details.unicode_name == "AAEL"
	uefi_event_logs[i].details.data.domain == "cryptpilot.alibabacloud.com"
	uefi_event_logs[i].details.data.operation == "fde_rootfs_hash"
	uefi_event_logs[i].details.data.content in data.reference["AA.eventlog.cryptpilot.alibabacloud.com.fde_rootfs_hash"]
}

# Only consume AAEL events whose payload and register were verified by the verifier.
validate_aael_file_measurements(events, required_paths) if {
	is_array(events)
	is_array(required_paths)
	count(required_paths) > 0
	files := [event.details.data | some event in events; event.details.data.domain == "file"]
	count(files) > 0
	every path in required_paths {
		is_string(path)
		some file in files
		file.operation == path
	}
	every file in files {
		is_string(file.operation)
		is_string(file.content)
		key := sprintf("measurement.file.%s", [file.operation])
		approved_digests := data.reference[key]
		is_array(approved_digests)
		file.content in approved_digests
	}
}

##### Intel SGX

executables := 3 if {
	measurement := input.sgx.body.mr_enclave
	regex.match("^[0-9a-f]{64}$", measurement)
	approved := data.reference["sgx.mr_enclave"]
	is_array(approved)
	measurement in approved
}

# The verifier checks the quote signature and reports DCAP's TCB verdict.
hardware := 2 if {
	input.sgx.header.version == "0300"
	input.sgx.header.att_key_type == "0200"
	input.sgx.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
	input.sgx.tcb_verification.tcb_status_code == 0
	input.sgx.tcb_verification.collateral_expired == false
}

configuration := 2 if {
	# Little-endian ATTRIBUTES.FLAGS must have INITTED (bit 0) set and DEBUG (bit 1) clear.
	regex.match("^[0-9a-f][159d][0-9a-f]{14}$", input.sgx.body["attributes.flags"])
}

# SGX quotes do not measure the filesystem. AR4SI 0 leaves it unappraised.
file_system := 0 if {
	input.sgx
}

##### TDX

executables := 3 if {
	validate_aael_file_measurements(input.tdx.verified_aael, data.reference["aael.tdx.required_bin_files"])
}

hardware := 2 if {
	input.tdx.quote.header.tee_type == "81000000"
	input.tdx.quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
}

configuration := 2 if {
	# TDATTRIBUTES is little-endian and DEBUG is bit 0.
	regex.match("^[0-9a-f][02468ace][0-9a-f]{14}$", input.tdx.quote.body.td_attributes)
	validate_aael_file_measurements(input.tdx.verified_aael, data.reference["aael.tdx.required_etc_files"])
}

file_system := 2 if {
	validate_aael_file_measurements(input.tdx.verified_aael, data.reference["aael.tdx.required_files"])
}

##### TPM

executables := 3 if {
	validate_aael_file_measurements(input.tpm.verified_aael, data.reference["aael.tpm.required_bin_files"])
}

hardware := 2 if {
	input.tpm.registrar_verified == true
}

configuration := 2 if {
	validate_aael_file_measurements(input.tpm.verified_aael, data.reference["aael.tpm.required_etc_files"])
}

file_system := 2 if {
	validate_aael_file_measurements(input.tpm.verified_aael, data.reference["aael.tpm.required_files"])
}

##### Hygon CSV

executables := 3 if {
	input.csv.measure in data.reference["csv.measurement"]
	validate_boot_measurements_uefi_event_log(input.csv.uefi_event_logs)
	validate_aael_file_measurements(input.csv.verified_aael, data.reference["aael.csv.required_bin_files"])
}

# The serial comes from the guest. Match it and the verified CEK fingerprint
# against the same enrolled VM, even when the guest supplies the certificates.
csv_identity_profiles contains profile if {
	input.csv.version in ["1", "2"]
	is_string(input.csv.vm_id)
	is_string(input.csv.vm_version)
	is_string(input.csv.cek_body_sha256)
	is_string(input.csv.serial_number)
	regex.match("^[0-9a-f]{32}$", input.csv.vm_id)
	regex.match("^[0-9a-f]{32}$", input.csv.vm_version)
	regex.match("^[0-9a-f]{64}$", input.csv.cek_body_sha256)
	trim_space(input.csv.serial_number) != ""
	profiles := data.reference["csv.profiles"]
	is_array(profiles)
	some profile in profiles
	profile.vm_id == input.csv.vm_id
	profile.vm_version == input.csv.vm_version
	profile.serial_number == input.csv.serial_number
	profile.cek_body_sha256 == input.csv.cek_body_sha256
}

hardware := 2 if {
	count(csv_identity_profiles) > 0
}

configuration := 2 if {
	input.csv.policy.nodbg == 1
	input.csv.policy.noks == 1
	some profile in csv_identity_profiles
	is_string(input.csv.user_pubkey_digest)
	regex.match("^[0-9a-f]{64}$", input.csv.user_pubkey_digest)
	input.csv.user_pubkey_digest == profile.user_pubkey_digest
	input.csv.policy == profile.policy
	input.csv.policy.es in [0, 1]
	input.csv.policy.nosend in [0, 1]
	input.csv.policy.domain in [0, 1]
	input.csv.policy.csv in [0, 1]
	input.csv.policy.csv3 in [0, 1]
	input.csv.policy.asid_reuse in [0, 1]
	input.csv.policy.hsk_version in numbers.range(0, 15)
	input.csv.policy.cek_version in numbers.range(0, 15)
	input.csv.policy.api_major in numbers.range(0, 255)
	input.csv.policy.api_minor in numbers.range(0, 255)
	validate_aael_file_measurements(input.csv.verified_aael, data.reference["aael.csv.required_etc_files"])
}

file_system := 2 if {
	validate_aael_file_measurements(input.csv.verified_aael, data.reference["aael.csv.required_files"])
}
