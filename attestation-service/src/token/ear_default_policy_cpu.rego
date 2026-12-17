package policy

import rego.v1

# This policy validates multiple TEE platforms
# The policy is meant to capture the TCB requirements
# for confidential containers.

# This policy is used to generate an EAR Appraisal.
# Specifically it generates an AR4SI result.
# More informatino on AR4SI can be found at
# <https://datatracker.ietf.org/doc/draft-ietf-rats-ar4si/>

# For the `executables` trust claim, the value 33 stands for
# "Runtime memory includes executables, scripts, files, and/or
#  objects which are not recognized."
default executables := 33

# For the `hardware` trust claim, the value 97 stands for
# "A Verifier does not recognize an Attester's hardware or
#  firmware, but it should be recognized."
default hardware := 97

# For the `configuration` trust claim the value 36 stands for
# "Elements of the configuration relevant to security are
#  unavailable to the Verifier."
default configuration := 36

# For the `filesystem` trust claim, the value 35 stands for
# "File system integrity cannot be verified or is compromised."
default file_system := 35

##### Common Helper Functions

# Generic function to validate measurements for any platform and algorithm
validate_boot_measurements(measurements_data) if {
	some algorithm in {"SHA-1", "SHA-256", "SHA-384", "SM-3"}
	components := ["grub", "shim", "initrd", "kernel"]
	every component in components {
		measurement_key := sprintf("measurement.%s.%s", [component, algorithm])
		measurements_data[measurement_key] in query_reference_value(measurement_key)
	}
}

# Generic function to validate kernel cmdline for any platform and algorithm
validate_kernel_cmdline(measurements_data, cmdline_data) if {
	some algorithm in {"SHA-1", "SHA-256", "SHA-384", "SM-3"}
	measurement_key := sprintf("measurement.kernel_cmdline.%s", [algorithm])
	measurements_data[measurement_key] in query_reference_value(measurement_key)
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
		component.value in query_reference_value(measurement_key)
	}
}

# Generic function to validate kernel cmdline for any platform and algorithm
validate_kernel_cmdline_uefi(uefi_event_logs) if {
	some prefix in ["grub_cmd linux", "kernel_cmdline", "grub_kernel_cmdline"]
	some i
	uefi_event_logs[i].type_name == "EV_IPL"
	startswith(uefi_event_logs[i].details.string, prefix)
	measurement_key := sprintf("measurement.kernel_cmdline.%s", [uefi_event_logs[i].digests[0].alg])
	uefi_event_logs[i].digests[0].digest in query_reference_value(measurement_key)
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
		approved_digests := query_reference_value(key)
		is_array(approved_digests)
		file.content in approved_digests
	}
}

##### Intel SGX

executables := 3 if {
	measurement := input.sgx.body.mr_enclave
	regex.match("^[0-9a-f]{64}$", measurement)
	approved := query_reference_value("sgx.mr_enclave")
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

##### AMD SEV-SNP

# Signature, endorsement-chain, TCB-extension, VMPL, and REPORT_DATA checks are
# completed by the SNP verifier before policy evaluation. Reference-value
# checks are deployment-specific, so keep them disabled in the default policy
# and uncomment the checks needed by the relying party.
executables := 3 if {
	input.snp
	# Check the initial guest launch measurement.
	# input.snp.measurement in query_reference_value("snp.measurement")
}

hardware := 2 if {
	input.snp
	# Check minimum or explicitly approved platform TCB values.
	# input.snp.reported_tcb_bootloader in query_reference_value("snp.reported_tcb_bootloader")
	# input.snp.reported_tcb_tee in query_reference_value("snp.reported_tcb_tee")
	# input.snp.reported_tcb_snp in query_reference_value("snp.reported_tcb_snp")
	# input.snp.reported_tcb_microcode in query_reference_value("snp.reported_tcb_microcode")
	# Turin and later only:
	# input.snp.reported_tcb_fmc in query_reference_value("snp.reported_tcb_fmc")
}

configuration := 2 if {
	input.snp.policy_debug_allowed == "0"
	input.snp.policy_migrate_ma == "0"
}

# AR4SI value 0 means "no claim". Base SNP attestation has no authenticated
# runtime filesystem measurement; SVSM/vTPM or another measured-boot mechanism
# must provide that evidence separately.
file_system := 0 if {
	input.snp
}

##### TDX

executables := 3 if {
	validate_boot_measurements_uefi_event_log(input.tdx.uefi_event_logs)
}

hardware := 2 if {
	input.tdx.quote.header.tee_type == "81000000"
	input.tdx.quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
}

configuration := 2 if {
	# TDATTRIBUTES is little-endian and DEBUG is bit 0.
	regex.match("^[0-9a-f][02468ace][0-9a-f]{14}$", input.tdx.quote.body.td_attributes)
	input.tdx.quote.body.xfam in query_reference_value("tdx.xfam")
	validate_kernel_cmdline_uefi(input.tdx.uefi_event_logs)
}

file_system := 2 if {
	validate_aael_file_measurements(input.tdx.verified_aael, query_reference_value("aael.tdx.required_files"))
}

##### TPM

executables := 3 if {
	validate_boot_measurements(input.tpm)
}

hardware := 2 if {
	input.tpm.registrar_verified == true
}

configuration := 2 if {
	validate_kernel_cmdline(input.tpm, input.tpm.kernel_cmdline)
}

file_system := 2 if {
	validate_aael_file_measurements(input.tpm.verified_aael, query_reference_value("aael.tpm.required_files"))
}

##### Hygon TPM

# The verifier confirms registration and the AAEL runtime PCR. Boot logs
# remain informational until their measurements can be replayed.
hardware := 2 if {
	input.hygontpm.registrar_verified == true
}

file_system := 2 if {
	validate_aael_file_measurements(input.hygontpm.verified_aael, query_reference_value("aael.hygontpm.required_files"))
}

##### Hygon CSV

executables := 3 if {
	input.csv.measure in query_reference_value("csv.measurement")
	validate_boot_measurements_uefi_event_log(input.csv.uefi_event_logs)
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
	profiles := query_reference_value("csv.profiles")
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
	validate_kernel_cmdline_uefi(input.csv.uefi_event_logs)
}

file_system := 2 if {
	validate_aael_file_measurements(input.csv.verified_aael, query_reference_value("aael.csv.required_files"))
}

##### SYSTEM

# Software observations are still reported in the EAR. They do not
# establish the trust needed for affirmative claims in this policy.
