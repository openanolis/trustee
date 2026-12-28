package policy

import rego.v1

default executables := 33
default hardware := 97
default configuration := 36
default file_system := 35

##### Common Helper Functions

# The verifier emits the second claim only after explicit HTTP opt-in,
# successful key matching and quote verification. It never implies TLS.
registered_tpm(tpm) if {
	tpm.registrar_verified == true
}

registered_tpm(tpm) if {
	tpm.registrar_binding == "insecure-http"
}

# Identify images by the order of the replayed PCR streams. For a four
# entry PCR4 the verifier also checks the firmware action and separator.
tpm_boot_images(boot) if {
	efi := boot.pcrs["4"]
	images := boot.pcrs["9"]
	is_array(efi)
	count(efi) in {2, 4}
	is_array(images)
	count(images) == 2
	components := {
		"shim": efi[count(efi) - 2],
		"grub": efi[count(efi) - 1],
		"kernel": images[0],
		"initrd": images[1],
	}
	every name, digest in components {
		key := sprintf("measurement.%s.%s", [name, boot.algorithm])
		approved := data.reference[key]
		is_array(approved)
		digest in approved
	}
}

tpm_boot_config(boot) if {
	# Images and the final command line must be approved in the same bank.
	tpm_boot_images(boot)
	boot.kernel_cmdline_digest in boot.pcrs["8"]
	key := sprintf("measurement.kernel_cmdline.%s", [boot.algorithm])
	approved := data.reference[key]
	is_array(approved)
	boot.kernel_cmdline_digest in approved
}

# Older CSV enrollments use SM3. Keep that list authoritative when present:
# a shared RVPS may already use SM-3 for a different Hygon TPM baseline.
uefi_boot_references(name, alg) := legacy if {
	alg in {"SM3", "SM-3"}
	key := sprintf("measurement.%s.SM3", [name])
	legacy := data.reference[key]
	legacy != null
} else := approved if {
	suffix := object.get({"SM3": "SM-3"}, alg, alg)
	key := sprintf("measurement.%s.%s", [name, suffix])
	approved := data.reference[key]
}

# Only use components extracted from the replayed platform bank.
approved_component(events, name) if {
	some event in events
	event.component == name
	approved := uefi_boot_references(name, event.digests[0].alg)
	is_array(approved)
	event.digests[0].digest in approved
}

validate_boot_measurements_uefi_event_log(events) if {
	every name in ["shim", "grub", "kernel", "initrd"] {
		approved_component(events, name)
	}
}

validate_kernel_cmdline_uefi(events) if {
	approved_component(events, "kernel_cmdline")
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
	registered_tpm(input.tpm)
}

configuration := 2 if {
	validate_aael_file_measurements(input.tpm.verified_aael, data.reference["aael.tpm.required_etc_files"])
}

file_system := 2 if {
	validate_aael_file_measurements(input.tpm.verified_aael, data.reference["aael.tpm.required_files"])
}

##### Hygon TPM

executables := 3 if {
	some boot in input.hygontpm.verified_boot
	boot.algorithm == "SM-3"
	tpm_boot_images(boot)
}

hardware := 2 if {
	registered_tpm(input.hygontpm)
}

configuration := 2 if {
	some boot in input.hygontpm.verified_boot
	boot.algorithm == "SM-3"
	tpm_boot_config(boot)
}

file_system := 2 if {
	validate_aael_file_measurements(input.hygontpm.verified_aael, data.reference["aael.hygontpm.required_files"])
}

##### Hygon CSV

executables := 3 if {
	input.csv.measure in data.reference["csv.measurement"]
	validate_boot_measurements_uefi_event_log(input.csv.verified_boot)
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
