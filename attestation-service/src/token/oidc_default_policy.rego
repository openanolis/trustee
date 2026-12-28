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
	approved_tpm_images(boot, count(efi) - 2, 0)
}

# Some TPMs also measure other EFI applications and GRUB configuration
# files. Pin both complete ordered streams before selecting the image pairs.
tpm_boot_images(boot) if {
	boot.algorithm in {"SHA-256", "SHA-1"}
	key := sprintf("tpm.boot_profiles.%s", [boot.algorithm])
	profiles := query_reference_value(key)
	is_array(profiles)
	some profile in profiles
	is_array(profile.pcr4)
	is_array(profile.pcr9)
	profile.pcr4 == boot.pcrs["4"]
	profile.pcr9 == boot.pcrs["9"]
	approved_tpm_images(boot, profile.shim_index, profile.kernel_index)
}

approved_tpm_images(boot, shim, kernel) if {
	is_number(shim)
	is_number(kernel)
	components := {
		"shim": boot.pcrs["4"][shim],
		"grub": boot.pcrs["4"][shim + 1],
		"kernel": boot.pcrs["9"][kernel],
		"initrd": boot.pcrs["9"][kernel + 1],
	}
	count(components) == 4
	every name, digest in components {
		key := sprintf("measurement.%s.%s", [name, boot.algorithm])
		approved := query_reference_value(key)
		is_array(approved)
		digest in approved
	}
}

tpm_boot_config(boot) if {
	# Images and the final command line must be approved in the same bank.
	tpm_boot_images(boot)
	boot.kernel_cmdline_digest in boot.pcrs["8"]
	key := sprintf("measurement.kernel_cmdline.%s", [boot.algorithm])
	approved := query_reference_value(key)
	is_array(approved)
	boot.kernel_cmdline_digest in approved
}

# Older CSV enrollments use SM3. Keep that list authoritative when present:
# a shared RVPS may already use SM-3 for a different Hygon TPM baseline.
uefi_boot_references(name, alg) := legacy if {
	alg in {"SM3", "SM-3"}
	key := sprintf("measurement.%s.SM3", [name])
	legacy := query_reference_value(key)
	legacy != null
} else := approved if {
	suffix := object.get({"SM3": "SM-3"}, alg, alg)
	key := sprintf("measurement.%s.%s", [name, suffix])
	approved := query_reference_value(key)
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
	uefi_event_logs[i].details.data.content in query_reference_value("AA.eventlog.cryptpilot.alibabacloud.com.load_config")
}

# Function to check the cryptpilot fde rootfs integrity
validate_cryptpilot_fde(uefi_event_logs) if {
	some i
	uefi_event_logs[i].type_name == "EV_EVENT_TAG"
	uefi_event_logs[i].details.unicode_name == "AAEL"
	uefi_event_logs[i].details.data.domain == "cryptpilot.alibabacloud.com"
	uefi_event_logs[i].details.data.operation == "fde_rootfs_hash"
	uefi_event_logs[i].details.data.content in query_reference_value("AA.eventlog.cryptpilot.alibabacloud.com.fde_rootfs_hash")
}

# Function to check the file measurements from Measurement_tool integrity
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

##### AMD SEV-SNP

# Reference-value checks are deployment-specific. Uncomment the checks needed
# by the relying party after provisioning the corresponding RVPS values.
executables := 3 if {
	input.snp
	# input.snp.measurement in query_reference_value("snp.measurement")
}

hardware := 2 if {
	input.snp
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

# Base SNP evidence does not authenticate runtime filesystem state.
file_system := 0 if {
	input.snp
}

##### TDX

executables := 3 if {
	# Check the kernel, initrd, shim and grub measurements for any supported algorithm
	validate_boot_measurements_uefi_event_log(input.tdx.verified_boot)
}

hardware := 2 if {
	# Check the quote is a TDX quote signed by Intel SGX Quoting Enclave
	input.tdx.quote.header.tee_type == "81000000"
	input.tdx.quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
	# Check TDX Module version and its hash. Also check OVMF code hash.
	# input.tdx.quote.body.mr_seam in query_reference_value("tdx.mr_seam")
	# input.tdx.quote.body.tcb_svn in query_reference_value("tdx.tcb_svn")
	# input.tdx.quote.body.mr_td in query_reference_value("tdx.mr_td")
}

configuration := 2 if {
	# Check the TD has the expected attributes (e.g., debug not enabled) and features.
	# input.tdx.td_attributes.debug == false
	input.tdx.quote.body.xfam in query_reference_value("tdx.xfam")

	# Check kernel command line parameters have the expected value for any supported algorithm
	validate_kernel_cmdline_uefi(input.tdx.verified_boot)
	# Check cryptpilot config
	# validate_cryptpilot_config(input.tdx.uefi_event_logs)
}

file_system := 2 if {
	input.tdx

	# Placeholder to avoid empty body being treated as true. Remove when enabling checks below.
	false
	# Check rootfs integrity
	# validate_cryptpilot_fde(input.tdx.uefi_event_logs)

	# Check measured files - iterate through all file measurements
	# validate_aael_file_measurements(input.tdx.uefi_event_logs)
}

##### TPM

executables := 3 if {
	some boot in input.tpm.verified_boot
	boot.algorithm in {"SHA-256", "SHA-1"}
	tpm_boot_images(boot)
}

hardware := 2 if {
	registered_tpm(input.tpm)
}

configuration := 2 if {
	some boot in input.tpm.verified_boot
	boot.algorithm in {"SHA-256", "SHA-1"}
	tpm_boot_config(boot)
}

file_system := 2 if {
	validate_aael_file_measurements(input.tpm.verified_aael, query_reference_value("aael.tpm.required_files"))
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
	validate_aael_file_measurements(input.hygontpm.verified_aael, query_reference_value("aael.hygontpm.required_files"))
}

##### Sample TEE (for testing)

executables := 2 if {
	input.sample
}

hardware := 2 if {
	input.sample
}

configuration := 2 if {
	input.sample
}

file_system := 2 if {
	input.sample
}

##### Hygon CSV

executables := 3 if {
	# Check the kernel, initrd, shim and grub measurements
	validate_boot_measurements_uefi_event_log(input.csv.verified_boot)
}

# Check cryptpilot config. Uncomment this due to your need
hardware := 2 if {
	input.csv.version in ["2", "1"]
	# input.csv.vm_id in query_reference_value("csv.vm_id")
	# input.csv.vm_version in query_reference_value("csv.vm_version")
	# input.csv.serial_number in query_reference_value("csv.serial_number")
	# input.csv.measurement in query_reference_value("csv.measurement")
}

# Check cryptpilot config. Uncomment this due to your need
configuration := 2 if {
	# input.csv.policy.nodbg in query_reference_value("csv.policy.nodbg")
	# input.csv.policy.noks in query_reference_value("csv.policy.noks")
	# input.csv.policy.es in query_reference_value("csv.policy.es")
	# input.csv.policy.nosend in query_reference_value("csv.policy.nosend")
	# input.csv.policy.domain in query_reference_value("csv.policy.domain")
	# input.csv.policy.csv in query_reference_value("csv.policy.csv")
	# input.csv.policy.csv3 in query_reference_value("csv.policy.csv3")
	# input.csv.policy.asid_reuse in query_reference_value("csv.policy.asid_reuse")
	# input.csv.policy.hsk_version in query_reference_value("csv.policy.hsk_version")
	# input.csv.policy.cek_version in query_reference_value("csv.policy.cek_version")
	# input.csv.policy.api_major in query_reference_value("csv.policy.api_major")
	# input.csv.policy.api_minor in query_reference_value("csv.policy.api_minor")
	# input.csv.user_pubkey_digest in query_reference_value("csv.user_pubkey_digest")

	# Check kernel command line parameters have the expected value for any supported algorithm
	validate_kernel_cmdline_uefi(input.csv.verified_boot)
	# Check cryptpilot config. Uncomment this due to your need
	# validate_cryptpilot_config(input.csv.uefi_event_logs)
}

file_system := 2 if {
	input.csv

	# Placeholder to avoid empty body being treated as true. Remove when enabling checks below.
	false
	# Check rootfs integrity
	# validate_cryptpilot_fde(input.tpm.uefi_event_logs)
	# Check measured files - iterate through all file measurements
	# validate_aael_file_measurements(input.tpm.uefi_event_logs)
}

default allow := false

allow := true if {
	executables <= 32
	hardware <= 32
	configuration <= 32
	file_system <= 32
}
