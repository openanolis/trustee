# Resource Policy (Default)
# -------------------------
#
# This default KBS resource policy decides whether a requester is allowed to
# access a resource based on the Attestation Claims (input) and the resource
# path (data). It is tailored for EAR tokens:
#
# - Resource path (data):
#   {
#     "resource-path": "resource/<REPO>/<TYPE>/<TAG>"
#   }
#   The API includes the plugin name, e.g. "resource/repo/key/prod".
#
# - Attestation Claims (input):
#   When using EAR tokens, the trustworthiness vector is expected under:
#     input.submods["cpu0"]["ear.trustworthiness-vector"]
#   where the trust vector contains (at least):
#     configuration, executables, file-system, hardware
#
# Default decision:
#   SGX enclaves approved by the default AS policy share access to all secrets.
#   Other platforms require affirmative claims in all four dimensions.
#   SYSTEM software evidence cannot authorize resource release.
#
# Note:
# - If cpu0 is not present in the EAR claims, the request is denied.
# - You can further extend this file by adding platform recognizers based on
#   annotated-evidence (e.g. input.submods["cpu0"]["ear.veraison.annotated-evidence"].tdx)
#   or by adding per-repository rules.

package policy

import rego.v1

default allow = false

# ---------------------------
# Resource path helpers
# ---------------------------
resource_path := data["resource-path"]
path_parts := split(trim_prefix(resource_path, "resource/"), "/")

is_repo(name) if { count(path_parts) == 3; path_parts[0] == name }
is_type(t)    if { count(path_parts) == 3; path_parts[1] == t }
is_tag(tag)   if { count(path_parts) == 3; path_parts[2] == tag }

# ---------------------------
# EAR helpers (cpu0-only)
# ---------------------------

# The default policy accepts the AR4SI standardized affirmative range.
affirming(value) if {
	is_number(value)
	value == floor(value)
	value >= 2
	value <= 31
}

core4_strict(tv) if {
	is_object(tv)
	affirming(tv["configuration"])
	affirming(tv["executables"])
	affirming(tv["file-system"])
	affirming(tv["hardware"])
}

# SGX evidence must always pass the enclave checks, even if an older or
# custom AS reports an affirmative file-system value.
appraised(_, evidence, tv) if {
	not "sgx" in object.keys(evidence)
	core4_strict(tv)
}

appraised(cpu, evidence, tv) if {
	# Limit the SGX exception to individual secret reads.
	regex.match("^resource/[^/]+/[^/]+/[^/]+$", resource_path)
	cpu["ear.appraisal-policy-id"] == "default"
	cpu["ear.status"] == "affirming"
	tv.hardware == 2
	tv.configuration == 2
	tv.executables == 3
	tv["file-system"] == 0

	# cpu0 contains one platform and the common AS binding claims.
	allowed := {"sgx", "report_data", "runtime_data_claims", "init_data", "init_data_claims"}
	count(object.keys(evidence) - allowed) == 0
	is_object(evidence.runtime_data_claims["tee-pubkey"])
	sgx := evidence.sgx
	sgx.header.version == "0300"
	sgx.header.att_key_type == "0200"
	sgx.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
	sgx.tcb_verification.tcb_status_code == 0
	sgx.tcb_verification.collateral_expired == false
	# Require INITTED and reject DEBUG, including tokens from older AS policies.
	regex.match("^[0-9a-f][159d][0-9a-f]{14}$", sgx.body["attributes.flags"])
	# The default AS checks membership in RVPS under sgx.mr_enclave.
	regex.match("^[0-9a-f]{64}$", sgx.body.mr_enclave)
}

# ---------------------------
# Default decision
# ---------------------------

allow if {
	# cpu0 must exist
	s := input.submods["cpu0"]
	is_object(s)
	# Deny SYSTEM evidence even when an older AS supplied affirmative claims.
	evidence := object.get(s, "ear.veraison.annotated-evidence", {})
	is_object(evidence)
	evidence_keys := object.keys(evidence)
	not "system" in evidence_keys
	appraised(s, evidence, s["ear.trustworthiness-vector"])
}
