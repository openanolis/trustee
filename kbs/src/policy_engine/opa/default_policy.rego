# Resource Policy (Default)
# -------------------------
#
# This default KBS resource policy decides whether a requester is allowed to
# access a resource based on the Attestation Claims (input) and the resource
# path (data). It is tailored for EAR tokens:
#
# - Resource path (data):
#   {
#     "resource-path": "<REPO>/<TYPE>/<TAG>"
#   }
#   The path is a string with three segments, e.g. "repo/key/prod".
#
# - Attestation Claims (input):
#   When using EAR tokens, the trustworthiness vector is expected under:
#     input.submods["cpu0"]["ear.trustworthiness-vector"]
#   where the trust vector contains (at least):
#     configuration, executables, file-system, hardware
#
# Default decision:
#   Require an affirmative claim for each of the four dimensions.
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
path_parts := split(resource_path, "/")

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
	# cpu0 must carry a trustworthiness vector
	tv := s["ear.trustworthiness-vector"]
	# and it must satisfy the strict condition
	core4_strict(tv)
}
