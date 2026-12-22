# SPDX-License-Identifier: Apache-2.0
# For a dedicated KBS configured with [workload]. The ordinary KBS
# decision remains false. Populate grants from the approved deployment.
package policy

import rego.v1

default allow := false
default workload_allow := false

# One exact path, service identity, guest UID and approved executable per grant.
# Example (replace the digest before enabling):
# "resource/demo/key/a": {"id": "pay", "uid": 21001, "exe_sha256": "<64 lowercase hex digits>"},
grants := {}

workload_allow if {
    path := data["resource-path"]
    grant := grants[path]
    cpu := input.submods.cpu0
    cpu["ear.appraisal-policy-id"] == "default"
    cpu["ear.status"] == "affirming"
    tv := cpu["ear.trustworthiness-vector"]
    tv.hardware == 2
    tv.configuration == 2
    tv.executables == 3
    tv["file-system"] == 2

    evidence := cpu["ear.veraison.annotated-evidence"]
    evidence.tdx.quote.header.tee_type == "81000000"
    evidence.tdx.tcb_verification.tcb_status_code == 0
    evidence.tdx.tcb_verification.collateral_expired == false

    # KBS has already checked the signer, audience, challenge, quote-bound
    # claims and exact recipient. Do not use a historic AAEL event as identity.
    w := evidence.runtime_data_claims.workload
    w.profile == "tdx-workload-v1"
    w.resource == path
    w.id == grant.id
    w.uid == grant.uid
    w.exe_sha256 == grant.exe_sha256
}
