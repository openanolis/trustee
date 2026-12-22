package policy

import rego.v1

default allow := false

allow if {
    data["resource-path"] == "resource/default/keys/perf-32"
    cpu := input.submods.cpu0
    cpu["ear.trustworthiness-vector"].hardware <= 32
    cpu["ear.veraison.annotated-evidence"].tdx.quote.header.tee_type == "81000000"
}
