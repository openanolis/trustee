package policy

import rego.v1

default allow := false

# Configure the full resource paths and approved model measurements before use.
# Example entry:
# "resource/pai/model-key/example": {"model_id": "example", "hashes": ["<approved model hash>"]},
model_resources := {}

allow if {
	resource_path := data["resource-path"]
	regex.match("^resource/[^/]+/[^/]+/[^/]+$", resource_path)
	resource := model_resources[resource_path]

	cpu := input.submods.cpu0
	trust := cpu["ear.trustworthiness-vector"]
	trust.hardware == 2
	trust.configuration == 2
	trust.executables == 3

	evidence := cpu["ear.veraison.annotated-evidence"]
	not "system" in object.keys(evidence)
	tdx := evidence.tdx
	tdx.quote.header.tee_type == "81000000"
	tdx.quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"

	# TDATTRIBUTES is little-endian and DEBUG is bit 0.
	regex.match("^[0-9a-f][02468ace][0-9a-f]{14}$", tdx.quote.body.td_attributes)
	approved_model_measurement(tdx.verified_aael, resource)
}

approved_model_measurement(events, resource) if {
	is_array(events)
	is_string(resource.model_id)
	resource.model_id != ""
	is_array(resource.hashes)
	count(resource.hashes) > 0
	models := [model |
		some event in events
		event.details.data.domain == "trustiflux.alibaba.com"
		event.details.data.operation == "pai/load-model"
		model := event.details.data.content
		model["model-id"] == resource.model_id
	]
	count(models) > 0
	every model in models {
		is_string(model.hash)
		model.hash != ""
		model.hash in resource.hashes
	}
}
