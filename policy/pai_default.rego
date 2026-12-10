package policy

import rego.v1

default executables := 33
default hardware := 97
default configuration := 36
default file_system := 35

validate_aael_model_measurements(events, required_models) if {
	is_array(events)
	is_array(required_models)
	count(required_models) > 0
	models := [event.details.data.content |
		some event in events
		event.details.data.domain == "trustiflux.alibaba.com"
		event.details.data.operation == "pai/load-model"
	]
	count(models) > 0
	every id in required_models {
		is_string(id)
		some model in models
		model["model-id"] == id
	}
	every model in models {
		is_string(model["model-id"])
		is_string(model.hash)
		key := sprintf("measurement.model.%s", [model["model-id"]])
		model.hash in data.reference[key]
	}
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

executables := 3 if {
	validate_aael_model_measurements(input.tdx.verified_aael, data.reference["aael.tdx.required_models"])
}

hardware := 2 if {
	input.tdx.quote.header.tee_type == "81000000"
	input.tdx.quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
}

configuration := 2 if {
	regex.match("^[0-9a-f][02468ace][0-9a-f]{14}$", input.tdx.quote.body.td_attributes)
	input.tdx.quote.body.xfam in data.reference["tdx.xfam"]
}

file_system := 2 if {
	validate_aael_file_measurements(input.tdx.verified_aael, data.reference["aael.tdx.required_files"])
}

##### SYSTEM

# Software observations are still reported in the EAR. They do not
# establish the trust needed for affirmative claims in this policy.
