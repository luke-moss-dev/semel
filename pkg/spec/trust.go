package spec

import (
	_ "embed"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed schemas/trust-roots.v1.schema.json
var trustRootsV1SchemaBytes []byte

var (
	trustRootsSchemaOnce sync.Once
	trustRootsSchema     *jsonschema.Schema
	trustRootsSchemaErr  error
)

func getTrustRootsSchema() (*jsonschema.Schema, error) {
	trustRootsSchemaOnce.Do(func() {
		trustRootsSchema, trustRootsSchemaErr = compileEmbeddedSchema(
			"https://semel.dev/schemas/contract-trust-roots/v1.schema.json",
			trustRootsV1SchemaBytes,
		)
	})
	return trustRootsSchema, trustRootsSchemaErr
}

// InspectTrustRoots validates optional base-branch .semel/trust-roots.yml bytes
// against the embedded Draft 2020-12 JSON Schema plus duplicate device_id and
// root_key_fingerprint checks, returning ready, empty, missing, or invalid.
func InspectTrustRoots(raw []byte, present bool) TrustRootsReadiness {
	res := TrustRootsReadiness{
		Path: TrustRootsFilePath,
	}
	if !present {
		res.Status = TrustRootsStatusMissing
		return res
	}

	val, _, err := decodeBoundedYAML(raw)
	if err != nil {
		res.Status = TrustRootsStatusInvalid
		res.Error = err.Error()
		return res
	}
	if val == nil {
		res.Status = TrustRootsStatusInvalid
		res.Error = "trust-roots file is empty"
		return res
	}

	schema, err := getTrustRootsSchema()
	if err != nil {
		res.Status = TrustRootsStatusInvalid
		res.Error = err.Error()
		return res
	}
	if err := schema.Validate(val); err != nil {
		res.Status = TrustRootsStatusInvalid
		res.Error = err.Error()
		return res
	}

	obj, ok := val.(map[string]any)
	if !ok {
		res.Status = TrustRootsStatusInvalid
		res.Error = "trust-roots root must be a YAML mapping"
		return res
	}
	if org, ok := obj["organization"].(string); ok {
		res.Organization = org
	}

	devices, _ := obj["devices"].([]any)
	seenDeviceIDs := make(map[string]struct{}, len(devices))
	seenFingerprints := make(map[string]struct{}, len(devices))

	for i, item := range devices {
		dm, ok := item.(map[string]any)
		if !ok {
			res.Status = TrustRootsStatusInvalid
			res.Error = fmt.Sprintf("device entry %d must be a mapping", i)
			return res
		}
		devID, _ := dm["device_id"].(string)
		fp, _ := dm["root_key_fingerprint"].(string)
		status, _ := dm["status"].(string)

		if _, dup := seenDeviceIDs[devID]; dup {
			res.Status = TrustRootsStatusInvalid
			res.Error = fmt.Sprintf("duplicate device_id %q", devID)
			return res
		}
		seenDeviceIDs[devID] = struct{}{}

		if _, dup := seenFingerprints[fp]; dup {
			res.Status = TrustRootsStatusInvalid
			res.Error = fmt.Sprintf("duplicate root_key_fingerprint %q", fp)
			return res
		}
		seenFingerprints[fp] = struct{}{}

		res.TotalDevices++
		switch status {
		case "active":
			res.ActiveDevices++
		case "revoked":
			res.RevokedDevices++
		}
	}

	if res.ActiveDevices == 0 {
		res.Status = TrustRootsStatusEmpty
		return res
	}
	res.Status = TrustRootsStatusReady
	return res
}
