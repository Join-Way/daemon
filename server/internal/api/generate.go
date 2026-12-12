package api

import _ "embed"

//go:generate go run ./specgen ../../../api/openapi.yaml openapi.yaml
//go:generate go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0 -config oapi-codegen.yaml openapi.yaml

// Spec is api/openapi.yaml exactly as committed. The server validates
// requests against it and serves it at /openapi.yaml.
//
//go:embed openapi.yaml
var Spec []byte
