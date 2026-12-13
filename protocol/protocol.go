// Package protocol holds the wire types of the daemon API v1, generated from
// api/openapi.yaml, so daemon-agent and daemon-server can never disagree about
// the format. Later it also gets the signed task envelope and its verifier.
//
// Do not edit gen.go by hand: change api/openapi.yaml and run `go generate`.
package protocol

//go:generate go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0 -config oapi-codegen.yaml ../api/openapi.yaml
