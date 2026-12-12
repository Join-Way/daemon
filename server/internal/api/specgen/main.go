// Command specgen copies api/openapi.yaml next to the server code, byte for
// byte, so it can be embedded (go:embed cannot reach outside the module) and
// served as-is at /openapi.yaml. Run through `go generate`.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: specgen SRC DST")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1]) //nolint:gosec // a build-time tool; paths come from go:generate
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[2], b, 0o644); err != nil { //nolint:gosec // a public spec file
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
