//go:build !linux

package keys

import "os"

// pinOwner is a no-op off Linux: the agent only ships for Linux, and other
// platforms only need to build and run unit tests.
func pinOwner(string) func(*os.File) error { return nil }
