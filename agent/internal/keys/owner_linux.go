//go:build linux

package keys

import "os"

// pinOwner returns a chown step that makes the new keys file root:root, so the
// agent can read it but never write it. When not running as root (tests, dry
// runs) ownership is left alone.
func pinOwner(_ string) func(*os.File) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return func(f *os.File) error { return f.Chown(0, 0) }
}
