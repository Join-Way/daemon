//go:build !linux

package collect

import "errors"

// StatFS is only implemented on Linux, where the agent ships. Other platforms
// build so developers can run unit tests; disk metrics then report zero.
func StatFS(string) (total, free uint64, err error) {
	return 0, 0, errors.ErrUnsupported
}
