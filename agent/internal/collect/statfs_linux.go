//go:build linux

package collect

import "syscall"

// StatFS returns total and available bytes of the filesystem holding path.
// "Free" is what an unprivileged user can use (Bavail), matching df.
func StatFS(path string) (total, free uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	bsize := uint64(st.Bsize) //nolint:gosec // block size is never negative
	return st.Blocks * bsize, st.Bavail * bsize, nil
}
