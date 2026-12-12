//go:build linux

package keys

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// pinOwner returns a chown step for the new keys file. When running as root:
// keep the owner and group of an existing file, otherwise use root and the
// daemon-agent group so the agent can read the file but never write it.
// When not running as root (tests, dry runs) ownership is left alone.
func pinOwner(path string) func(*os.File) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return func(f *os.File) error {
		if fi, err := os.Stat(path); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				return f.Chown(int(st.Uid), int(st.Gid))
			}
		}
		g, err := user.LookupGroup(AgentGroup)
		if err != nil {
			var unknown user.UnknownGroupError
			if errors.As(err, &unknown) {
				// No agent user yet (pin-key run before the installer created it).
				// Root-only is the safe default; the installer fixes the group.
				return f.Chown(0, 0)
			}
			return err
		}
		gid, err := strconv.Atoi(g.Gid)
		if err != nil {
			return err
		}
		return f.Chown(0, gid)
	}
}
