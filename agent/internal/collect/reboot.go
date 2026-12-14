package collect

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"strings"
)

// Reboot is whether the host waits for a reboot (ADR-0005). Required is nil
// when no source on this host can tell.
type Reboot struct {
	Required *bool
	Reasons  []string
}

// Reboot checks every source this host has: the Debian/Ubuntu marker file,
// needs-restarting on the RHEL family, and the running kernel against the
// installed ones. Any source saying "yes" wins.
func (c *Collector) Reboot(ctx context.Context) Reboot {
	known, required := false, false
	var reasons []string
	add := func(r string) {
		for _, have := range reasons {
			if have == r {
				return
			}
		}
		reasons = append(reasons, r)
	}

	for _, marker := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		if _, err := os.Stat(c.path(marker)); err == nil {
			known, required = true, true
			if b, err := os.ReadFile(c.path(marker + ".pkgs")); err == nil {
				for _, p := range nonEmptyLines(b) {
					add(p)
				}
			}
			break
		}
	}

	if c.LookPath != nil && c.LookPath("needs-restarting") {
		out, err := c.Run(ctx, "needs-restarting", "-r")
		switch exitCode(err) {
		case 0:
			known = true
		case 1: // "Reboot is required to fully utilize these updates."
			known, required = true, true
			for _, line := range nonEmptyLines(out) {
				if name, ok := strings.CutPrefix(line, "* "); ok {
					add(name)
				}
			}
		}
	}

	if running, err := c.readString("/proc/sys/kernel/osrelease"); err == nil {
		need, reason, ok := KernelReboot(strings.TrimSpace(running), c.installedKernels())
		if ok {
			known = true
		}
		if need {
			required = true
			add(reason)
		}
	}

	if !known {
		return Reboot{}
	}
	return Reboot{Required: &required, Reasons: reasons}
}

// installedKernels lists the kernel module directories, one per installed
// kernel, named like `uname -r`.
func (c *Collector) installedKernels() []string {
	for _, dir := range []string{"/lib/modules", "/usr/lib/modules"} {
		entries, err := os.ReadDir(c.path(dir))
		if err != nil {
			continue
		}
		var out []string
		for _, e := range entries {
			if e.IsDir() {
				out = append(out, e.Name())
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// KernelReboot compares the running kernel with the installed ones. It only
// answers (ok) when the running kernel is among the installed ones: in a
// container the kernel belongs to the host, and a VM whose modules are gone
// is better left unjudged than flagged forever. Only kernels of the same
// flavour ("generic", "amd64", "lts") are compared.
func KernelReboot(running string, installed []string) (required bool, reason string, ok bool) {
	if running == "" {
		return false, "", false
	}
	found := false
	newest := running
	for _, k := range installed {
		if k == running {
			found = true
		}
		if kernelFlavor(k) == kernelFlavor(running) && compareVersions(k, newest) > 0 {
			newest = k
		}
	}
	if !found {
		return false, "", false
	}
	if newest != running {
		return true, "kernel " + newest + " is installed, " + running + " is running", true
	}
	return false, "", true
}

// kernelFlavor is the trailing run of dash-separated parts that do not
// start with a digit: "6.1.0-18-cloud-amd64" → "cloud-amd64",
// "6.8.0-45-generic" → "generic", "5.14.0-362.el9.x86_64" → "".
func kernelFlavor(k string) string {
	parts := strings.Split(k, "-")
	i := len(parts)
	for i > 1 && parts[i-1] != "" && !isDigit(parts[i-1][0]) {
		i--
	}
	return strings.Join(parts[i:], "-")
}

// compareVersions compares two version strings by runs of digits (as
// numbers) and runs of other characters (as text): "5.15.0-101" > "5.15.0-97".
func compareVersions(a, b string) int {
	for a != "" && b != "" {
		ra, rest1 := nextRun(a)
		rb, rest2 := nextRun(b)
		if c := compareRun(ra, rb); c != 0 {
			return c
		}
		a, b = rest1, rest2
	}
	switch {
	case a != "":
		return 1
	case b != "":
		return -1
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func nextRun(s string) (run, rest string) {
	i := 1
	for i < len(s) && isDigit(s[i]) == isDigit(s[0]) {
		i++
	}
	return s[:i], s[i:]
}

func compareRun(a, b string) int {
	if isDigit(a[0]) && isDigit(b[0]) {
		a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		if len(a) != len(b) {
			if len(a) < len(b) {
				return -1
			}
			return 1
		}
	}
	return strings.Compare(a, b)
}

func nonEmptyLines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			out = append(out, line)
		}
	}
	return out
}
