package vulns

import (
	"regexp"
	"slices"
	"strings"
)

const maxFixNames = 500

// packageNameRe is what a dpkg, rpm or apk package name may look like. The
// names come from the monitored host and an administrator pastes the command
// into a root shell, so nothing a shell or the package manager would read as
// anything but a name is allowed: no leading "-", which is an option, and no
// trailing "-", which apt reads as "remove this package". A trailing "+" stays
// (g++, libstdc++): for an existing name apt installs that package, and
// otherwise --only-upgrade keeps it from installing anything new.
var packageNameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9+._-]{0,126}[A-Za-z0-9+._])?$`)

// debImageRe matches the packages of one kernel build, such as
// linux-image-6.1.0-9-amd64. A newer kernel is a new package, so upgrading
// these by name does nothing.
var debImageRe = regexp.MustCompile(`^linux-[a-z0-9.-]*?(image|headers|modules|tools|cloud-tools|buildinfo)(-[a-z]+)*-[0-9]+\.[0-9]+`)

var (
	rpmKernelImageRe = regexp.MustCompile(`^kernel(-rt|-64k|-uek)?(-debug)?(-core|-modules.*)?$`)
	apkKernelImageRe = regexp.MustCompile(`^linux-(lts|virt|edge|stable|rpi|asahi|hardened)$`)
)

// FixCommand returns the shell command that upgrades the given binary
// packages, or "" if the distribution is not supported or any name is not a
// plain package name. When NeedsReboot is true for the same arguments, the
// command takes effect only after a reboot.
func FixCommand(osID string, binaries []string) string {
	if len(binaries) == 0 || len(binaries) > maxFixNames {
		return ""
	}
	for _, name := range binaries {
		if !packageNameRe.MatchString(name) {
			return ""
		}
	}
	names := slices.Clone(binaries)
	slices.Sort(names)
	list := strings.Join(slices.Compact(names), " ")

	switch osID {
	case "debian", "ubuntu", "linuxmint":
		if NeedsReboot(osID, names) {
			return "sudo apt-get update && sudo apt-get dist-upgrade"
		}
		return "sudo apt-get update && sudo apt-get install --only-upgrade " + list
	case "rocky", "almalinux":
		return "sudo dnf upgrade " + list
	case "alpine":
		// "apk upgrade" rather than "apk add -u": the latter also records
		// every named dependency in /etc/apk/world.
		return "sudo apk update && sudo apk upgrade " + list
	}
	return ""
}

// NeedsReboot tells whether the packages include a kernel image or modules,
// so that upgrading them needs a reboot.
func NeedsReboot(osID string, binaries []string) bool {
	var re *regexp.Regexp
	switch osID {
	case "debian", "ubuntu", "linuxmint":
		re = debImageRe
	case "rocky", "almalinux":
		re = rpmKernelImageRe
	case "alpine":
		re = apkKernelImageRe
	default:
		return false
	}
	return slices.ContainsFunc(binaries, re.MatchString)
}
