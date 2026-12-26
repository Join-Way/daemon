package vulns

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Limits on what a host may report; longer values are not real packages.
const (
	maxNameLen    = 256
	maxVersionLen = 256
)

// Target is one question for OSV: a package name and version.
type Target struct {
	Name     string   // name to ask OSV about
	Version  string   // version to ask about
	Source   string   // source package, to group findings and alerts by
	Binaries []string // installed binary packages this covers, sorted
	Kernel   bool     // the running kernel: fixing it needs a reboot
}

// Targets turns the installed packages into deduplicated OSV questions.
//
// Which name OSV knows differs per distribution (ADR-0006): the source package
// on Debian, Ubuntu and Alpine, the binary package on AlmaLinux, and either on
// Rocky Linux. So on Rocky Linux one record can match two targets of the same
// package, and the caller merges findings by record id.
//
// Of the kernel packages only those of the running kernel produce a target:
// old kernels left on disk are not a finding, and in a container the kernel
// belongs to the host, so there is none.
//
// Packages that Linux Mint builds itself are left out (see isMintBuild).
func Targets(host Host, ecosystem string, packages []Package) []Target {
	b := builder{byKey: map[[2]string]*Target{}}
	valid := make([]Package, 0, len(packages))
	for _, p := range packages {
		if p.Name == "" || p.Version == "" || len(p.Name) > maxNameLen || len(p.Version) > maxVersionLen ||
			len(p.SourceName) > maxNameLen || len(p.SourceVersion) > maxVersionLen {
			continue
		}
		if isMintBuild(host.OSID, p.Version) {
			continue
		}
		valid = append(valid, p)
	}

	switch {
	case isDeb(ecosystem):
		debTargets(&b, host.Kernel, valid)
	case strings.HasPrefix(ecosystem, ecoAlpine):
		alpineTargets(&b, host.Kernel, valid)
	case strings.HasPrefix(ecosystem, ecoRocky):
		rpmTargets(&b, host.Kernel, valid, true)
	case strings.HasPrefix(ecosystem, ecoAlma):
		rpmTargets(&b, host.Kernel, valid, false)
	}
	return b.targets()
}

type builder struct {
	byKey map[[2]string]*Target
}

func (b *builder) add(name, version, source, binary string, kernel bool) {
	key := [2]string{name, version}
	t := b.byKey[key]
	if t == nil {
		t = &Target{Name: name, Version: version, Source: source}
		b.byKey[key] = t
	}
	t.Kernel = t.Kernel || kernel
	t.Binaries = append(t.Binaries, binary)
}

func (b *builder) targets() []Target {
	out := make([]Target, 0, len(b.byKey))
	for _, t := range b.byKey {
		slices.Sort(t.Binaries)
		t.Binaries = slices.Compact(t.Binaries)
		out = append(out, *t)
	}
	slices.SortFunc(out, func(x, y Target) int {
		return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.Version, y.Version))
	})
	return out
}

func sourceName(p Package) string { return cmp.Or(p.SourceName, p.Name) }

// debKernelNameRe matches linux-image-6.1.0-9-amd64, linux-headers-..., and
// the flavoured forms such as linux-aws-7.0-tools-7.0.0-1021.
var debKernelNameRe = regexp.MustCompile(
	`^linux-(image|headers|modules|buildinfo|tools|cloud-tools|libc-dev|source|doc|kbuild|compiler)(-|$)` +
		`|^linux-[a-z0-9.-]+-(headers|tools|cloud-tools)-[0-9]`)

// isDebKernel tells whether a dpkg package is built from the Linux kernel.
// linux-base, linux-firmware and linux-atm are not.
func isDebKernel(p Package) bool {
	src := sourceName(p)
	if src == "linux" || strings.HasPrefix(src, "linux-signed") ||
		strings.HasPrefix(src, "linux-meta") || strings.HasPrefix(src, "linux-restricted") {
		return true
	}
	return strings.HasPrefix(src, "linux-") && debKernelNameRe.MatchString(p.Name)
}

// isDebKernelSource tells whether OSV's records for a source package are about
// the kernel: "linux" and its many flavours (linux-aws, linux-hwe-6.8), as
// opposed to the few other sources whose name starts that way.
func isDebKernelSource(src string) bool {
	if src == "linux" {
		return true
	}
	return strings.HasPrefix(src, "linux-") && !debUserlandLinux[src] && !strings.HasPrefix(src, "linux-firmware")
}

var debUserlandLinux = map[string]bool{
	"linux-atm": true, "linux-base": true, "linux-ftpd": true, "linux-ftpd-ssl": true,
	"linux-igd": true, "linux-minidisc": true, "linux-pam": true, "linux-sound-base": true,
	"linux-user-chroot": true, "linux-wlan-ng": true,
}

// unsignedSource maps the source of a signed kernel image to the source OSV
// knows: linux-signed-amd64 (Debian) and linux-signed to linux,
// linux-signed-hwe-6.8 (Ubuntu) to linux-hwe-6.8.
func unsignedSource(src string) string {
	rest, ok := strings.CutPrefix(src, "linux-signed")
	if !ok {
		return src
	}
	switch rest {
	case "-amd64", "-arm64", "-i386":
		return "linux"
	}
	return "linux" + rest
}

func debTargets(b *builder, release string, packages []Package) {
	// The image of the running kernel names the source and version to ask
	// about. The signed image's own source version differs ("6.1.195+1"), so
	// its binary version is used.
	var image *Package
	if release != "" {
		for i, p := range packages {
			if p.Name == "linux-image-"+release || p.Name == "linux-image-unsigned-"+release ||
				p.Name == "linux-image-"+release+"-unsigned" {
				image = &packages[i]
				break
			}
		}
	}
	for _, p := range packages {
		if !isDebKernel(p) {
			src := sourceName(p)
			// Kernel records are only asked about for kernel packages of
			// the running kernel, whatever source a package claims.
			if isDebKernelSource(src) {
				continue
			}
			b.add(src, cmp.Or(p.SourceVersion, p.Version), src, p.Name, false)
			continue
		}
		if image != nil && (p.Name == image.Name || strings.HasSuffix(p.Name, "-"+release)) {
			src := unsignedSource(sourceName(*image))
			b.add(src, image.Version, src, p.Name, true)
		}
	}
}

// apkReleaseRe splits an Alpine kernel release such as "6.6.58-0-lts".
var apkReleaseRe = regexp.MustCompile(`^([0-9][0-9a-z._]*)-([0-9]+)-([a-z0-9]+)$`)

var apkKernelSources = map[string]bool{
	"linux-lts": true, "linux-virt": true, "linux-edge": true, "linux-stable": true,
	"linux-rpi": true, "linux-asahi": true, "linux-hardened": true, "linux-headers": true,
}

func alpineTargets(b *builder, release string, packages []Package) {
	var image, version string
	if m := apkReleaseRe.FindStringSubmatch(release); m != nil {
		image, version = "linux-"+m[3], m[1]+"-r"+m[2]
	}
	for _, p := range packages {
		src := sourceName(p)
		if !apkKernelSources[src] {
			b.add(src, cmp.Or(p.SourceVersion, p.Version), src, p.Name, false)
			continue
		}
		// "apk upgrade" replaces the kernel package, and until the reboot no
		// installed package has the running version. So the flavour's package
		// says which kernel this is, and the version is the running one.
		if p.Name == image {
			b.add(src, version, src, p.Name, true)
		}
	}
}

var rpmKernelNameRe = regexp.MustCompile(`^(kernel(-.+)?|perf|python3-perf|bpftool|libperf|rtla|rv)$`)

func isRPMKernel(p Package) bool {
	switch p.SourceName {
	case "kernel", "kernel-rt":
		return true
	case "":
		return p.Name != "kernel-srpm-macros" && rpmKernelNameRe.MatchString(p.Name)
	}
	return false
}

// splitEpoch splits "1:3.0.7-6.el9_2" into "1" and "3.0.7-6.el9_2".
func splitEpoch(v string) (epoch, rest string) {
	if before, after, ok := strings.Cut(v, ":"); ok {
		return before, after
	}
	return "", v
}

// rpmTargets asks by binary name and, with bySource, by source name too.
func rpmTargets(b *builder, release string, packages []Package, bySource bool) {
	// "5.14.0-570.el9.x86_64+debug" is a variant of the same build.
	release, _, _ = strings.Cut(release, "+")

	// rpm records only "version-release" of a source package. Its epoch is
	// the one of an installed package of that source with that
	// version-release.
	withEpoch := map[[2]string]string{}
	for _, p := range packages {
		_, vr := splitEpoch(p.Version)
		if p.SourceVersion == "" || p.SourceVersion == vr {
			withEpoch[[2]string{sourceName(p), vr}] = p.Version
		}
	}

	for _, p := range packages {
		kernel := isRPMKernel(p)
		if kernel {
			_, vr := splitEpoch(p.Version)
			if release == "" || (release != vr && release != vr+"."+p.Arch) {
				continue
			}
		}
		src := sourceName(p)
		b.add(p.Name, p.Version, src, p.Name, kernel)
		if !bySource {
			continue
		}
		version := p.Version
		if p.SourceVersion != "" {
			if epoch, _ := splitEpoch(p.SourceVersion); epoch != "" {
				version = p.SourceVersion
			} else {
				var ok bool
				if version, ok = withEpoch[[2]string{src, p.SourceVersion}]; !ok {
					continue // unknown epoch: a guess would match the wrong records
				}
			}
		}
		b.add(src, version, src, p.Name, kernel)
	}
}
