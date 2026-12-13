// Package collect gathers read-only host facts, metrics and the package inventory.
//
// Parsers are pure functions over the text the kernel or a package manager
// prints, so they can be tested on any OS with real sample output. Nothing in
// this package changes the host.
package collect

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ParseOSRelease parses /etc/os-release (KEY=value lines, optionally quoted).
func ParseOSRelease(r io.Reader) (map[string]string, error) {
	out := make(map[string]string)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[key] = unquote(value)
	}
	return out, sc.Err()
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	return strings.NewReplacer(`\"`, `"`, `\$`, `$`, `\\`, `\`, "\\`", "`").Replace(s)
}

// OSName picks a human-readable OS name from parsed os-release fields.
func OSName(fields map[string]string) string {
	if v := fields["PRETTY_NAME"]; v != "" {
		return v
	}
	name := fields["NAME"]
	if name == "" {
		name = fields["ID"]
	}
	return strings.TrimSpace(name + " " + fields["VERSION_ID"])
}

// MemInfo holds the /proc/meminfo values daemon reports, in bytes.
type MemInfo struct {
	TotalBytes     uint64
	AvailableBytes uint64
}

// ParseMemInfo parses /proc/meminfo. Kernels older than 3.14 have no
// MemAvailable; then MemFree+Buffers+Cached is used as an estimate.
func ParseMemInfo(r io.Reader) (MemInfo, error) {
	kb := make(map[string]uint64)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		kb[key] = n
	}
	if err := sc.Err(); err != nil {
		return MemInfo{}, err
	}
	total, ok := kb["MemTotal"]
	if !ok {
		return MemInfo{}, errors.New("meminfo: MemTotal missing")
	}
	avail, ok := kb["MemAvailable"]
	if !ok {
		avail = kb["MemFree"] + kb["Buffers"] + kb["Cached"]
	}
	return MemInfo{TotalBytes: total * 1024, AvailableBytes: avail * 1024}, nil
}

// ParseLoadAvg returns the 1-minute load average from /proc/loadavg.
func ParseLoadAvg(s string) (float64, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, errors.New("loadavg: empty")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("loadavg: %w", err)
	}
	return v, nil
}

// ParseUptime returns whole seconds of uptime from /proc/uptime.
func ParseUptime(s string) (uint64, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, errors.New("uptime: empty")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("uptime: bad value %q", fields[0])
	}
	return uint64(v), nil
}
