package collect

// Listening ports, read from /proc/net without any privilege. Which process
// owns a socket is not readable that way, so it is not reported (AGENTS.md,
// "Privilege model").

import (
	"bufio"
	"cmp"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Protocols of a listening port.
const (
	ProtocolTCP = "tcp"
	ProtocolUDP = "udp"
)

// MaxListeningPorts is how many ports one report carries.
const MaxListeningPorts = 2000

// tcpListen is the state of a listening socket in /proc/net/tcp.
const tcpListen = "0A"

// The kernel's default net.ipv4.ip_local_port_range.
const (
	defaultEphemeralLow  = 32768
	defaultEphemeralHigh = 60999
)

// ListeningPort is one local address and port that accepts traffic. IPv4
// addresses mapped into IPv6 are given as IPv4.
type ListeningPort struct {
	Protocol string
	Address  netip.Addr
	Port     uint16
}

// PortsReport is what listens on this host. With Error set the ports are
// unknown, which is not the same as none.
type PortsReport struct {
	Ports     []ListeningPort
	Truncated bool
	Error     string
}

// Equal tells whether two reports say the same.
func (r PortsReport) Equal(o PortsReport) bool {
	return r.Truncated == o.Truncated && r.Error == o.Error && slices.Equal(r.Ports, o.Ports)
}

// ListeningPorts reads the TCP sockets in the listening state and the
// unconnected UDP sockets. UDP ports in the local port range are left out:
// they are almost always a client waiting for an answer. TCP ports are never
// left out.
func (c *Collector) ListeningPorts() PortsReport {
	low, high := uint16(defaultEphemeralLow), uint16(defaultEphemeralHigh)
	if s, err := c.readString("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		if l, h, ok := ParsePortRange(s); ok {
			low, high = l, h
		}
	}

	var ports []ListeningPort
	for _, src := range []struct {
		file, protocol string
		optional       bool // absent when IPv6 is switched off
	}{
		{"/proc/net/tcp", ProtocolTCP, false},
		{"/proc/net/tcp6", ProtocolTCP, true},
		{"/proc/net/udp", ProtocolUDP, false},
		{"/proc/net/udp6", ProtocolUDP, true},
	} {
		f, err := os.Open(c.path(src.file))
		if src.optional && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return PortsReport{Error: "cannot read " + src.file + ": " + unwrapPath(err)}
		}
		found, err := ParseListeningSockets(f, src.protocol)
		_ = f.Close()
		if err != nil {
			return PortsReport{Error: "cannot read " + src.file + ": " + unwrapPath(err)}
		}
		for _, p := range found {
			if p.Protocol == ProtocolUDP && p.Port >= low && p.Port <= high {
				continue
			}
			ports = append(ports, p)
		}
	}

	slices.SortFunc(ports, comparePorts)
	ports = slices.Compact(ports) // SO_REUSEPORT: several sockets, one port
	r := PortsReport{Ports: ports}
	if len(ports) > MaxListeningPorts {
		r.Ports, r.Truncated = ports[:MaxListeningPorts], true
	}
	return r
}

// unwrapPath drops the path from a file error: the message names it already.
func unwrapPath(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func comparePorts(a, b ListeningPort) int {
	return cmp.Or(
		cmp.Compare(a.Protocol, b.Protocol),
		cmp.Compare(a.Port, b.Port),
		a.Address.Compare(b.Address),
	)
}

// ParsePortRange parses net.ipv4.ip_local_port_range: "32768\t60999".
func ParsePortRange(s string) (low, high uint16, ok bool) {
	f := strings.Fields(s)
	if len(f) != 2 {
		return 0, 0, false
	}
	l, err1 := strconv.ParseUint(f[0], 10, 16)
	h, err2 := strconv.ParseUint(f[1], 10, 16)
	if err1 != nil || err2 != nil || l > h {
		return 0, 0, false
	}
	return uint16(l), uint16(h), true
}

// ParseListeningSockets parses one of /proc/net/{tcp,tcp6,udp,udp6}. For TCP
// it returns the sockets in the listening state, for UDP those without a
// remote address. Lines that do not parse are skipped; a file without the
// header line is an error.
func ParseListeningSockets(r io.Reader, protocol string) ([]ListeningPort, error) {
	sc := bufio.NewScanner(r)
	if !sc.Scan() || !strings.Contains(sc.Text(), "local_address") {
		if err := sc.Err(); err != nil {
			return nil, err
		}
		return nil, errors.New("unexpected format")
	}
	var out []ListeningPort
	for sc.Scan() {
		// "sl local_address rem_address st …"
		f := strings.Fields(sc.Text())
		if len(f) < 4 || (protocol == ProtocolTCP && f[3] != tcpListen) {
			continue
		}
		if protocol == ProtocolUDP {
			remote, port, ok := parseSocketAddress(f[2])
			if !ok || port != 0 || !remote.IsUnspecified() {
				continue
			}
		}
		addr, port, ok := parseSocketAddress(f[1])
		if !ok || port == 0 {
			continue
		}
		out = append(out, ListeningPort{Protocol: protocol, Address: addr, Port: port})
	}
	return out, sc.Err()
}

// parseSocketAddress parses "0100007F:0016". The kernel prints an address as
// one (IPv4) or four (IPv6) 32-bit words in the byte order of the host, which
// is little-endian on every architecture the agent ships for. The port is a
// plain hexadecimal number.
func parseSocketAddress(s string) (netip.Addr, uint16, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok || (len(a) != 8 && len(a) != 32) {
		return netip.Addr{}, 0, false
	}
	b, err := hex.DecodeString(a)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(b); i += 4 {
		slices.Reverse(b[i : i+4])
	}
	addr, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.Addr{}, 0, false
	}
	return addr.Unmap(), uint16(port), true
}
