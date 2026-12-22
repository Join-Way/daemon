package collect

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func portStrings(ports []ListeningPort) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = fmt.Sprintf("%s %s %d", p.Protocol, p.Address, p.Port)
	}
	return out
}

func parseSample(t *testing.T, name, protocol string) []string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ports, err := ParseListeningSockets(f, protocol)
	if err != nil {
		t.Fatal(err)
	}
	return portStrings(ports)
}

// The samples were taken on Linux amd64.
func TestParseListeningSockets(t *testing.T) {
	for _, c := range []struct {
		file, protocol string
		want           []string
	}{
		// The established connections on port 22 are not listeners.
		{"proc-net-tcp", ProtocolTCP, []string{"tcp 0.0.0.0 45123", "tcp 0.0.0.0 22", "tcp 127.0.0.1 5432"}},
		// A v4-mapped address is the IPv4 one.
		{"proc-net-tcp6", ProtocolTCP, []string{"tcp 127.0.0.1 8125", "tcp :: 80", "tcp ::1 6379"}},
		// The connected socket on port 500 is a client.
		{"proc-net-udp", ProtocolUDP, []string{"udp 0.0.0.0 40001", "udp 0.0.0.0 123"}},
		{"proc-net-udp6", ProtocolUDP, []string{"udp :: 546"}},
	} {
		if got := parseSample(t, c.file, c.protocol); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.file, got, c.want)
		}
	}
}

func TestParseSocketAddressByteOrder(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:0016": "127.0.0.1:22",
		"0A01A8C0:01BB": "192.168.1.10:443",
		// 2001:db8::1:2, four little-endian words.
		"B80D0120000000000000000002000100:1F90": "[2001:db8::1:2]:8080",
		"000080FE00000000FFEEDDCCBBAA9988:0050": "[fe80::ccdd:eeff:8899:aabb]:80",
	} {
		addr, port, ok := parseSocketAddress(in)
		if got := netip.AddrPortFrom(addr, port).String(); !ok || got != want {
			t.Errorf("%s = %s (%v), want %s", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "0100007F", "0100007F:", "0100007F:10000", "010000:0016", "zz00007F:0016", "0100007F0100007F:0016"} {
		if _, _, ok := parseSocketAddress(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestMalformedSocketLinesAreSkipped(t *testing.T) {
	in := "  sl  local_address rem_address   st\n" +
		"garbage\n" +
		"   0: 00000000 00000000:0000 0A\n" +
		"   1: 00000000:0000 00000000:0000 0A\n" + // port 0
		"   2: 00000000:0050 00000000:0000 0A rest\n" +
		"   3: 00000000:0051\n"
	ports, err := ParseListeningSockets(strings.NewReader(in), ProtocolTCP)
	if err != nil || !slices.Equal(portStrings(ports), []string{"tcp 0.0.0.0 80"}) {
		t.Errorf("%v %v", ports, err)
	}
}

func TestFileWithoutHeaderIsAnError(t *testing.T) {
	for _, in := range []string{"", "Permission denied\n"} {
		if _, err := ParseListeningSockets(strings.NewReader(in), ProtocolTCP); err == nil {
			t.Errorf("%q: no error", in)
		}
	}
}

func TestParsePortRange(t *testing.T) {
	if l, h, ok := ParsePortRange("32768\t60999\n"); !ok || l != 32768 || h != 60999 {
		t.Errorf("%d %d %v", l, h, ok)
	}
	for _, bad := range []string{"", "1", "2 1", "a b", "1 70000"} {
		if _, _, ok := ParsePortRange(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// procRoot builds a fake /proc with the given files.
func procRoot(t *testing.T, files map[string]string) *Collector {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, "proc", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &Collector{Root: root}
}

const header = "  sl  local_address rem_address   st\n"

func line(local, remote, state string) string {
	return "   0: " + local + " " + remote + " " + state + " 00000000:00000000\n"
}

func TestListeningPorts(t *testing.T) {
	const none = "00000000:0000"
	c := procRoot(t, map[string]string{
		// TCP port 45000 is inside the local port range and stays.
		"net/tcp": header + line("00000000:AFC8", none, "0A") +
			line("00000000:0016", none, "0A") + line("00000000:0016", none, "0A"), // SO_REUSEPORT
		// UDP 45000 is left out, 123 and 61000 are outside the range.
		"net/udp": header + line("00000000:AFC8", none, "07") + line("00000000:007B", none, "07") +
			line("00000000:EE48", none, "07"),
		"sys/net/ipv4/ip_local_port_range": "32768\t60999\n",
	})
	got := c.ListeningPorts() // no tcp6 or udp6: IPv6 is off
	want := []string{"tcp 0.0.0.0 22", "tcp 0.0.0.0 45000", "udp 0.0.0.0 123", "udp 0.0.0.0 61000"}
	if got.Error != "" || got.Truncated || !slices.Equal(portStrings(got.Ports), want) {
		t.Errorf("%+v", got)
	}

	narrow := procRoot(t, map[string]string{
		"net/tcp":                          header,
		"net/udp":                          header + line("00000000:AFC8", none, "07"),
		"sys/net/ipv4/ip_local_port_range": "50000 60000",
	})
	if got := narrow.ListeningPorts(); !slices.Equal(portStrings(got.Ports), []string{"udp 0.0.0.0 45000"}) {
		t.Errorf("own port range: %+v", got)
	}
}

func TestUnreadablePortsAreAnError(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"nothing there":    {},
		"no udp table":     {"net/tcp": header},
		"unreadable table": {"net/tcp": header, "net/udp": header, "net/tcp6": "not a socket table\n"},
	} {
		got := procRoot(t, files).ListeningPorts()
		if got.Error == "" || len(got.Ports) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestListeningPortsAreCapped(t *testing.T) {
	var b strings.Builder
	b.WriteString(header)
	for port := 1; port <= MaxListeningPorts+5; port++ {
		b.WriteString(line(fmt.Sprintf("00000000:%04X", port), "00000000:0000", "0A"))
	}
	got := procRoot(t, map[string]string{"net/tcp": b.String(), "net/udp": header}).ListeningPorts()
	if !got.Truncated || len(got.Ports) != MaxListeningPorts || got.Ports[0].Port != 1 {
		t.Errorf("%d ports, truncated %v", len(got.Ports), got.Truncated)
	}
}
