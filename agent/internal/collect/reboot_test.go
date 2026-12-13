package collect

import (
	"context"
	"reflect"
	"testing"
)

func TestKernelReboot(t *testing.T) {
	for _, c := range []struct {
		name      string
		running   string
		installed []string
		required  bool
		ok        bool
	}{
		{"debian newer abi", "6.1.0-18-amd64", []string{"6.1.0-18-amd64", "6.1.0-21-amd64"}, true, true},
		{"debian current", "6.1.0-21-amd64", []string{"6.1.0-18-amd64", "6.1.0-21-amd64"}, false, true},
		{"ubuntu numeric not text", "5.15.0-97-generic", []string{"5.15.0-97-generic", "5.15.0-101-generic"}, true, true},
		{"rhel", "5.14.0-362.8.1.el9_3.x86_64", []string{"5.14.0-362.8.1.el9_3.x86_64", "5.14.0-362.24.1.el9_3.x86_64"}, true, true},
		{"alpine lts", "6.6.31-0-lts", []string{"6.6.31-0-lts"}, false, true},
		{"other flavour ignored", "6.8.0-45-generic", []string{"6.8.0-45-generic", "6.8.0-50-lowlatency"}, false, true},
		{"cloud flavour", "6.1.0-18-cloud-amd64", []string{"6.1.0-18-cloud-amd64", "6.1.0-21-amd64"}, false, true},
		{"container: host kernel", "6.8.12-4-pve", []string{"6.1.0-21-amd64"}, false, false},
		{"no modules", "6.1.0-18-amd64", nil, false, false},
		{"no running kernel", "", []string{"6.1.0-18-amd64"}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			required, reason, ok := KernelReboot(c.running, c.installed)
			if required != c.required || ok != c.ok {
				t.Fatalf("got required=%v ok=%v (%q), want %v %v", required, ok, reason, c.required, c.ok)
			}
			if required && reason == "" {
				t.Error("no reason given")
			}
		})
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"5.15.0-101", "5.15.0-97", 1},
		{"6.1.0-18", "6.1.0-18", 0},
		{"6.1", "6.1.0", -1},
		{"5.14.0-362.24.1", "5.14.0-362.8.1", 1},
		{"1.010", "1.9", 1},
	} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestRebootFromDebianMarker(t *testing.T) {
	root := fakeRoot(t, map[string]string{
		"/run/reboot-required":      "*** System restart required ***\n",
		"/run/reboot-required.pkgs": "linux-image-6.1.0-21-amd64\nlibc6\nlibc6\n",
	})
	r := testCollector(root).Reboot(context.Background())
	if !isTrue(r.Required) || !reflect.DeepEqual(r.Reasons, []string{"linux-image-6.1.0-21-amd64", "libc6"}) {
		t.Fatalf("%+v", r)
	}
}

func TestRebootFromKernelOnly(t *testing.T) {
	root := fakeRoot(t, map[string]string{
		"/proc/sys/kernel/osrelease":              "6.1.0-18-amd64\n",
		"/lib/modules/6.1.0-18-amd64/modules.dep": "",
	})
	if r := testCollector(root).Reboot(context.Background()); !isFalse(r.Required) || len(r.Reasons) != 0 {
		t.Fatalf("up to date: %+v", r)
	}

	root = fakeRoot(t, map[string]string{
		"/proc/sys/kernel/osrelease":              "6.1.0-18-amd64\n",
		"/lib/modules/6.1.0-18-amd64/modules.dep": "",
		"/lib/modules/6.1.0-21-amd64/modules.dep": "",
	})
	if r := testCollector(root).Reboot(context.Background()); !isTrue(r.Required) || len(r.Reasons) != 1 {
		t.Fatalf("newer kernel: %+v", r)
	}
}

func TestRebootFromNeedsRestarting(t *testing.T) {
	c := testCollector(t.TempDir())
	c.LookPath = func(name string) bool { return name == "needs-restarting" }
	c.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "needs-restarting" || !reflect.DeepEqual(args, []string{"-r"}) {
			t.Fatalf("ran %s %v", name, args)
		}
		out := "Core libraries or services have been updated since boot-up:\n  * glibc\n  * kernel\n\n" +
			"Reboot is required to fully utilize these updates.\nMore information: https://access.redhat.com/solutions/27943\n"
		return []byte(out), &ExitError{Name: name, Code: 1}
	}
	if r := c.Reboot(context.Background()); !isTrue(r.Required) || !reflect.DeepEqual(r.Reasons, []string{"glibc", "kernel"}) {
		t.Fatalf("%+v", r)
	}

	c.Run = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("No core libraries or services have been updated since boot-up.\n"), nil
	}
	if r := c.Reboot(context.Background()); !isFalse(r.Required) {
		t.Fatalf("not required: %+v", r)
	}
}

func TestRebootUnknownWithoutSources(t *testing.T) {
	// A container: no marker, no needs-restarting, no /lib/modules.
	root := fakeRoot(t, map[string]string{"/proc/sys/kernel/osrelease": "6.8.12-4-pve\n"})
	if r := testCollector(root).Reboot(context.Background()); r.Required != nil {
		t.Fatalf("want unknown, got %+v", r)
	}
}
