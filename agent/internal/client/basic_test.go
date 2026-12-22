package client

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/join-way/daemon/protocol"
)

// fill sets every field reachable from v, so that a field added to the protocol
// is filled here without this test being changed.
func fill(v reflect.Value) {
	if v.Type() == reflect.TypeOf(time.Time{}) {
		v.Set(reflect.ValueOf(time.Unix(1, 0).UTC()))
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			fill(v.Field(i))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Float64:
		v.SetFloat(1)
	}
}

func jsonPaths(prefix string, v any, out *[]string) {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			jsonPaths(prefix+"."+k, child, out)
		}
	case []any:
		for _, child := range v {
			jsonPaths(prefix+"[]", child, out)
		}
	default:
		*out = append(*out, prefix)
	}
}

// What a v0.3.0 server accepts. If this test fails after a protocol change, the
// new field has got into the basic form, where an older server refuses it.
func TestBasicHeartbeatHasOnlyTheOldFields(t *testing.T) {
	var full protocol.HeartbeatRequest
	fill(reflect.ValueOf(&full).Elem())
	full.Capabilities = &protocol.Capabilities{
		"auth_logs": "none", "packages": "dpkg", "port_owners": false, "helper": false,
		"listening_ports": true, "added_later": true,
	}

	b, err := json.Marshal(BasicHeartbeat(full))
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	var got []string
	jsonPaths("", decoded, &got)
	slices.Sort(got)

	want := []string{
		".capabilities.auth_logs", ".capabilities.helper", ".capabilities.packages", ".capabilities.port_owners",
		".host.agent_version", ".host.arch", ".host.hostname", ".host.kernel", ".host.os",
		".metrics.cpu_count", ".metrics.disk_free_bytes", ".metrics.disk_total_bytes", ".metrics.load1",
		".metrics.mem_available_bytes", ".metrics.mem_total_bytes", ".metrics.uptime_seconds",
		".packages[].arch", ".packages[].name", ".packages[].version",
		".updates.error", ".updates.manager", ".updates.metadata_refreshed_at",
		".updates.reboot_reasons[]", ".updates.reboot_required",
		".updates.updates[].arch", ".updates.updates[].candidate_version", ".updates.updates[].current_version",
		".updates.updates[].name", ".updates.updates[].origin", ".updates.updates[].security",
	}
	if !slices.Equal(got, want) {
		t.Errorf("fields = %q\nwant     %q", got, want)
	}
}

// Absent parts stay absent, and an empty inventory stays an empty list.
func TestBasicHeartbeatKeepsWhatIsAbsent(t *testing.T) {
	out := BasicHeartbeat(protocol.HeartbeatRequest{})
	if out.Packages != nil || out.Updates != nil || out.Capabilities != nil {
		t.Errorf("heartbeat = %+v", out)
	}
	out = BasicHeartbeat(protocol.HeartbeatRequest{Packages: &[]protocol.Package{}})
	if out.Packages == nil || *out.Packages == nil {
		t.Error("an empty inventory must be sent as an empty list")
	}
}
