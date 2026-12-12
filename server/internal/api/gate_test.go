package api

import (
	"sort"
	"strings"
	"testing"
)

// The gate makes every operation without `security` public. This pins the
// public set, so adding an operation and forgetting its security fails here.
func TestOnlyRegisterAndHealthzArePublic(t *testing.T) {
	doc, err := LoadSpec(Spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Security) != 0 {
		t.Fatal("top-level security is not supported by the gate; set it per operation")
	}
	var public []string
	schemes := map[string]string{}
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			scheme, err := requiredScheme(op)
			if err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			if scheme == "" {
				public = append(public, op.OperationID)
			}
			schemes[op.OperationID] = scheme
		}
	}
	sort.Strings(public)
	if strings.Join(public, ",") != "healthz,registerAgent" {
		t.Fatalf("public operations: %v", public)
	}
	for _, op := range []string{"heartbeat", "getTasks"} {
		if schemes[op] != schemeAgent {
			t.Errorf("%s must require the agent token, has %q", op, schemes[op])
		}
	}
	for _, op := range []string{"listAgents", "deleteAgent", "listChecks", "createCheck", "deleteCheck", "listAlerts"} {
		if schemes[op] != schemeAdmin {
			t.Errorf("%s must require the admin token, has %q", op, schemes[op])
		}
	}
}

func TestEmbeddedSpecMatchesContract(t *testing.T) {
	// go generate copies api/openapi.yaml here; CI fails when it is stale.
	if !strings.Contains(string(Spec), "operationId: heartbeat") {
		t.Fatal("embedded spec looks wrong")
	}
}
