package activesync

import (
	"encoding/json"
	"strings"
	"testing"

	"net-monitor-agent/internal/hostinventory"
)

func TestReconcileInventoryJSONSemantics(t *testing.T) {
	oldAgent, err := json.Marshal(reconcileRequest{Hostname: "h"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(oldAgent), "containers") {
		t.Fatalf("nil inventory must be omitted: %s", oldAgent)
	}

	empty := []hostinventory.Container{}
	current, err := json.Marshal(reconcileRequest{Hostname: "h", Containers: &empty})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(current), `"containers":[]`) {
		t.Fatalf("authoritative empty inventory must be sent: %s", current)
	}
}
