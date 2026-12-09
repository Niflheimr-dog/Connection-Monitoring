package activestate

import (
	"testing"
	"time"
)

func testConnection(host, id, state string) Connection {
	return Connection{
		ID:         id,
		Hostname:   host,
		PID:        1234,
		Process:    "postgres",
		SourceIP:   "10.0.0.1",
		SourcePort: 5432,
		DestIP:     "10.0.0.2",
		DestPort:   50000,
		State:      state,
	}
}

func TestConnectionLifecycle(t *testing.T) {
	store := New()

	c := testConnection("server-01", "conn-001", "ESTABLISHED")

	if err := store.Apply("TCP_SNAPSHOT_INITIAL", c); err != nil {
		t.Fatal(err)
	}

	if store.Count() != 1 {
		t.Fatalf("expected 1 connection, got %d", store.Count())
	}

	c.State = "CLOSE_WAIT"

	if err := store.Apply("TCP_SNAPSHOT_STATE_CHANGE", c); err != nil {
		t.Fatal(err)
	}

	list := store.List()

	if len(list) != 1 || list[0].State != "CLOSE_WAIT" {
		t.Fatal("connection state not updated")
	}

	if err := store.Apply("TCP_SNAPSHOT_CLOSED", c); err != nil {
		t.Fatal(err)
	}

	if store.Count() != 0 {
		t.Fatal("closed connection was not removed")
	}
}

func TestInactiveStates(t *testing.T) {
	store := New()

	for _, state := range []string{"LISTEN", "TIME_WAIT", "CLOSE"} {
		c := testConnection("server-01", state, state)

		if err := store.Apply("TCP_SNAPSHOT_INITIAL", c); err != nil {
			t.Fatal(err)
		}
	}

	if store.Count() != 0 {
		t.Fatalf("inactive connections stored: %d", store.Count())
	}
}

func TestReconcile(t *testing.T) {
	store := New()

	a := testConnection("server-01", "conn-a", "ESTABLISHED")
	b := testConnection("server-01", "conn-b", "ESTABLISHED")
	other := testConnection("server-02", "conn-c", "ESTABLISHED")

	for _, c := range []Connection{a, b, other} {
		if err := store.Apply("TCP_SNAPSHOT_OPEN", c); err != nil {
			t.Fatal(err)
		}
	}

	if store.Count() != 3 {
		t.Fatalf("expected 3 connections, got %d", store.Count())
	}

	if err := store.Reconcile("server-01", []Connection{b}); err != nil {
		t.Fatal(err)
	}

	list := store.List()

	if len(list) != 2 {
		t.Fatalf("expected 2 connections, got %d", len(list))
	}

	found := map[string]bool{}

	for _, c := range list {
		found[c.ID] = true
	}

	if found["conn-a"] {
		t.Fatal("stale connection was not removed")
	}

	if !found["conn-b"] || !found["conn-c"] {
		t.Fatal("active connections missing after reconciliation")
	}
}

func TestValidation(t *testing.T) {
	store := New()

	if err := store.Apply(
		"INVALID_EVENT",
		testConnection("server-01", "conn-001", "ESTABLISHED"),
	); err == nil {
		t.Fatal("invalid event was accepted")
	}

	if err := store.Reconcile(
		"server-01",
		[]Connection{
			testConnection("server-02", "conn-001", "ESTABLISHED"),
		},
	); err == nil {
		t.Fatal("mismatched hostname was accepted")
	}
}

func TestHostFreshness(t *testing.T) {
	store := New()

	c := testConnection(
		"server-01",
		"conn-001",
		"ESTABLISHED",
	)

	if err := store.Apply("TCP_SNAPSHOT_OPEN", c); err != nil {
		t.Fatal(err)
	}

	statuses := store.HostStatuses(90 * time.Second)

	if len(statuses) != 1 || !statuses[0].Stale {
		t.Fatal("host without reconciliation must be stale")
	}

	if err := store.Reconcile("server-01", []Connection{c}); err != nil {
		t.Fatal(err)
	}

	statuses = store.HostStatuses(90 * time.Second)

	if len(statuses) != 1 || statuses[0].Stale {
		t.Fatal("freshly synchronized host must not be stale")
	}

	store.mu.Lock()
	store.lastSync["server-01"] = time.Now().Add(-2 * time.Minute)
	store.mu.Unlock()

	statuses = store.HostStatuses(90 * time.Second)

	if len(statuses) != 1 || !statuses[0].Stale {
		t.Fatal("host with old snapshot must be stale")
	}
}
