package activestate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTopologyAPI(t *testing.T) {
	store := New()

	connections := []Connection{
		testConnection("server-01", "conn-001", "ESTABLISHED"),
		testConnection("server-01", "conn-002", "ESTABLISHED"),
	}

	if err := store.Reconcile("server-01", connections); err != nil {
		t.Fatal(err)
	}

	handler, err := NewHTTPHandler(store, "test-secret")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/topology?hostname=server-01",
		nil,
	)
	req.Header.Set("Authorization", "Bearer test-secret")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", rec.Code)
	}

	var graph Topology

	if err := json.Unmarshal(rec.Body.Bytes(), &graph); err != nil {
		t.Fatal(err)
	}

	if len(graph.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(graph.Nodes))
	}

	if len(graph.Edges) != 2 {
		t.Fatalf("expected 2 edges, got %d", len(graph.Edges))
	}

	// Stale connections must disappear from the topology.
	store.mu.Lock()
	store.lastSync["server-01"] = time.Now().Add(-2 * time.Minute)
	store.mu.Unlock()

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if err := json.Unmarshal(rec.Body.Bytes(), &graph); err != nil {
		t.Fatal(err)
	}

	if len(graph.Nodes) != 0 || len(graph.Edges) != 0 {
		t.Fatal("stale connections remain in topology")
	}
}
