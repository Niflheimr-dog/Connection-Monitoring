package activestate

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"net-monitor-agent/internal/hostinventory"
)

func step206Containers(host, ip, name string) []hostinventory.Container {
	return []hostinventory.Container{{Name: name, IP: ip, Network: "monitoring", ContainerID: "abc"}}
}
func step206Conn(host, id, ip string) Connection {
	return Connection{ID: id, Hostname: host, Process: "docker-proxy", DestIP: ip, State: "ESTABLISHED", SourceIP: "10.0.0.1"}
}
func step206FindPeer(t *testing.T, topology Topology, title string) (string, bool) {
	t.Helper()
	for _, n := range topology.Nodes {
		if n.Title == title && strings.HasPrefix(n.ID, "peer") {
			return n.ID, true
		}
	}
	return "", false
}
func TestInventoryTopologyLabelAndClickIP(t *testing.T) {
	s := New()
	docker := step206Containers("collector", "172.18.0.4", "net-grafana")
	if err := s.ReconcileWithInventory("collector", []Connection{step206Conn("collector", "1", "172.18.0.4")}, &docker); err != nil {
		t.Fatal(err)
	}
	graph := s.BuildTopology("collector", 90*time.Second)
	id, ok := step206FindPeer(t, graph, "net-grafana (172.18.0.4)")
	if !ok {
		t.Fatalf("docker peer missing: %+v", graph.Nodes)
	}
	found := false
	for _, edge := range graph.Edges {
		if edge.Target == id {
			found = true
			if edge.DetailPeerIP != "172.18.0.4" || edge.DetailHost != "collector" || edge.DetailProcess != "docker-proxy" {
				t.Fatalf("click filters must stay raw: %+v", edge)
			}
		}
	}
	if !found {
		t.Fatal("docker connection edge missing")
	}
}
func TestInventoryScopesIdenticalIPsByHost(t *testing.T) {
	s := New()
	a := step206Containers("a", "172.18.0.4", "grafana-a")
	b := step206Containers("b", "172.18.0.4", "grafana-b")
	if err := s.ReconcileWithInventory("a", []Connection{step206Conn("a", "a1", "172.18.0.4")}, &a); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileWithInventory("b", []Connection{step206Conn("b", "b1", "172.18.0.4")}, &b); err != nil {
		t.Fatal(err)
	}
	graph := s.BuildTopology("", time.Minute)
	ida, oka := step206FindPeer(t, graph, "grafana-a (172.18.0.4)")
	idb, okb := step206FindPeer(t, graph, "grafana-b (172.18.0.4)")
	if !oka || !okb || ida == idb {
		t.Fatalf("Docker peer nodes conflated: %+v", graph.Nodes)
	}
}
func TestInventoryAbsentEmptyAndInvalidAreSafe(t *testing.T) {
	s := New()
	docker := step206Containers("a", "172.18.0.4", "net-grafana")
	conns := []Connection{step206Conn("a", "a1", "172.18.0.4")}
	if err := s.ReconcileWithInventory("a", conns, &docker); err != nil {
		t.Fatal(err)
	}
	if err := s.Reconcile("a", conns); err != nil {
		t.Fatal(err)
	}
	if _, ok := step206FindPeer(t, s.BuildTopology("a", time.Minute), "net-grafana (172.18.0.4)"); !ok {
		t.Fatal("omitted inventory should be preserved")
	}
	bad := step206Containers("a", "invalid-ip", "evil")
	if err := s.ReconcileWithInventory("a", conns, &bad); err == nil {
		t.Fatal("invalid inventory should be rejected")
	}
	if _, ok := step206FindPeer(t, s.BuildTopology("a", time.Minute), "net-grafana (172.18.0.4)"); !ok {
		t.Fatal("invalid inventory overwrote valid inventory")
	}
	empty := []hostinventory.Container{}
	if err := s.ReconcileWithInventory("a", conns, &empty); err != nil {
		t.Fatal(err)
	}
	if _, ok := step206FindPeer(t, s.BuildTopology("a", time.Minute), "172.18.0.4"); !ok {
		t.Fatal("empty inventory must clear label")
	}
}
func TestInventoryAmbiguousAndStale(t *testing.T) {
	s := New()
	docker := append(step206Containers("a", "172.18.0.4", "net-grafana"), step206Containers("a", "172.18.0.4", "other-container")...)
	conns := []Connection{step206Conn("a", "a1", "172.18.0.4")}
	if err := s.ReconcileWithInventory("a", conns, &docker); err != nil {
		t.Fatal(err)
	}
	if _, ok := step206FindPeer(t, s.BuildTopology("a", time.Minute), "172.18.0.4"); !ok {
		t.Fatal("ambiguous Docker IP was mislabeled")
	}
	docker = step206Containers("a", "172.18.0.4", "net-grafana")
	if err := s.ReconcileWithInventory("a", conns, &docker); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.lastInventory["a"] = time.Now().Add(-2 * time.Minute)
	s.mu.Unlock()
	if _, ok := step206FindPeer(t, s.BuildTopology("a", time.Minute), "172.18.0.4"); !ok {
		t.Fatal("stale inventory was used")
	}
}
func TestHTTPReconcileContainers(t *testing.T) {
	s := New()
	handler, err := NewHTTPHandler(s, "secret")
	if err != nil {
		t.Fatal(err)
	}
	docker := step206Containers("a", "172.18.0.4", "net-grafana")
	reqBody, err := json.Marshal(map[string]any{"hostname": "a", "connections": []Connection{step206Conn("a", "a1", "172.18.0.4")}, "containers": docker})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/reconcile", bytes.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/topology?hostname=a", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET HTTP %d", rec.Code)
	}
	var graph Topology
	if err := json.Unmarshal(rec.Body.Bytes(), &graph); err != nil {
		t.Fatal(err)
	}
	if _, ok := step206FindPeer(t, graph, "net-grafana (172.18.0.4)"); !ok {
		t.Fatalf("API did not label docker peer: %+v", graph)
	}
}
