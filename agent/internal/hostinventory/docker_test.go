package hostinventory

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestDockerContainersMissingSocket(t *testing.T) {
	got, err := DockerContainers(context.Background(), filepath.Join(t.TempDir(), "missing.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty inventory, got %#v", got)
	}
}

func TestDockerContainersUnixSocket(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(socket)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/json" || r.URL.Query().Get("all") != "0" {
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
   {"Id":"abc123","Names":["/net-grafana"],"NetworkSettings":{"Networks":{"net-monitor_monitoring":{"IPAddress":"172.18.0.4"}}}},
   {"Id":"def456","Names":["/net-active-state"],"NetworkSettings":{"Networks":{"net-monitor_monitoring":{"IPAddress":"172.18.0.5","GlobalIPv6Address":"fd00::5"}}}}
  ]`))
	})}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	got, err := DockerContainers(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 mappings, got %d: %#v", len(got), got)
	}
	if got[0].IP != "172.18.0.4" || got[0].Name != "net-grafana" || got[0].Network != "net-monitor_monitoring" {
		t.Fatalf("unexpected grafana mapping: %#v", got[0])
	}
	if got[1].IP != "172.18.0.5" || got[1].Name != "net-active-state" {
		t.Fatalf("unexpected active-state mapping: %#v", got[1])
	}
	if got[2].IP != "fd00::5" {
		t.Fatalf("unexpected ipv6 mapping: %#v", got[2])
	}
}
