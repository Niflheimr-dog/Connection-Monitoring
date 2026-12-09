package activestate

import (
	"compress/gzip"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"net-monitor-agent/internal/hostinventory"
)

const maxRequestSize = 8 << 20

type eventRequest struct {
	EventType  string     `json:"event_type"`
	Connection Connection `json:"connection"`
}

type reconcileRequest struct {
	Hostname    string                     `json:"hostname"`
	Connections []Connection               `json:"connections"`
	Containers  *[]hostinventory.Container `json:"containers"`
}

func decodeRequest(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(target); err != nil {
		return err
	}

	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("expected a single JSON document")
	}

	return nil
}

func NewHTTPHandler(store *Store, token string) (http.Handler, error) {
	if store == nil {
		return nil, errors.New("active state store is required")
	}

	if token == "" {
		return nil, errors.New("API token must not be empty")
	}

	mux := http.NewServeMux()

	// Health check.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK\n"))
	})

	// List current active connections.
	// ?host=<name> filters server-side so single-host responses stay small;
	// empty or "All" (Grafana's default variable value) returns everything.
	mux.HandleFunc("GET /api/v1/connections", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")

		var connections []Connection

		if host != "" && host != "All" {
			connections = store.ListFreshHost(host, 90*time.Second)
		} else {
			connections = store.ListFresh(90 * time.Second)
		}

		if connections == nil {
			connections = []Connection{}
		}

		w.Header().Set("Content-Type", "application/json")

		json.NewEncoder(w).Encode(map[string]any{
			"count":       len(connections),
			"connections": connections,
		})
	})

	mux.HandleFunc("GET /api/v1/hosts", func(w http.ResponseWriter, r *http.Request) {
		statuses := store.HostStatuses(90 * time.Second)

		w.Header().Set("Content-Type", "application/json")

		json.NewEncoder(w).Encode(map[string]any{
			"hosts": statuses,
			"count": len(statuses),
		})
	})

	// Network topology generated from fresh TCP connections.
	mux.HandleFunc("GET /api/v1/topology", func(w http.ResponseWriter, r *http.Request) {
		hostname := r.URL.Query().Get("hostname")

		topology := store.BuildTopology(
			hostname,
			90*time.Second,
		)

		w.Header().Set("Content-Type", "application/json")

		if err := json.NewEncoder(w).Encode(topology); err != nil {
			return
		}
	})

	// Apply a connection lifecycle event.
	mux.HandleFunc("POST /api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		var request eventRequest

		if err := decodeRequest(w, r, &request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if err := store.Apply(request.EventType, request.Connection); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		w.WriteHeader(http.StatusAccepted)
	})

	// Replace one host's connections with a full snapshot.
	mux.HandleFunc("POST /api/v1/reconcile", func(w http.ResponseWriter, r *http.Request) {
		var request reconcileRequest

		if err := decodeRequest(w, r, &request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if err := store.ReconcileWithInventory(
			request.Hostname,
			request.Connections,
			request.Containers,
		); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		w.WriteHeader(http.StatusNoContent)
	})

	// Require a Bearer token for all API endpoints.
	authorized := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			mux.ServeHTTP(w, r)
			return
		}

		expected := []byte("Bearer " + token)
		provided := []byte(r.Header.Get("Authorization"))

		if subtle.ConstantTimeCompare(provided, expected) != 1 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		mux.ServeHTTP(w, r)
	})

	return withGzip(authorized), nil
}

// gzipWriter compresses the response body and keeps Content-Encoding
// consistent with whatever status the inner handler produces.
type gzipWriter struct {
	http.ResponseWriter
	gz    *gzip.Writer
	wrote bool
}

func (g *gzipWriter) WriteHeader(code int) {
	if !g.wrote {
		g.wrote = true
		g.Header().Set("Content-Encoding", "gzip")
		g.Header().Del("Content-Length")
	}

	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipWriter) Write(p []byte) (int, error) {
	if !g.wrote {
		g.WriteHeader(http.StatusOK)
	}

	return g.gz.Write(p)
}

// withGzip compresses GET responses for clients that advertise gzip support.
// The /connections payload shrinks ~20x, which keeps Grafana's infinity
// plugin from ballooning on large fleets.
func withGzip(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}

		gz := gzip.NewWriter(w)
		defer gz.Close()

		next.ServeHTTP(&gzipWriter{ResponseWriter: w, gz: gz}, r)
	})
}
