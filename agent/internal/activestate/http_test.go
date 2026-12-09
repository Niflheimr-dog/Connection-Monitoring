package activestate

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPAPI(t *testing.T) {
	store := New()

	handler, err := NewHTTPHandler(store, "test-secret")
	if err != nil {
		t.Fatal(err)
	}

	request := func(method, path string, payload any, authorized bool) *httptest.ResponseRecorder {
		var body []byte

		if payload != nil {
			body, _ = json.Marshal(payload)
		}

		req := httptest.NewRequest(
			method,
			path,
			bytes.NewReader(body),
		)

		if authorized {
			req.Header.Set("Authorization", "Bearer test-secret")
		}

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		return rec
	}

	t.Run("Health", func(t *testing.T) {
		rec := request("GET", "/healthz", nil, false)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})

	t.Run("Unauthorized", func(t *testing.T) {
		rec := request("GET", "/api/v1/connections", nil, false)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	connection := Connection{
		ID:         "test-connection-001",
		Hostname:   "collector",
		PID:        1234,
		Process:    "postgres",
		SourceIP:   "10.0.0.1",
		SourcePort: 5432,
		DestIP:     "10.0.0.2",
		DestPort:   50000,
		State:      "ESTABLISHED",
	}

	t.Run("CreateConnection", func(t *testing.T) {
		rec := request(
			"POST",
			"/api/v1/events",
			eventRequest{
				EventType:  "TCP_SNAPSHOT_OPEN",
				Connection: connection,
			},
			true,
		)

		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
		}

		if store.Count() != 1 {
			t.Fatalf("expected 1 connection, got %d", store.Count())
		}
	})

	t.Run("ListConnections", func(t *testing.T) {
		// A connection becomes live only after full reconciliation.
		if err := store.Reconcile(
			connection.Hostname,
			[]Connection{connection},
		); err != nil {
			t.Fatal(err)
		}

		rec := request("GET", "/api/v1/connections", nil, true)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}

		var result struct {
			Count       int          `json:"count"`
			Connections []Connection `json:"connections"`
		}

		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}

		if result.Count != 1 || len(result.Connections) != 1 {
			t.Fatalf("unexpected connections: %+v", result)
		}

		if result.Connections[0].ID != connection.ID {
			t.Fatal("connection ID mismatch")
		}
	})

	t.Run("StateChange", func(t *testing.T) {
		updated := connection
		updated.State = "CLOSE_WAIT"

		rec := request(
			"POST",
			"/api/v1/events",
			eventRequest{
				EventType:  "TCP_SNAPSHOT_STATE_CHANGE",
				Connection: updated,
			},
			true,
		)

		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d", rec.Code)
		}

		list := store.List()

		if len(list) != 1 || list[0].State != "CLOSE_WAIT" {
			t.Fatal("state not updated")
		}
	})

	t.Run("Reconcile", func(t *testing.T) {
		rec := request(
			"POST",
			"/api/v1/reconcile",
			reconcileRequest{
				Hostname:    "collector",
				Connections: []Connection{},
			},
			true,
		)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected 204, got %d", rec.Code)
		}

		if store.Count() != 0 {
			t.Fatal("reconcile did not remove stale connection")
		}
	})

	t.Run("InvalidRequest", func(t *testing.T) {
		rec := request(
			"POST",
			"/api/v1/events",
			eventRequest{
				EventType:  "INVALID",
				Connection: connection,
			},
			true,
		)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})
}

func TestHTTPHandlerValidation(t *testing.T) {
	if _, err := NewHTTPHandler(New(), ""); err == nil {
		t.Fatal("empty API token was accepted")
	}

	if _, err := NewHTTPHandler(nil, "secret"); err == nil {
		t.Fatal("nil store was accepted")
	}
}

func TestHTTPStaleConnections(t *testing.T) {
	store := New()

	c := testConnection(
		"server-01",
		"conn-001",
		"ESTABLISHED",
	)

	if err := store.Reconcile("server-01", []Connection{c}); err != nil {
		t.Fatal(err)
	}

	handler, err := NewHTTPHandler(store, "test-secret")
	if err != nil {
		t.Fatal(err)
	}

	getCount := func() int {
		req := httptest.NewRequest(
			"GET",
			"/api/v1/connections",
			nil,
		)
		req.Header.Set("Authorization", "Bearer test-secret")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("unexpected HTTP status: %d", rec.Code)
		}

		var result struct {
			Count int `json:"count"`
		}

		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}

		return result.Count
	}

	// Fresh snapshot: connection must be visible.
	if count := getCount(); count != 1 {
		t.Fatalf("fresh connections: expected 1, got %d", count)
	}

	// Simulate a host that stopped synchronizing.
	store.mu.Lock()
	store.lastSync["server-01"] = time.Now().Add(-2 * time.Minute)
	store.mu.Unlock()

	// Stale snapshot: connection must disappear from Live API.
	if count := getCount(); count != 0 {
		t.Fatalf("stale connections: expected 0, got %d", count)
	}

	// Host must remain visible as stale.
	statuses := store.HostStatuses(90 * time.Second)

	if len(statuses) != 1 || !statuses[0].Stale {
		t.Fatal("host must be marked stale")
	}
}

func TestConnectionsHostFilter(t *testing.T) {
	store := New()

	handler, err := NewHTTPHandler(store, "test-secret")
	if err != nil {
		t.Fatal(err)
	}

	first := Connection{ID: "c1", Hostname: "alpha", State: "ESTABLISHED"}
	second := Connection{ID: "c2", Hostname: "beta", State: "ESTABLISHED"}

	if err := store.Reconcile("alpha", []Connection{first}); err != nil {
		t.Fatal(err)
	}

	if err := store.Reconcile("beta", []Connection{second}); err != nil {
		t.Fatal(err)
	}

	list := func(query string) int {
		req := httptest.NewRequest("GET", "/api/v1/connections"+query, nil)
		req.Header.Set("Authorization", "Bearer test-secret")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}

		var result struct {
			Count int `json:"count"`
		}

		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}

		return result.Count
	}

	if got := list("?host=alpha"); got != 1 {
		t.Fatalf("alpha: expected 1 connection, got %d", got)
	}

	if got := list("?host=beta"); got != 1 {
		t.Fatalf("beta: expected 1 connection, got %d", got)
	}

	if got := list("?host=nobody"); got != 0 {
		t.Fatalf("nobody: expected 0 connections, got %d", got)
	}

	if got := list("?host=All"); got != 2 {
		t.Fatalf("All: expected 2 connections, got %d", got)
	}

	if got := list(""); got != 2 {
		t.Fatalf("no filter: expected 2 connections, got %d", got)
	}
}

func TestGzipResponse(t *testing.T) {
	store := New()

	handler, err := NewHTTPHandler(store, "test-secret")
	if err != nil {
		t.Fatal(err)
	}

	if err := store.Reconcile("alpha", []Connection{{ID: "c1", Hostname: "alpha", State: "ESTABLISHED"}}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/api/v1/connections", nil)
	req.Header.Set("Authorization", "Bearer test-secret")
	req.Header.Set("Accept-Encoding", "gzip")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding gzip, got %q", rec.Header().Get("Content-Encoding"))
	}

	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	var result struct {
		Count int `json:"count"`
	}

	if err := json.NewDecoder(zr).Decode(&result); err != nil {
		t.Fatal(err)
	}

	if result.Count != 1 {
		t.Fatalf("expected 1 connection in gzipped body, got %d", result.Count)
	}

	// Клиент без gzip получает несжатый ответ как раньше.
	plain := httptest.NewRequest("GET", "/api/v1/connections", nil)
	plain.Header.Set("Authorization", "Bearer test-secret")

	plainRec := httptest.NewRecorder()
	handler.ServeHTTP(plainRec, plain)

	if plainRec.Header().Get("Content-Encoding") != "" {
		t.Fatal("plain client must not receive Content-Encoding")
	}

	var plainResult struct {
		Count int `json:"count"`
	}

	if err := json.Unmarshal(plainRec.Body.Bytes(), &plainResult); err != nil {
		t.Fatal(err)
	}

	if plainResult.Count != 1 {
		t.Fatalf("expected 1 connection in plain body, got %d", plainResult.Count)
	}
}
