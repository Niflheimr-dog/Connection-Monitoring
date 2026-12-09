package activestate

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIdentityReconcileCompatibility(t *testing.T) {
	h, err := NewHTTPHandler(New(), "test")
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		extra string
		known bool
	}{
		{``, false},
		{`,"process_uid":0,"process_user":"root","process_euid":0,"process_euser":"root","login_uid":1008,"login_user":"example","socket_uid":0,"audit_session_id":163`, true},
		{``, false},
	} {
		w := request("POST", "/api/v1/reconcile", `{"hostname":"h","connections":[{"connection_id":"c","hostname":"h","state":"ESTABLISHED"`+tc.extra+`}]}`)
		if w.Code != 204 {
			t.Fatalf("reconcile: %d %s", w.Code, w.Body.String())
		}
		w = request("GET", "/api/v1/connections", "")
		var out struct {
			Connections []Connection `json:"connections"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Connections) != 1 {
			t.Fatalf("response: %s (%v)", w.Body.String(), err)
		}
		c := out.Connections[0]
		if tc.known {
			if c.ProcessUID == nil || *c.ProcessUID != 0 || c.LoginUID == nil || *c.LoginUID != 1008 || c.LoginUser != "example" || c.SocketUID == nil || *c.SocketUID != 0 || c.ProcessEUID == nil || *c.ProcessEUID != 0 || c.AuditSessionID == nil || *c.AuditSessionID != 163 {
				t.Fatalf("identity lost: %+v", c)
			}
		} else if c.ProcessUID != nil || c.LoginUID != nil || c.SocketUID != nil || c.LoginUser != "" {
			t.Fatalf("unknown identity not cleared: %+v", c)
		}
	}
}
