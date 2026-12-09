package exporter

import (
	"net-monitor-agent/internal/identity"
	"testing"
)

func TestIdentityAttributes(t *testing.T) {
	e := New("http://unused")
	zero, login, unset := uint32(0), uint32(1008), ^uint32(0)
	attrs := e.identityAttributes(Event{Identity: identity.Metadata{UID: &zero, LoginUID: &login, EUID: &unset}, SocketUID: &zero, IdentitySource: "ebpf_connect"})
	ids := map[string]int64{}
	for _, a := range attrs {
		ids[a.Key] = a.Value.GetIntValue()
	}
	for key, want := range map[string]int64{"process.uid": 0, "login.uid": 1008, "socket.uid": 0} {
		if got, ok := ids[key]; !ok || got != want {
			t.Errorf("%s: got %d present=%t want %d", key, got, ok, want)
		}
	}
	for _, key := range []string{"process.euid", "process.euser", "audit.session.id"} {
		if _, ok := ids[key]; ok {
			t.Errorf("unexpected %s", key)
		}
	}
	if got := e.identityAttributes(Event{}); len(got) != 0 {
		t.Fatalf("unknown identity produced %d attributes", len(got))
	}
}
