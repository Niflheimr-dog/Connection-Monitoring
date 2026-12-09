package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "42")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(n, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(path, n), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("stat", "42 (name ) with space) S "+strings.Repeat("0 ", 18)+"12345 0")
	write("status", "Name: test\nUid:\t0\t0\t0\t0\n")
	write("loginuid", "1008")
	write("sessionid", "42")
	m, err := readAt(root, 42)
	if err != nil {
		t.Fatal(err)
	}
	if m.UID == nil || *m.UID != 0 || m.EUID == nil || *m.EUID != 0 || m.LoginUID == nil || *m.LoginUID != 1008 || m.SessionID == nil || *m.SessionID != 42 || m.StartTime != 12345 {
		t.Fatalf("bad metadata: %+v", m)
	}
	write("loginuid", "4294967295")
	write("sessionid", "invalid")
	m, err = readAt(root, 42)
	if err != nil || m.LoginUID != nil || m.SessionID != nil {
		t.Fatalf("bad unset handling: %+v %v", m, err)
	}
	if err := os.Remove(filepath.Join(path, "loginuid")); err != nil {
		t.Fatal(err)
	}
	m, err = readAt(root, 42)
	if err != nil || m.LoginUID != nil {
		t.Fatal("missing loginuid not handled")
	}
}
func TestNumber(t *testing.T) {
	for _, s := range []string{"", "-1", "4294967295", "4294967296", "x"} {
		if number(s) != nil {
			t.Fatalf("accepted %q", s)
		}
	}
	if v := number("0"); v == nil || *v != 0 {
		t.Fatal("root lost")
	}
}
