package identity

import (
	"errors"
	"os/user"
	"testing"
	"time"
)

func TestCache(t *testing.T) {
	r := NewResolver()
	now := time.Now()
	r.now = func() time.Time { return now }
	calls := 0
	r.lookup = func(s string) (*user.User, error) {
		calls++
		if s == "0" {
			return &user.User{Username: "root"}, nil
		}
		return nil, errors.New("unknown")
	}
	root := uint32(0)
	unknown := uint32(123)
	if r.Name(nil) != "" || r.Name(&root) != "root" || r.Name(&root) != "root" || r.Name(&unknown) != "" || r.Name(&unknown) != "" || calls != 2 {
		t.Fatal("cache mismatch")
	}
	now = now.Add(31 * time.Second)
	r.Name(&unknown)
	r.Name(&root)
	if calls != 3 {
		t.Fatal("negative expiry mismatch")
	}
	now = now.Add(5 * time.Minute)
	r.Name(&root)
	if calls != 4 {
		t.Fatal("positive expiry mismatch")
	}
}
