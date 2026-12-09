package identity

import (
	"os/user"
	"strconv"
	"sync"
	"time"
)

type cacheEntry struct {
	name    string
	expires time.Time
}

// Resolver caches successful and failed lookups. Use one per agent.
// Lookup uses the Go runtime's os/user backend (NSS when built with cgo).
type Resolver struct {
	mu      sync.Mutex
	entries map[uint32]cacheEntry
	lookup  func(string) (*user.User, error)
	now     func() time.Time
}

func NewResolver() *Resolver {
	return &Resolver{entries: make(map[uint32]cacheEntry), lookup: user.LookupId, now: time.Now}
}

// Name returns an empty string for unknown or unresolvable IDs.
func (r *Resolver) Name(uid *uint32) string {
	if uid == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if e, ok := r.entries[*uid]; ok && now.Before(e.expires) {
		return e.name
	}
	u, err := r.lookup(strconv.FormatUint(uint64(*uid), 10))
	name := ""
	ttl := 30 * time.Second
	if err == nil && u != nil && u.Username != "" {
		name = u.Username
		ttl = 5 * time.Minute
	}
	if len(r.entries) >= 4096 {
		for k, e := range r.entries {
			if !now.Before(e.expires) {
				delete(r.entries, k)
			}
		}
		if len(r.entries) >= 4096 {
			for k := range r.entries {
				delete(r.entries, k)
				break
			}
		}
	}
	r.entries[*uid] = cacheEntry{name, r.now().Add(ttl)}
	return name
}
