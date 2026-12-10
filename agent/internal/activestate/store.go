package activestate

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"net-monitor-agent/internal/hostinventory"
)

type Connection struct {
	ProcessUID     *uint32 `json:"process_uid,omitempty"`
	ProcessUser    string  `json:"process_user,omitempty"`
	ProcessEUID    *uint32 `json:"process_euid,omitempty"`
	ProcessEUser   string  `json:"process_euser,omitempty"`
	LoginUID       *uint32 `json:"login_uid,omitempty"`
	LoginUser      string  `json:"login_user,omitempty"`
	SocketUID      *uint32 `json:"socket_uid,omitempty"`
	AuditSessionID *uint32 `json:"audit_session_id,omitempty"`

	ID         string    `json:"connection_id"`
	Hostname   string    `json:"hostname"`
	PID        uint32    `json:"pid"`
	Process    string    `json:"process"`
	SourceIP   string    `json:"source_ip"`
	SourcePort uint16    `json:"source_port"`
	DestIP     string    `json:"destination_ip"`
	DestPort   uint16    `json:"destination_port"`
	State      string    `json:"state"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type HostStatus struct {
	Hostname string `json:"hostname"`
	// ActiveProcesses is the sorted, comma-joined set of process names
	// seen in this host's connections. Empty for stale hosts, matching
	// the per-host process column the dashboard used to derive itself.
	ActiveProcesses string     `json:"active_processes,omitempty"`
	ConnectionCount int        `json:"connection_count"`
	LastSync        *time.Time `json:"last_sync,omitempty"`
	AgeSeconds      int64      `json:"age_seconds"`
	Stale           bool       `json:"stale"`
}

// FleetStats summarizes fresh connections so dashboards can render
// headline numbers without downloading the full connection list.
type FleetStats struct {
	Hosts             int `json:"hosts"`
	ActiveConnections int `json:"active_connections"`
	RemoteIPs         int `json:"remote_ips"`
}

// distinctFields maps the ?field= query parameter to a Connection field.
var distinctFields = map[string]func(Connection) string{
	"process":      func(c Connection) string { return c.Process },
	"process_user": func(c Connection) string { return c.ProcessUser },
	"login_user":   func(c Connection) string { return c.LoginUser },
}

// isRemotePeer mirrors the dashboard's peer filter: skip empty,
// unspecified and loopback destinations.
func isRemotePeer(ip string) bool {
	switch ip {
	case "", "0.0.0.0", "::", "::1":
		return false
	}
	return !strings.HasPrefix(ip, "127.")
}

type Store struct {
	mu       sync.RWMutex
	hosts    map[string]map[string]Connection
	lastSync map[string]time.Time
	// Docker inventories are scoped by the reporting host. Only fresh
	// successful inventory snapshots are used to label topology peers.
	inventories   map[string][]hostinventory.Container
	lastInventory map[string]time.Time
}

func New() *Store {
	return &Store{
		hosts:         make(map[string]map[string]Connection),
		lastSync:      make(map[string]time.Time),
		inventories:   make(map[string][]hostinventory.Container),
		lastInventory: make(map[string]time.Time),
	}
}

func isActive(state string) bool {
	switch state {
	case "LISTEN", "TIME_WAIT", "CLOSE":
		return false
	default:
		return true
	}
}

func (s *Store) Apply(eventType string, c Connection) error {
	if c.Hostname == "" || c.ID == "" {
		return fmt.Errorf("hostname and connection ID are required")
	}

	switch eventType {
	case "TCP_SNAPSHOT_INITIAL",
		"TCP_SNAPSHOT_OPEN",
		"TCP_SNAPSHOT_STATE_CHANGE",
		"TCP_SNAPSHOT_CLOSED":
	default:
		return fmt.Errorf("unsupported event: %s", eventType)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.hosts[c.Hostname] == nil {
		s.hosts[c.Hostname] = make(map[string]Connection)
	}

	if eventType == "TCP_SNAPSHOT_CLOSED" || !isActive(c.State) {
		delete(s.hosts[c.Hostname], c.ID)
		return nil
	}

	c.UpdatedAt = time.Now()
	s.hosts[c.Hostname][c.ID] = c

	return nil
}

// Reconcile atomically replaces a host's connections. Older agents that
// don't include inventory remain compatible: a nil inventory does not
// overwrite the last successful container snapshot.
func (s *Store) Reconcile(hostname string, connections []Connection) error {
	return s.ReconcileWithInventory(hostname, connections, nil)
}

// ReconcileWithInventory replaces active sockets and, when present, the
// host-scoped Docker inventory in a single transaction. A present but empty
// slice means Docker is absent or there are no running containers.
func (s *Store) ReconcileWithInventory(
	hostname string,
	connections []Connection,
	containers *[]hostinventory.Container,
) error {
	if hostname == "" {
		return fmt.Errorf("hostname is required")
	}

	current := make(map[string]Connection, len(connections))
	now := time.Now()

	for _, c := range connections {
		if c.ID == "" || c.Hostname != hostname {
			return fmt.Errorf("invalid connection in host snapshot")
		}
		if !isActive(c.State) {
			continue
		}
		c.UpdatedAt = now
		current[c.ID] = c
	}

	var inventory []hostinventory.Container
	if containers != nil {
		inventory = make([]hostinventory.Container, 0, len(*containers))
		for _, c := range *containers {
			ip, err := netip.ParseAddr(c.IP)
			if err != nil || !ip.IsValid() || ip.IsUnspecified() || c.Name == "" || c.Network == "" {
				return fmt.Errorf("invalid container inventory entry")
			}
			// Canonicalize IP representation to match netlink socket strings.
			c.IP = ip.Unmap().String()
			inventory = append(inventory, c)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.hosts[hostname] = current
	s.lastSync[hostname] = now
	if containers != nil {
		if s.inventories == nil {
			s.inventories = make(map[string][]hostinventory.Container)
		}
		if s.lastInventory == nil {
			s.lastInventory = make(map[string]time.Time)
		}
		s.inventories[hostname] = inventory
		s.lastInventory[hostname] = now
	}
	return nil
}

// containerNamesFresh returns unambiguous Docker IP -> container name
// mappings per host. Overlapping Docker networks on the same host may
// assign the same IP to different containers; such IPs remain unlabeled.
func (s *Store) containerNamesFresh(maxAge time.Duration) map[string]map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	result := make(map[string]map[string]string, len(s.inventories))
	for host, inventory := range s.inventories {
		last, ok := s.lastInventory[host]
		if !ok || now.Sub(last) > maxAge {
			continue
		}
		names := make(map[string]string)
		ambiguous := make(map[string]bool)
		for _, item := range inventory {
			if ambiguous[item.IP] {
				continue
			}
			if previous, ok := names[item.IP]; ok && previous != item.Name {
				delete(names, item.IP)
				ambiguous[item.IP] = true
				continue
			}
			names[item.IP] = item.Name
		}
		result[host] = names
	}
	return result
}

func (s *Store) List() []Connection {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []Connection

	for _, connections := range s.hosts {
		for _, c := range connections {
			result = append(result, c)
		}
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Hostname != result[j].Hostname {
			return result[i].Hostname < result[j].Hostname
		}

		return result[i].ID < result[j].ID
	})

	return result
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	total := 0

	for _, connections := range s.hosts {
		total += len(connections)
	}

	return total
}

func (s *Store) HostStatuses(maxAge time.Duration) []HostStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	result := make([]HostStatus, 0, len(s.hosts))

	for hostname, connections := range s.hosts {
		status := HostStatus{
			Hostname:        hostname,
			ConnectionCount: len(connections),
			Stale:           true,
		}

		if last, ok := s.lastSync[hostname]; ok {
			status.LastSync = &last

			age := now.Sub(last)
			if age < 0 {
				age = 0
			}

			status.AgeSeconds = int64(age.Seconds())
			status.Stale = age > maxAge
		}

		// Process names are only meaningful for hosts that still
		// report; stale hosts keep their last counts but no detail.
		if !status.Stale {
			seen := make(map[string]struct{}, len(connections))
			processes := make([]string, 0, len(connections))

			for _, c := range connections {
				if c.Process == "" {
					continue
				}
				if _, ok := seen[c.Process]; ok {
					continue
				}
				seen[c.Process] = struct{}{}
				processes = append(processes, c.Process)
			}

			sort.Strings(processes)
			status.ActiveProcesses = strings.Join(processes, ", ")
		}

		result = append(result, status)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Hostname < result[j].Hostname
	})

	return result
}

// ListFresh returns connections only from hosts with recent
// successful full reconciliations.
func (s *Store) ListFresh(maxAge time.Duration) []Connection {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	result := make([]Connection, 0)

	for hostname, connections := range s.hosts {
		last, ok := s.lastSync[hostname]

		if !ok || now.Sub(last) > maxAge {
			continue
		}

		for _, c := range connections {
			result = append(result, c)
		}
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Hostname != result[j].Hostname {
			return result[i].Hostname < result[j].Hostname
		}

		return result[i].ID < result[j].ID
	})

	return result
}

// ListFreshHost returns the fresh connections of a single host without
// copying the rest of the fleet — the server-side ?host= filter path.
func (s *Store) ListFreshHost(hostname string, maxAge time.Duration) []Connection {
	s.mu.RLock()
	defer s.mu.RUnlock()

	last, ok := s.lastSync[hostname]
	if !ok || time.Since(last) > maxAge {
		return []Connection{}
	}

	connections, ok := s.hosts[hostname]
	if !ok {
		return []Connection{}
	}

	result := make([]Connection, 0, len(connections))
	for _, c := range connections {
		result = append(result, c)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})

	return result
}

// DistinctValues returns the sorted set of non-empty values of one
// connection field across all fresh hosts. It backs dashboard variable
// queries so they never need the full connection list.
func (s *Store) DistinctValues(field string, maxAge time.Duration) ([]string, error) {
	pick, ok := distinctFields[field]
	if !ok {
		return nil, fmt.Errorf("unsupported field: %s", field)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	seen := make(map[string]struct{})

	for hostname, connections := range s.hosts {
		last, ok := s.lastSync[hostname]
		if !ok || now.Sub(last) > maxAge {
			continue
		}

		for _, c := range connections {
			if v := pick(c); v != "" {
				seen[v] = struct{}{}
			}
		}
	}

	result := make([]string, 0, len(seen))
	for v := range seen {
		result = append(result, v)
	}

	sort.Strings(result)
	return result, nil
}

// Stats summarizes fresh connections, optionally scoped to a single
// host. An empty hostname covers the whole fleet. The remote-peer count
// excludes loopback and unspecified destinations, matching the filter
// the dashboard previously applied client-side.
func (s *Store) Stats(hostname string, maxAge time.Duration) FleetStats {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	peers := make(map[string]struct{})

	var stats FleetStats

	for host, connections := range s.hosts {
		last, ok := s.lastSync[host]
		if !ok || now.Sub(last) > maxAge {
			continue
		}

		if hostname != "" && host != hostname {
			continue
		}

		stats.Hosts++
		stats.ActiveConnections += len(connections)

		for _, c := range connections {
			if isRemotePeer(c.DestIP) {
				peers[c.DestIP] = struct{}{}
			}
		}
	}

	stats.RemoteIPs = len(peers)
	return stats
}
