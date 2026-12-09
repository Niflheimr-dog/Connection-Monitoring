package connections

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strconv"

	"net-monitor-agent/internal/inetdiag"
	"net-monitor-agent/internal/procfs"
)

type Entry struct {
	Connection inetdiag.Connection
	Owners     []procfs.Process
}

type Event struct {
	Type  string
	Entry Entry
}

type Engine struct {
	previous map[string]Entry
	ready    bool
}

func NewEngine() *Engine {
	return &Engine{
		previous: make(map[string]Entry),
	}
}

func socketKey(c inetdiag.Connection) string {
	// Include the tuple as a safeguard against cookie reuse.
	return fmt.Sprintf(
		"%s|%d|%s|%d|%d|%d",
		c.LocalIP.String(),
		c.LocalPort,
		c.RemoteIP.String(),
		c.RemotePort,
		c.Inode,
		c.SocketCookie,
	)
}

// ConnectionID returns a stable identifier for a socket
// on a particular host during the socket's lifetime.
func ConnectionID(hostname string, c inetdiag.Connection) string {
	sum := sha256.Sum256([]byte(hostname + "|" + socketKey(c)))
	return hex.EncodeToString(sum[:16])
}

func (e *Engine) Update(
	snapshot []inetdiag.Connection,
	owners map[uint32][]procfs.Process,
) []Event {
	current := make(map[string]Entry, len(snapshot))
	var events []Event

	for _, c := range snapshot {
		key := socketKey(c)

		entry := Entry{
			Connection: c,
			Owners:     append([]procfs.Process(nil), owners[c.Inode]...),
		}

		current[key] = entry

		if !e.ready {
			events = append(events, Event{
				Type:  "INITIAL",
				Entry: entry,
			})
			continue
		}

		if old, exists := e.previous[key]; !exists {
			events = append(events, Event{
				Type:  "OPEN",
				Entry: entry,
			})
		} else if old.Connection.State != c.State {
			events = append(events, Event{
				Type:  "STATE_CHANGE",
				Entry: entry,
			})
		}
	}

	if e.ready {
		for key, old := range e.previous {
			if _, exists := current[key]; !exists {
				events = append(events, Event{
					Type:  "CLOSED",
					Entry: old,
				})
			}
		}
	}

	e.previous = current
	e.ready = true

	sort.Slice(events, func(i, j int) bool {
		a := events[i].Entry.Connection
		b := events[j].Entry.Connection

		keyA := net.JoinHostPort(a.LocalIP.String(), strconv.Itoa(int(a.LocalPort)))
		keyB := net.JoinHostPort(b.LocalIP.String(), strconv.Itoa(int(b.LocalPort)))

		if keyA != keyB {
			return keyA < keyB
		}
		return events[i].Type < events[j].Type
	})

	return events
}
