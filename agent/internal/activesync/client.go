package activesync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"net-monitor-agent/internal/activestate"
	"net-monitor-agent/internal/connections"
	"net-monitor-agent/internal/hostinventory"
	"net-monitor-agent/internal/identity"
	"net-monitor-agent/internal/inetdiag"
	"net-monitor-agent/internal/procfs"
)

type Client struct {
	resolver *identity.Resolver
	endpoint string
	token    string
	http     *http.Client
}

type reconcileRequest struct {
	Hostname    string                     `json:"hostname"`
	Connections []activestate.Connection   `json:"connections"`
	Containers  *[]hostinventory.Container `json:"containers,omitempty"`
}

func New(endpoint, token string) (*Client, error) {
	if endpoint == "" || token == "" {
		return nil, fmt.Errorf("active state endpoint and token are required")
	}

	return &Client{
		endpoint: endpoint,
		resolver: identity.NewResolver(),
		token:    token,
		http: &http.Client{
			Timeout: 10 * time.Second,
		},
	}, nil
}

func (c *Client) Reconcile(
	ctx context.Context,
	hostname string,
	sockets []inetdiag.Connection,
	owners map[uint32][]procfs.Process,
) (int, error) {

	active := make([]activestate.Connection, 0, len(sockets))

	for _, socket := range sockets {
		switch socket.State {
		case "LISTEN", "TIME_WAIT", "CLOSE":
			continue
		}

		// Exclude the agent's own OTLP traffic.
		if socket.LocalPort == 4318 ||
			socket.RemotePort == 4318 ||
			socket.LocalPort == 8085 ||
			socket.RemotePort == 8085 {
			continue
		}

		var pid uint32
		process := "UNKNOWN"
		var metadata identity.Metadata

		if processes := owners[socket.Inode]; len(processes) > 0 {
			pid = uint32(processes[0].PID)
			process = processes[0].Name
			metadata = processes[0].Identity
		}

		var socketUID *uint32
		if socket.Inode != 0 && socket.SocketUID != ^uint32(0) {
			uid := socket.SocketUID
			socketUID = &uid
		}
		active = append(active, activestate.Connection{
			ProcessUID:     metadata.UID,
			ProcessUser:    c.resolver.Name(metadata.UID),
			ProcessEUID:    metadata.EUID,
			ProcessEUser:   c.resolver.Name(metadata.EUID),
			LoginUID:       metadata.LoginUID,
			LoginUser:      c.resolver.Name(metadata.LoginUID),
			SocketUID:      socketUID,
			AuditSessionID: metadata.SessionID,
			ID:             connections.ConnectionID(hostname, socket),
			Hostname:       hostname,
			PID:            pid,
			Process:        process,
			SourceIP:       socket.LocalIP.String(),
			SourcePort:     socket.LocalPort,
			DestIP:         socket.RemoteIP.String(),
			DestPort:       socket.RemotePort,
			State:          socket.State,
		})
	}

	// Inventory is collected only on the existing 30s reconcile tick.
	// A failed Docker request must not erase previously known mappings.
	containers, inventoryErr := hostinventory.DockerContainers(ctx, "")
	var inventory *[]hostinventory.Container
	if inventoryErr != nil {
		log.Printf("[DOCKER INVENTORY] host=%s: %v; preserving previous inventory", hostname, inventoryErr)
	} else {
		inventory = &containers // empty [] is a valid authoritative snapshot
	}

	payload, err := json.Marshal(reconcileRequest{
		Hostname:    hostname,
		Connections: active,
		Containers:  inventory,
	})
	if err != nil {
		return 0, fmt.Errorf("marshal snapshot: %w", err)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.endpoint+"/api/v1/reconcile",
		bytes.NewReader(payload),
	)
	if err != nil {
		return 0, fmt.Errorf("create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("send snapshot: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))

		return 0, fmt.Errorf(
			"active state HTTP %d: %s",
			resp.StatusCode,
			string(body),
		)
	}

	return len(active), nil
}
