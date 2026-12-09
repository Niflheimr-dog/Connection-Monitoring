package snapshot

import (
	"context"
	"log"
	"time"

	"net-monitor-agent/internal/activesync"
	"net-monitor-agent/internal/connections"
	"net-monitor-agent/internal/exporter"
	"net-monitor-agent/internal/identity"
	"net-monitor-agent/internal/inetdiag"
	"net-monitor-agent/internal/procfs"
)

const Interval = 5 * time.Second

func Run(
	ctx context.Context,
	hostname string,
	emit func(exporter.Event),
	syncClient *activesync.Client,
) {
	engine := connections.NewEngine()
	lastReconcile := time.Time{}

	collect := func() {
		sockets, err := inetdiag.Snapshot()
		if err != nil {
			log.Printf("[INET_DIAG] Snapshot failed: %v", err)
			return
		}

		owners, err := procfs.FindSocketOwners()
		if err != nil {
			log.Printf("[INET_DIAG] Process scan failed: %v", err)
			return
		}

		events := engine.Update(sockets, owners)

		for _, event := range events {
			if ctx.Err() != nil {
				return
			}

			c := event.Entry.Connection

			// Exclude the agent's own OTLP transport.
			if c.LocalPort == 4318 || c.RemotePort == 4318 {
				continue
			}

			// Listening sockets are not active connections.
			if c.State == "LISTEN" {
				continue
			}

			var pid uint32
			process := "UNKNOWN"
			var metadata identity.Metadata
			identitySource := ""

			if len(event.Entry.Owners) > 0 {
				owner := event.Entry.Owners[0]
				pid = uint32(owner.PID)
				process = owner.Name
				metadata = owner.Identity
				identitySource = "procfs_snapshot"
			}

			var socketUID *uint32
			if c.Inode != 0 && c.SocketUID != ^uint32(0) {
				uid := c.SocketUID
				socketUID = &uid
			}
			emit(exporter.Event{
				Identity:       metadata,
				IdentitySource: identitySource,
				SocketUID:      socketUID,
				Hostname:       hostname,
				ConnectionID:   connections.ConnectionID(hostname, c),
				Type:           "TCP_SNAPSHOT_" + event.Type,
				PID:            pid,
				Process:        process,
				SourceIP:       c.LocalIP.String(),
				SourcePort:     c.LocalPort,
				DestIP:         c.RemoteIP.String(),
				DestPort:       c.RemotePort,
				State:          c.State,
			})
		}

		// Full reconciliation every 30 seconds.
		// Reuse the existing INET_DIAG snapshot and /proc scan.
		if syncClient != nil &&
			ctx.Err() == nil &&
			time.Since(lastReconcile) >= 30*time.Second {

			count, err := syncClient.Reconcile(
				ctx,
				hostname,
				sockets,
				owners,
			)

			if err != nil {
				log.Printf("[ACTIVE SYNC] failed: %v", err)
			} else {
				lastReconcile = time.Now()
				log.Printf(
					"[ACTIVE SYNC] synchronized: host=%s connections=%d",
					hostname,
					count,
				)
			}
		}

	}

	log.Printf("[INET_DIAG] Collector started, interval=%s", Interval)

	// Initial snapshot.
	collect()

	ticker := time.NewTicker(Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Println("[INET_DIAG] Collector stopped")
			return

		case <-ticker.C:
			collect()
		}
	}
}
