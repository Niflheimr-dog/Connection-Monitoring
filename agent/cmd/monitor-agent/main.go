package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net-monitor-agent/internal/activesync"
	"net-monitor-agent/internal/bpfobject"
	"net-monitor-agent/internal/exporter"
	"net-monitor-agent/internal/identity"
	"net-monitor-agent/internal/queue"
	"net-monitor-agent/internal/snapshot"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	EventTCPState        = 1
	EventOwnerDiscovered = 2
	EventSocketDestroyed = 3

	OwnerUnknown = 0
	OwnerConnect = 1
	OwnerAccept  = 2
)

type TCPEvent struct {
	TimestampNS uint64
	SocketID    uint64

	EventType   uint32
	OwnerSource uint32

	OwnerPID uint32
	OwnerTID uint32

	CurrentPID uint32
	CurrentTID uint32

	OldState uint32
	NewState uint32

	Family  uint16
	Sport   uint16
	Dport   uint16
	Padding uint16

	Saddr [16]byte
	Daddr [16]byte

	OwnerComm   [16]byte
	CurrentComm [16]byte

	OwnerTimestampNS    uint64
	OwnerUID            uint32
	OwnerEUID           uint32
	OwnerLoginUID       uint32
	OwnerAuditSessionID uint32
}

// version is injected at build time via -ldflags "-X main.version=...".
var version = "dev"

var states = map[uint32]string{
	1:  "ESTABLISHED",
	2:  "SYN_SENT",
	3:  "SYN_RECV",
	4:  "FIN_WAIT1",
	5:  "FIN_WAIT2",
	6:  "TIME_WAIT",
	7:  "CLOSE",
	8:  "CLOSE_WAIT",
	9:  "LAST_ACK",
	10: "LISTEN",
	11: "CLOSING",
	12: "NEW_SYN_RECV",
}

func stateName(state uint32) string {
	if name, ok := states[state]; ok {
		return name
	}
	return fmt.Sprintf("STATE_%d", state)
}

func ownerSource(source uint32) string {
	switch source {
	case OwnerConnect:
		return "CONNECT"
	case OwnerAccept:
		return "ACCEPT"
	default:
		return "UNKNOWN"
	}
}

func commString(comm [16]byte) string {
	return strings.TrimRight(string(comm[:]), "\x00")
}

func ipString(addr [16]byte, family uint16) string {
	switch family {
	case 2:
		return net.IP(addr[:4]).String()
	case 10:
		return net.IP(addr[:]).String()
	default:
		return "unknown"
	}
}

func main() {
	hostname, err := os.Hostname()
	if err != nil {
		log.Fatal("Hostname: ", err)
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
	)
	defer stop()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	otlpURL := strings.TrimSpace(os.Getenv("OTLP_LOGS_URL"))
	if otlpURL == "" {
		otlpURL = "http://127.0.0.1:4318/v1/logs"
	}

	log.Printf("[OTLP] endpoint: %s", otlpURL)

	client := exporter.New(otlpURL)
	eventQueue := queue.New(client, 4096)

	// Optional synchronization with central Active State.
	var syncClient *activesync.Client

	activeURL := strings.TrimRight(os.Getenv("ACTIVE_STATE_URL"), "/")
	activeToken := os.Getenv("ACTIVE_STATE_TOKEN")

	if activeURL != "" || activeToken != "" {
		if activeURL == "" || activeToken == "" {
			log.Fatal("[ACTIVE SYNC] URL and TOKEN must both be configured")
		}

		syncClient, err = activesync.New(activeURL, activeToken)
		if err != nil {
			log.Fatal("[ACTIVE SYNC] ", err)
		}

		log.Printf("[ACTIVE SYNC] enabled: %s", activeURL)
	} else {
		log.Println("[ACTIVE SYNC] disabled")
	}

	queueDone := make(chan struct{})
	go func() {
		defer close(queueDone)
		eventQueue.Run(ctx)
	}()

	defer func() {
		cancel()
		<-queueDone
	}()

	snapshotDone := make(chan struct{})

	go func() {
		defer close(snapshotDone)
		snapshot.Run(ctx, hostname, func(event exporter.Event) {
			eventQueue.Push(event)
		}, syncClient)
	}()

	defer func() {
		cancel()
		<-snapshotDone
	}()

	log.Println("[AGENT] Network Monitor Agent", version)
	log.Println("[SNAPSHOT] INET_DIAG monitoring started")

	err = runEBPF(ctx, hostname, func(event exporter.Event) {
		eventQueue.Push(event)
	})

	if ctx.Err() != nil {
		log.Println("[AGENT] shutdown requested")
		return
	}

	if err != nil {
		log.Printf("[EBPF] WARNING: %v", err)
		log.Println("[AGENT] mode=SNAPSHOT_ONLY")
		log.Println("[AGENT] INET_DIAG monitoring remains active")
	}

	<-ctx.Done()
	log.Println("[AGENT] shutdown requested")
}

func runEBPF(
	ctx context.Context,
	hostname string,
	push func(exporter.Event),
) error {
	// Kernels < 5.11 charge BPF memory to RLIMIT_MEMLOCK instead of memcg;
	// the stock limit is too small for our maps. No-op on newer kernels.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Printf("[EBPF] MEMLOCK rlimit not lifted: %v (harmless on kernels >= 5.11)", err)
	}

	spec, err := bpfobject.LoadSpec()
	if err != nil {
		return fmt.Errorf("LoadCollectionSpec: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("NewCollection: %w", err)
	}
	defer coll.Close()

	connectProg := coll.Programs["track_tcp_connect"]
	ipv6ConnectProg := coll.Programs["track_tcp_v6_connect"]
	acceptProg := coll.Programs["track_tcp_accept"]
	stateProg := coll.Programs["handle_tcp_state"]
	destroyProg := coll.Programs["track_tcp_destroy"]

	if connectProg == nil ||
		ipv6ConnectProg == nil ||
		acceptProg == nil ||
		stateProg == nil ||
		destroyProg == nil {
		return errors.New("required eBPF programs not found")
	}

	connectLink, err := link.AttachTracing(link.TracingOptions{
		Program: connectProg,
	})
	if err != nil {
		return fmt.Errorf("Attach connect: %w", err)
	}
	defer connectLink.Close()

	ipv6ConnectLink, err := link.AttachTracing(link.TracingOptions{
		Program: ipv6ConnectProg,
	})
	if err != nil {
		return fmt.Errorf("Attach IPv6 connect: %w", err)
	}
	defer ipv6ConnectLink.Close()

	acceptLink, err := link.Kretprobe(
		"inet_csk_accept",
		acceptProg,
		nil,
	)
	if err != nil {
		return fmt.Errorf("Attach accept: %w", err)
	}
	defer acceptLink.Close()

	stateLink, err := link.Tracepoint(
		"sock",
		"inet_sock_set_state",
		stateProg,
		nil,
	)
	if err != nil {
		return fmt.Errorf("Attach TCP state: %w", err)
	}
	defer stateLink.Close()

	destroyLink, err := link.AttachTracing(link.TracingOptions{
		Program: destroyProg,
	})
	if err != nil {
		return fmt.Errorf("Attach destroy: %w", err)
	}
	defer destroyLink.Close()

	eventsMap := coll.Maps["events"]
	if eventsMap == nil {
		return errors.New("required eBPF events map not found")
	}

	reader, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		return fmt.Errorf("Ringbuf reader: %w", err)
	}
	defer reader.Close()

	stopReader := context.AfterFunc(ctx, func() {
		_ = reader.Close()
	})
	defer stopReader()

	log.Println("[EBPF] initialization successful")
	log.Println("[AGENT] mode=FULL")
	log.Println("[EBPF] listening for TCP events")

	debug := os.Getenv("NET_MONITOR_DEBUG") == "1"

	for {
		record, err := reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("ringbuf read: %w", err)
		}

		var event TCPEvent

		if len(record.RawSample) != binary.Size(event) {
			log.Printf(
				"Unexpected event size: got=%d want=%d",
				len(record.RawSample),
				binary.Size(event),
			)
			continue
		}

		if err := binary.Read(
			bytes.NewReader(record.RawSample),
			binary.NativeEndian,
			&event,
		); err != nil {
			log.Printf("Decode: %v", err)
			continue
		}

		switch event.EventType {

		case EventOwnerDiscovered:
			if debug {
				fmt.Printf("[OWNER_IDENTITY] PID=%d COMM=%s SOURCE=%s UID=%d EUID=%d LOGIN_UID=%d SESSION=%d\n", event.OwnerPID, commString(event.OwnerComm), ownerSource(event.OwnerSource), event.OwnerUID, event.OwnerEUID, event.OwnerLoginUID, event.OwnerAuditSessionID)
			}

			if debug {
				fmt.Printf(
					"[OWNER_DISCOVERED] SOCKET=0x%x "+
						"OWNER=%s(%d) SOURCE=%s\n",
					event.SocketID,
					commString(event.OwnerComm),
					event.OwnerPID,
					ownerSource(event.OwnerSource),
				)
			}

		case EventTCPState:
			owner := commString(event.OwnerComm)
			source := ownerSource(event.OwnerSource)

			// The kernel owner map is authoritative. An unversioned socket
			// pointer in the userspace cache cannot safely identify a user.
			var metadata identity.Metadata
			identitySource := ""
			if event.OwnerPID == 0 {
				owner = "UNKNOWN"
				source = "UNKNOWN"
			} else {
				metadata = identity.Metadata{
					UID:       knownID(event.OwnerUID),
					EUID:      knownID(event.OwnerEUID),
					LoginUID:  knownID(event.OwnerLoginUID),
					SessionID: knownID(event.OwnerAuditSessionID),
				}
				identitySource = "ebpf_" + strings.ToLower(source)
			}

			// Exclude OTLP transport traffic from exported events.
			// Temporary MVP filter: TCP port 4318.
			if event.Sport != 4318 && event.Dport != 4318 {
				push(exporter.Event{
					Identity:       metadata,
					IdentitySource: identitySource,
					Hostname:       hostname,
					Type:           "TCP_STATE",
					PID:            event.OwnerPID,
					Process:        owner,
					SourceIP:       ipString(event.Saddr, event.Family),
					SourcePort:     event.Sport,
					DestIP:         ipString(event.Daddr, event.Family),
					DestPort:       event.Dport,
					State:          stateName(event.NewState),
				})
			}

			if debug {
				fmt.Printf(
					"[TCP_STATE] "+
						"OWNER=%s(%d) SOURCE=%s "+
						"CURRENT=%s(%d) "+
						"%s:%d -> %s:%d "+
						"%s -> %s SOCKET=0x%x\n",
					owner,
					event.OwnerPID,
					source,
					commString(event.CurrentComm),
					event.CurrentPID,
					ipString(event.Saddr, event.Family),
					event.Sport,
					ipString(event.Daddr, event.Family),
					event.Dport,
					stateName(event.OldState),
					stateName(event.NewState),
					event.SocketID,
				)
			}

		case EventSocketDestroyed:
			if debug {
				fmt.Printf(
					"[SOCKET_DESTROYED] SOCKET=0x%x OWNER=%s(%d)\n",
					event.SocketID,
					commString(event.OwnerComm),
					event.OwnerPID,
				)
			}
		}
	}
}

func knownID(value uint32) *uint32 {
	if value == ^uint32(0) {
		return nil
	}
	return &value
}
