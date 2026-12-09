package exporter

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"time"

	"net-monitor-agent/internal/identity"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

type Exporter struct {
	endpoint string
	client   *http.Client
	resolver *identity.Resolver
}

type Event struct {
	Identity       identity.Metadata
	SocketUID      *uint32
	IdentitySource string
	Hostname       string
	ConnectionID   string
	Type           string
	PID            uint32
	Process        string
	SourceIP       string
	SourcePort     uint16
	DestIP         string
	DestPort       uint16
	State          string
}

func New(endpoint string) *Exporter {
	return &Exporter{
		endpoint: endpoint,
		resolver: identity.NewResolver(),
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

func (e *Exporter) Send(ctx context.Context, event Event) error {
	return e.SendBatch(ctx, []Event{event})
}

func (e *Exporter) SendBatch(ctx context.Context, events []Event) error {
	if len(events) == 0 {
		return nil
	}

	groups := make(map[string][]*logspb.LogRecord)

	for _, event := range events {
		attributes := []*commonpb.KeyValue{
			{Key: "event.type", Value: stringValue(event.Type)},
			{Key: "process.pid", Value: intValue(int64(event.PID))},
			{Key: "process.name", Value: stringValue(event.Process)},
			{Key: "source.ip", Value: stringValue(event.SourceIP)},
			{Key: "source.port", Value: intValue(int64(event.SourcePort))},
			{Key: "destination.ip", Value: stringValue(event.DestIP)},
			{Key: "destination.port", Value: intValue(int64(event.DestPort))},
			{Key: "tcp.state", Value: stringValue(event.State)},
		}

		attributes = append(attributes, e.identityAttributes(event)...)

		if event.ConnectionID != "" {
			attributes = append(attributes, &commonpb.KeyValue{
				Key:   "connection.id",
				Value: stringValue(event.ConnectionID),
			})
		}

		groups[event.Hostname] = append(groups[event.Hostname], &logspb.LogRecord{
			TimeUnixNano: uint64(time.Now().UnixNano()),
			Body:         stringValue(event.Type),
			Attributes:   attributes,
		})
	}

	request := &collectorlogspb.ExportLogsServiceRequest{}

	for hostname, records := range groups {
		request.ResourceLogs = append(request.ResourceLogs, &logspb.ResourceLogs{
			Resource: &resourcepb.Resource{
				Attributes: []*commonpb.KeyValue{
					{Key: "host.name", Value: stringValue(hostname)},
					{Key: "service.name", Value: stringValue("net-monitor-agent")},
				},
			},
			ScopeLogs: []*logspb.ScopeLogs{
				{LogRecords: records},
			},
		})
	}

	data, err := proto.Marshal(request)
	if err != nil {
		return fmt.Errorf("marshal OTLP: %w", err)
	}

	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, e.endpoint, bytes.NewReader(data),
	)
	if err != nil {
		return fmt.Errorf("create OTLP request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-protobuf")

	resp, err := e.client.Do(req)
	if err != nil {
		return fmt.Errorf("send OTLP: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("OTLP HTTP status: %s", resp.Status)
	}

	return nil
}

func stringValue(value string) *commonpb.AnyValue {
	return &commonpb.AnyValue{
		Value: &commonpb.AnyValue_StringValue{
			StringValue: value,
		},
	}
}

func intValue(value int64) *commonpb.AnyValue {
	return &commonpb.AnyValue{
		Value: &commonpb.AnyValue_IntValue{
			IntValue: value,
		},
	}
}

// Identity is recorded as log attributes, not resource labels.
func (e *Exporter) identityAttributes(event Event) []*commonpb.KeyValue {
	var attributes []*commonpb.KeyValue
	addID := func(key string, value *uint32) {
		if value != nil && *value != ^uint32(0) {
			attributes = append(attributes, &commonpb.KeyValue{Key: key, Value: intValue(int64(*value))})
		}
	}
	addUser := func(idKey, nameKey string, value *uint32) {
		if value == nil || *value == ^uint32(0) {
			return
		}
		addID(idKey, value)
		if name := e.resolver.Name(value); name != "" {
			attributes = append(attributes, &commonpb.KeyValue{Key: nameKey, Value: stringValue(name)})
		}
	}
	addUser("process.uid", "process.user", event.Identity.UID)
	addUser("process.euid", "process.euser", event.Identity.EUID)
	addUser("login.uid", "login.user", event.Identity.LoginUID)
	addID("audit.session.id", event.Identity.SessionID)
	addID("socket.uid", event.SocketUID)
	if event.IdentitySource != "" {
		attributes = append(attributes, &commonpb.KeyValue{Key: "identity.source", Value: stringValue(event.IdentitySource)})
	}
	return attributes
}
