package main

import (
	"context"
	"log"

	"net-monitor-agent/internal/exporter"
)

func main() {
	client := exporter.New("http://127.0.0.1:4318/v1/logs")

	event := exporter.Event{
		Hostname:   "collector",
		Type:       "TCP_TEST",
		PID:        12345,
		Process:    "exporter-test",
		SourceIP:   "127.0.0.1",
		SourcePort: 35278,
		DestIP:     "127.0.0.1",
		DestPort:   18080,
		State:      "ESTABLISHED",
	}

	if err := client.Send(context.Background(), event); err != nil {
		log.Fatalf("OTLP export failed: %v", err)
	}

	log.Println("OTLP event sent successfully")
}
