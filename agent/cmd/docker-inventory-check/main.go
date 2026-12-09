package main

import (
	"context"
	"encoding/json"
	"log"
	"net-monitor-agent/internal/hostinventory"
	"os"
)

func main() {
	containers, err := hostinventory.DockerContainers(context.Background(), "")
	if err != nil {
		log.Fatal(err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(containers); err != nil {
		log.Fatal(err)
	}
}
