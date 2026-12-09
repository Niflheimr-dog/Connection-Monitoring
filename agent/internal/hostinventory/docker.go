package hostinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

type Container struct {
	ContainerID string `json:"container_id"`
	Name        string `json:"name"`
	Network     string `json:"network"`
	IP          string `json:"ip"`
}

// DockerContainers returns running Docker containers and their network addresses.
// No Docker installation/socket is treated as an empty inventory.
func DockerContainers(ctx context.Context, socket string) ([]Container, error) {
	if socket == "" {
		socket = "/var/run/docker.sock"
	}
	if _, err := os.Stat(socket); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Container{}, nil
		}
		return nil, fmt.Errorf("stat docker socket: %w", err)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json?all=0", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker API: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("docker API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var entries []struct {
		ID              string   `json:"Id"`
		Names           []string `json:"Names"`
		NetworkSettings struct {
			Networks map[string]struct {
				IPAddress         string `json:"IPAddress"`
				GlobalIPv6Address string `json:"GlobalIPv6Address"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode docker containers: %w", err)
	}
	result := make([]Container, 0)
	for _, entry := range entries {
		name := entry.ID
		for _, candidate := range entry.Names {
			if cleaned := strings.TrimPrefix(candidate, "/"); cleaned != "" {
				name = cleaned
				break
			}
		}
		for network, attachment := range entry.NetworkSettings.Networks {
			for _, ip := range []string{attachment.IPAddress, attachment.GlobalIPv6Address} {
				addr, err := netip.ParseAddr(ip)
				if err != nil || !addr.IsValid() {
					continue
				}
				result = append(result, Container{ContainerID: entry.ID, Name: name, Network: network, IP: addr.String()})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].IP != result[j].IP {
			return result[i].IP < result[j].IP
		}
		if result[i].Network != result[j].Network {
			return result[i].Network < result[j].Network
		}
		return result[i].Name < result[j].Name
	})
	return result, nil
}
