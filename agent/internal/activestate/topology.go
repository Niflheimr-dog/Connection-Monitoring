package activestate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

type GraphNode struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	SubTitle string `json:"subTitle"`
	MainStat string `json:"mainStat"`
}

type GraphEdge struct {
	ID            string `json:"id"`
	Source        string `json:"source"`
	Target        string `json:"target"`
	MainStat      string `json:"mainStat"`
	SecondaryStat string `json:"secondaryStat"`
	DetailSource  string `json:"detail__source"`
	DetailTarget  string `json:"detail__target"`
	DetailHost    string `json:"detail__hostname"`
	DetailProcess string `json:"detail__process"`
	DetailPeerIP  string `json:"detail__peer_ip"`
}

type Topology struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

type edgeKey struct {
	source string
	target string
}

func graphID(kind, value string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + value))
	return kind + hex.EncodeToString(sum[:8])
}

func (s *Store) BuildTopology(
	hostname string,
	maxAge time.Duration,
) Topology {
	connections := s.ListFresh(maxAge)
	containerNames := s.containerNamesFresh(maxAge)

	nodes := make(map[string]GraphNode)
	nodeCounts := make(map[string]int)
	edgeCounts := make(map[edgeKey]int)
	peerIPs := make(map[string]string)

	for _, c := range connections {
		if hostname != "" && c.Hostname != hostname {
			continue
		}

		hostID := graphID("host", c.Hostname)

		processID := graphID(
			"process",
			c.Hostname+"\x00"+c.Process,
		)

		peerKey := c.DestIP

		// Loopback addresses belong to individual hosts.
		if strings.HasPrefix(c.DestIP, "127.") ||
			c.DestIP == "::1" {
			peerKey = c.Hostname + "\x00" + c.DestIP
		}

		// Container addresses are local to their reporting Docker host.
		// Include the hostname in the ID to avoid merging identical private
		// Docker IPs that belong to different monitored servers.
		containerName := containerNames[c.Hostname][c.DestIP]
		if containerName != "" {
			peerKey = c.Hostname + "\x00docker\x00" + c.DestIP
		}
		peerID := graphID("peer", peerKey)
		peerIPs[peerID] = c.DestIP
		peerTitle := c.DestIP
		peerSubtitle := "Remote IP"
		if containerName != "" {
			peerTitle = fmt.Sprintf("%s (%s)", containerName, c.DestIP)
			peerSubtitle = "Docker container"
		}

		nodes[hostID] = GraphNode{
			ID:       hostID,
			Title:    c.Hostname,
			SubTitle: "Linux Host",
		}

		nodes[processID] = GraphNode{
			ID:       processID,
			Title:    c.Process,
			SubTitle: "Process",
		}

		nodes[peerID] = GraphNode{
			ID:       peerID,
			Title:    peerTitle,
			SubTitle: peerSubtitle,
		}

		nodeCounts[hostID]++
		nodeCounts[processID]++
		nodeCounts[peerID]++

		edgeCounts[edgeKey{
			source: hostID,
			target: processID,
		}]++

		edgeCounts[edgeKey{
			source: processID,
			target: peerID,
		}]++
	}

	result := Topology{
		Nodes: make([]GraphNode, 0, len(nodes)),
		Edges: make([]GraphEdge, 0, len(edgeCounts)),
	}

	for id, node := range nodes {
		node.MainStat = fmt.Sprintf(
			"%d TCP",
			nodeCounts[id],
		)

		result.Nodes = append(result.Nodes, node)
	}

	processHosts := make(map[string]string)

	for key := range edgeCounts {
		if strings.HasPrefix(key.source, "host") &&
			strings.HasPrefix(key.target, "process") {
			processHosts[key.target] = nodes[key.source].Title
		}
	}

	for key, count := range edgeCounts {
		sourceName := nodes[key.source].Title
		targetName := nodes[key.target].Title

		hostname := ""
		process := ""
		peerIP := ""

		if strings.HasPrefix(key.source, "process") {
			hostname = processHosts[key.source]
			process = sourceName
			peerIP = peerIPs[key.target]
		} else {
			hostname = sourceName
			process = targetName
		}

		result.Edges = append(result.Edges, GraphEdge{
			ID: graphID(
				"edge",
				key.source+"\x00"+key.target,
			),
			Source:        key.source,
			Target:        key.target,
			MainStat:      fmt.Sprintf("%d TCP", count),
			SecondaryStat: fmt.Sprintf("%s → %s", sourceName, targetName),
			DetailSource:  sourceName,
			DetailTarget:  targetName,
			DetailHost:    hostname,
			DetailProcess: process,
			DetailPeerIP:  peerIP,
		})
	}

	sort.Slice(result.Nodes, func(i, j int) bool {
		return result.Nodes[i].ID < result.Nodes[j].ID
	})

	sort.Slice(result.Edges, func(i, j int) bool {
		return result.Edges[i].ID < result.Edges[j].ID
	})

	return result
}
