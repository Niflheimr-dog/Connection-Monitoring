package procfs

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"net-monitor-agent/internal/identity"
)

type Process struct {
	PID      int
	Name     string
	Identity identity.Metadata
}

func FindSocketOwners() (map[uint32][]Process, error) {
	owners := make(map[uint32][]Process)

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("read /proc: %w", err)
	}

	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}

		fdDir := filepath.Join("/proc", entry.Name(), "fd")

		fds, err := os.ReadDir(fdDir)
		if err != nil {
			// Processes may exit or deny access during scanning.
			continue
		}

		start, err := identity.ProcessStartTime(pid)
		if err != nil {
			continue
		}

		nameBytes, err := os.ReadFile(
			filepath.Join("/proc", entry.Name(), "comm"),
		)
		if err != nil {
			continue
		}

		process := Process{
			PID:  pid,
			Name: strings.TrimSpace(string(nameBytes)),
		}

		seen := make(map[uint32]bool)

		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}

			if !strings.HasPrefix(target, "socket:[") ||
				!strings.HasSuffix(target, "]") {
				continue
			}

			value := strings.TrimSuffix(
				strings.TrimPrefix(target, "socket:["),
				"]",
			)

			inode, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				continue
			}

			id := uint32(inode)
			if seen[id] {
				continue
			}

			seen[id] = true

		}
		if len(seen) == 0 {
			continue
		}
		metadata, err := identity.Read(pid)
		if err != nil {
			// Preserve socket attribution only if the PID is still the same.
			after, statErr := identity.ProcessStartTime(pid)
			if statErr != nil || after != start {
				continue
			}
		} else {
			if metadata.StartTime != start {
				continue
			}
			process.Identity = metadata
		}
		for id := range seen {
			owners[id] = append(owners[id], process)
		}
	}

	return owners, nil
}
