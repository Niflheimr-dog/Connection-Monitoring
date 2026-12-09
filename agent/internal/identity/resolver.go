// Package identity reads Linux process credentials without modifying the process.
package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Nil means unknown; zero is a valid root UID or session ID.
type Metadata struct {
	UID       *uint32
	EUID      *uint32
	LoginUID  *uint32
	SessionID *uint32
	StartTime uint64
}

func number(s string) *uint32 {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	if err != nil || n == 4294967295 {
		return nil
	}
	v := uint32(n)
	return &v
}

// startTime reads field 22 of /proc/PID/stat, handling spaces and parentheses in comm.
func startTime(path string) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(path, "stat"))
	if err != nil {
		return 0, err
	}
	s := string(b)
	end := strings.LastIndex(s, ")")
	if end < 0 {
		return 0, fmt.Errorf("invalid proc stat")
	}
	f := strings.Fields(s[end+1:])
	if len(f) <= 19 {
		return 0, fmt.Errorf("short proc stat")
	}
	return strconv.ParseUint(f[19], 10, 64)
}

func ProcessStartTime(pid int) (uint64, error) {
	return startTime(filepath.Join("/proc", strconv.Itoa(pid)))
}

func Read(pid int) (Metadata, error) { return readAt("/proc", pid) }

func readAt(root string, pid int) (Metadata, error) {
	if pid <= 0 {
		return Metadata{}, fmt.Errorf("invalid PID %d", pid)
	}
	path := filepath.Join(root, strconv.Itoa(pid))
	before, err := startTime(path)
	if err != nil {
		return Metadata{}, err
	}
	b, err := os.ReadFile(filepath.Join(path, "status"))
	if err != nil {
		return Metadata{}, err
	}
	m := Metadata{StartTime: before}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			f := strings.Fields(line[4:])
			if len(f) >= 2 {
				m.UID = number(f[0])
				m.EUID = number(f[1])
			}
			break
		}
	}
	if b, err := os.ReadFile(filepath.Join(path, "loginuid")); err == nil {
		m.LoginUID = number(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(path, "sessionid")); err == nil {
		m.SessionID = number(string(b))
	}
	after, err := startTime(path)
	if err != nil {
		return Metadata{}, err
	}
	if before != after {
		return Metadata{}, fmt.Errorf("PID reused during read")
	}
	return m, nil
}
