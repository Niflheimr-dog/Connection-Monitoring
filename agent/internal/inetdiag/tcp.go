package inetdiag

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

const (
	sockDiagByFamily = 20
	inetDiagReqSize  = 56
	inetDiagMsgSize  = 72
)

type Connection struct {
	LocalIP      net.IP
	LocalPort    uint16
	RemoteIP     net.IP
	RemotePort   uint16
	State        string
	Inode        uint32
	SocketUID    uint32
	SocketCookie uint64
}

func tcpState(state uint8) string {
	switch state {
	case 1:
		return "ESTABLISHED"
	case 2:
		return "SYN_SENT"
	case 3:
		return "SYN_RECV"
	case 4:
		return "FIN_WAIT1"
	case 5:
		return "FIN_WAIT2"
	case 6:
		return "TIME_WAIT"
	case 7:
		return "CLOSE"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "LAST_ACK"
	case 10:
		return "LISTEN"
	case 11:
		return "CLOSING"
	case 12:
		return "NEW_SYN_RECV"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", state)
	}
}

func align4(n int) int {
	return (n + 3) &^ 3
}

func Snapshot() ([]Connection, error) {
	var all []Connection

	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		connections, err := snapshotFamily(family)
		if err != nil {
			return nil, fmt.Errorf("family %d: %w", family, err)
		}
		all = append(all, connections...)
	}

	return all, nil
}

func snapshotFamily(family int) ([]Connection, error) {
	fd, err := unix.Socket(
		unix.AF_NETLINK,
		unix.SOCK_RAW|unix.SOCK_CLOEXEC,
		unix.NETLINK_SOCK_DIAG,
	)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer unix.Close(fd)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
	}); err != nil {
		return nil, fmt.Errorf("netlink bind: %w", err)
	}

	if err := unix.SetsockoptTimeval(
		fd,
		unix.SOL_SOCKET,
		unix.SO_RCVTIMEO,
		&unix.Timeval{Sec: 5},
	); err != nil {
		return nil, fmt.Errorf("receive timeout: %w", err)
	}

	// nlmsghdr (16 bytes) + inet_diag_req_v2 (56 bytes).
	request := make([]byte, unix.NLMSG_HDRLEN+inetDiagReqSize)

	// Netlink header uses native byte order.
	native := binary.NativeEndian

	native.PutUint32(request[0:4], uint32(len(request)))
	native.PutUint16(request[4:6], sockDiagByFamily)
	native.PutUint16(request[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	native.PutUint32(request[8:12], 1) // sequence

	// inet_diag_req_v2
	offset := unix.NLMSG_HDRLEN
	request[offset] = byte(family)
	request[offset+1] = unix.IPPROTO_TCP
	request[offset+2] = 0 // extensions
	request[offset+3] = 0 // padding

	// Request all TCP states.
	native.PutUint32(request[offset+4:offset+8], 0xFFFFFFFF)

	// inet_diag_sockid.idiag_cookie = INET_DIAG_NOCOOKIE.
	native.PutUint32(request[offset+48:offset+52], 0xFFFFFFFF)
	native.PutUint32(request[offset+52:offset+56], 0xFFFFFFFF)

	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
	}); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}

	buffer := make([]byte, 1<<20)
	var connections []Connection

	for {
		n, _, flags, from, err := unix.Recvmsg(fd, buffer, nil, 0)
		if err != nil {
			return nil, fmt.Errorf("netlink receive: %w", err)
		}

		if flags&unix.MSG_TRUNC != 0 {
			return nil, errors.New("netlink response truncated")
		}

		sender, ok := from.(*unix.SockaddrNetlink)
		if !ok || sender.Pid != 0 {
			return nil, errors.New("unexpected netlink sender")
		}

		data := buffer[:n]

		for len(data) >= unix.NLMSG_HDRLEN {
			length := int(native.Uint32(data[0:4]))
			if length < unix.NLMSG_HDRLEN || length > len(data) {
				return nil, errors.New("invalid netlink message length")
			}

			msgType := native.Uint16(data[4:6])
			seq := native.Uint32(data[8:12])
			payload := data[unix.NLMSG_HDRLEN:length]

			if seq != 1 {
				return nil, errors.New("unexpected netlink sequence")
			}

			switch msgType {
			case unix.NLMSG_DONE:
				return connections, nil

			case unix.NLMSG_ERROR:
				if len(payload) < 4 {
					return nil, errors.New("short netlink error")
				}
				code := int32(native.Uint32(payload[:4]))
				if code != 0 {
					return nil, fmt.Errorf("kernel error: %w", unix.Errno(-code))
				}

			case sockDiagByFamily:
				if len(payload) < inetDiagMsgSize {
					return nil, errors.New("short inet_diag_msg")
				}

				c := Connection{
					State:      tcpState(payload[1]),
					LocalPort:  binary.BigEndian.Uint16(payload[4:6]),
					RemotePort: binary.BigEndian.Uint16(payload[6:8]),
					Inode:      native.Uint32(payload[68:72]),
					SocketUID:  native.Uint32(payload[64:68]),
				}

				if family == unix.AF_INET {
					c.LocalIP = net.IP(append([]byte(nil), payload[8:12]...))
					c.RemoteIP = net.IP(append([]byte(nil), payload[24:28]...))
				} else {
					c.LocalIP = net.IP(append([]byte(nil), payload[8:24]...))
					c.RemoteIP = net.IP(append([]byte(nil), payload[24:40]...))
				}

				low := native.Uint32(payload[44:48])
				high := native.Uint32(payload[48:52])
				c.SocketCookie = uint64(high)<<32 | uint64(low)

				connections = append(connections, c)
			}

			step := align4(length)
			if step > len(data) {
				if length == len(data) {
					break
				}
				return nil, errors.New("invalid netlink alignment")
			}
			data = data[step:]
		}
	}
}
