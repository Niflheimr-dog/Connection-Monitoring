package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"net-monitor-agent/internal/connections"
	"net-monitor-agent/internal/inetdiag"
	"net-monitor-agent/internal/procfs"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "snapshot":
		if len(os.Args) != 2 {
			usage()
			os.Exit(2)
		}
		if err := runSnapshot(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

	case "watch":
		flags := flag.NewFlagSet("watch", flag.ExitOnError)
		interval := flags.Duration("interval", 5*time.Second, "snapshot interval")
		flags.Parse(os.Args[2:])

		if flags.NArg() != 0 || *interval < time.Second {
			fmt.Fprintln(os.Stderr, "interval must be >= 1s and no extra arguments are allowed")
			os.Exit(2)
		}

		runWatch(*interval)

	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr,
		"Usage:\n  %s snapshot\n  %s watch --interval 5s\n",
		os.Args[0], os.Args[0],
	)
}

func collect() ([]inetdiag.Connection, map[uint32][]procfs.Process, error) {
	sockets, err := inetdiag.Snapshot()
	if err != nil {
		return nil, nil, err
	}

	owners, err := procfs.FindSocketOwners()
	if err != nil {
		return nil, nil, err
	}

	return sockets, owners, nil
}

func runSnapshot() error {
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}

	sockets, owners, err := collect()
	if err != nil {
		return err
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "HOST\tPID\tPROCESS\tLOCAL ADDRESS\tREMOTE ADDRESS\tSTATE\tINODE\tCOOKIE")
	for _, c := range sockets {
		pid, process := ownerText(owners[c.Inode])

		fmt.Fprintf(
			w,
			"%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n",
			hostname,
			pid,
			process,
			address(c.LocalIP, c.LocalPort),
			address(c.RemoteIP, c.RemotePort),
			c.State,
			c.Inode,
			c.SocketCookie,
		)
	}

	w.Flush()
	fmt.Printf("\nTotal TCP sockets: %d\n", len(sockets))
	return nil
}

func runWatch(interval time.Duration) {
	engine := connections.NewEngine()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	fmt.Printf("Network Monitor Agent v0.2 | Watch Mode | Interval: %s\n", interval)
	fmt.Println("Press Ctrl+C to stop.")

	// Collect immediately, then continue periodically.
	observe := func() {
		started := time.Now()

		sockets, owners, err := collect()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s ERROR %v\n",
				time.Now().Format(time.RFC3339), err)
			return
		}

		events := engine.Update(sockets, owners)

		for _, event := range events {
			c := event.Entry.Connection
			pid, process := ownerText(event.Entry.Owners)

			fmt.Printf(
				"%s %-12s PID=%s PROCESS=%s %s -> %s STATE=%s INODE=%d\n",
				time.Now().Format(time.RFC3339),
				event.Type,
				pid,
				process,
				address(c.LocalIP, c.LocalPort),
				address(c.RemoteIP, c.RemotePort),
				c.State,
				c.Inode,
			)
		}

		fmt.Printf(
			"%s SCAN sockets=%d events=%d elapsed=%s\n",
			time.Now().Format(time.RFC3339),
			len(sockets),
			len(events),
			time.Since(started).Round(time.Millisecond),
		)
	}

	observe()

	for {
		select {
		case <-ticker.C:
			observe()

		case sig := <-signals:
			fmt.Printf("\nReceived %s, stopping agent.\n", sig)
			return
		}
	}
}

func address(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), fmt.Sprint(port))
}

func ownerText(owners []procfs.Process) (string, string) {
	if len(owners) == 0 {
		return "-", "-"
	}

	pids := make([]string, 0, len(owners))
	names := make([]string, 0, len(owners))

	for _, owner := range owners {
		pids = append(pids, fmt.Sprint(owner.PID))
		names = append(names, owner.Name)
	}

	return strings.Join(pids, ","), strings.Join(names, ",")
}
