# Net Monitor — Docker host inventory (pilot)

Extract at `/opt/net-monitor/agent`, with the Go module rooted there.

Files:
- `internal/hostinventory/docker.go`: read-only Docker Engine API over local unix socket, returns `[]Container{container_id,name,network,ip}`; returns empty list if Docker socket not installed.
- `internal/hostinventory/docker_test.go`: tests missing socket and simulated Docker daemon.
- `cmd/docker-inventory-check/main.go`: manual probe, JSON stdout; does not change the system.

After extraction:

```bash
go test -race ./internal/hostinventory
go run ./cmd/docker-inventory-check
```

The package is NOT yet integrated into the running agent or Active State. No services should be restarted at this stage.

Security: Access to `/var/run/docker.sock` grants extensive Docker administrative privileges. The existing root agent can access it, but never mount/pass the socket into central Docker containers or expose it via TCP. The scanner itself only issues GET /containers/json?all=0.
