#!/usr/bin/env python3

import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

BPFTRACE_SCRIPT = "/opt/net-monitor/ebpf/tcp-monitor-v2.bt"
OTLP_ENDPOINT = "http://127.0.0.1:4318/v1/logs"

HOSTNAME = socket.gethostname()
SESSION_ID = uuid.uuid4().hex[:12]

# Соответствие адреса сокета уникальному Connection ID
connections = {}
sequence = 0
running = True
process = None

PATTERN_OPEN = re.compile(
    r"^(CONNECTED|ACCEPTED)\s*\|\s*"
    r"SOCKET=(0x[0-9a-fA-F]+)\s*\|\s*"
    r"PID=(\d+)\s*\|\s*"
    r"PROCESS=(.*?)\s*\|\s*"
    r"([\d.]+):(\d+)\s*->\s*"
    r"([\d.]+):(\d+)\s*\|\s*"
    r"ESTABLISHED$"
)

PATTERN_CLOSE = re.compile(
    r"^CLOSED\s*\|\s*"
    r"SOCKET=(0x[0-9a-fA-F]+)\s*\|\s*"
    r"PID=(\d+)\s*\|\s*"
    r"PROCESS=(.*?)\s*\|\s*"
    r"DURATION_MS=(\d+)\s*\|\s*"
    r"([\d.]+):(\d+)\s*->\s*"
    r"([\d.]+):(\d+)$"
)


def stop_handler(signum, frame):
    global running
    running = False

    if process and process.poll() is None:
        process.terminate()


signal.signal(signal.SIGINT, stop_handler)
signal.signal(signal.SIGTERM, stop_handler)


def send_event(event):
    attributes = []

    for key, value in event.items():
        if isinstance(value, int):
            otlp_value = {"intValue": str(value)}
        else:
            otlp_value = {"stringValue": str(value)}

        attributes.append({
            "key": key,
            "value": otlp_value
        })

    message = (
        f"TCP {event['event_type']} "
        f"{event['process']} "
        f"{event['source_ip']}:{event['source_port']} -> "
        f"{event['destination_ip']}:{event['destination_port']} "
        f"{event['state']}"
    )

    payload = {
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    {
                        "key": "service.name",
                        "value": {"stringValue": "network-monitor"}
                    },
                    {
                        "key": "host.name",
                        "value": {"stringValue": HOSTNAME}
                    }
                ]
            },
            "scopeLogs": [{
                "scope": {"name": "ebpf-tcp-collector-v2"},
                "logRecords": [{
                    "timeUnixNano": str(time.time_ns()),
                    "severityText": "INFO",
                    "body": {"stringValue": message},
                    "attributes": attributes
                }]
            }]
        }]
    }

    request = urllib.request.Request(
        OTLP_ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return 200 <= response.status < 300
    except (urllib.error.URLError, TimeoutError) as error:
        print(f"[ERROR] OTLP: {error}", file=sys.stderr, flush=True)
        return False


def parse_event(line):
    global sequence

    match = PATTERN_OPEN.match(line)

    if match:
        (
            event_type, socket_id, pid, process_name,
            source_ip, source_port,
            destination_ip, destination_port
        ) = match.groups()

        sequence += 1
        connection_id = f"{HOSTNAME}:{SESSION_ID}:{sequence:08d}"

        connections[socket_id] = connection_id

        return {
            "host": HOSTNAME,
            "connection_id": connection_id,
            "socket_id": socket_id,
            "event_type": "OPEN",
            "direction": "OUTBOUND" if event_type == "CONNECTED" else "INBOUND",
            "pid": int(pid),
            "process": process_name,
            "source_ip": source_ip,
            "source_port": int(source_port),
            "destination_ip": destination_ip,
            "destination_port": int(destination_port),
            "protocol": "TCP",
            "state": "ESTABLISHED"
        }

    match = PATTERN_CLOSE.match(line)

    if match:
        (
            socket_id, pid, process_name, duration_ms,
            source_ip, source_port,
            destination_ip, destination_port
        ) = match.groups()

        connection_id = connections.pop(socket_id, None)

        if connection_id is None:
            print(f"[WARN] Unmatched CLOSED: {socket_id}", flush=True)
            return None

        return {
            "host": HOSTNAME,
            "connection_id": connection_id,
            "socket_id": socket_id,
            "event_type": "CLOSE",
            "pid": int(pid),
            "process": process_name,
            "source_ip": source_ip,
            "source_port": int(source_port),
            "destination_ip": destination_ip,
            "destination_port": int(destination_port),
            "protocol": "TCP",
            "state": "CLOSED",
            "duration_ms": int(duration_ms)
        }

    return None


def main():
    global process

    print(f"[INFO] Host: {HOSTNAME}", flush=True)
    print(f"[INFO] Session: {SESSION_ID}", flush=True)
    print(f"[INFO] OTLP: {OTLP_ENDPOINT}", flush=True)

    process = subprocess.Popen(
        ["bpftrace", BPFTRACE_SCRIPT],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env={**os.environ, "BPFTRACE_STRLEN": "256"}
    )

    try:
        for line in process.stdout:
            if not running:
                break

            line = line.strip()
            event = parse_event(line)

            if event is None:
                if line:
                    print(f"[BPFTRACE] {line}", flush=True)
                continue

            print(f"[EVENT] {json.dumps(event)}", flush=True)

            if send_event(event):
                print("[OTLP] Sent successfully", flush=True)

    finally:
        if process.poll() is None:
            process.terminate()

        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


if __name__ == "__main__":
    main()
