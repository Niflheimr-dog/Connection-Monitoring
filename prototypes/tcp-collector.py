#!/usr/bin/env python3

import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request
import urllib.error

BPFTRACE_SCRIPT = "/opt/net-monitor/ebpf/tcp-monitor.bt"
OTLP_ENDPOINT = "http://127.0.0.1:4318/v1/logs"
HOSTNAME = socket.gethostname()

PATTERN = re.compile(
    r"^(INBOUND|OUTBOUND)\s*\|\s*"
    r"PID=(\d+)\s*\|\s*"
    r"PROCESS=(\S+)\s*\|\s*"
    r"([\d.]+):(\d+)\s*->\s*"
    r"([\d.]+):(\d+)\s*\|\s*"
    r"(ESTABLISHED|ACCEPTED)$"
)

running = True
process = None


def stop_handler(signum, frame):
    global running

    running = False

    if process and process.poll() is None:
        process.terminate()


signal.signal(signal.SIGINT, stop_handler)
signal.signal(signal.SIGTERM, stop_handler)


def send_event(event):
    timestamp = str(time.time_ns())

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
        f"TCP {event['direction']} "
        f"{event['process']} "
        f"{event['source_ip']}:{event['source_port']} -> "
        f"{event['destination_ip']}:{event['destination_port']} "
        f"{event['state']}"
    )

    payload = {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": {
                                "stringValue": "network-monitor"
                            }
                        },
                        {
                            "key": "host.name",
                            "value": {
                                "stringValue": HOSTNAME
                            }
                        }
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": {
                            "name": "ebpf-tcp-collector"
                        },
                        "logRecords": [
                            {
                                "timeUnixNano": timestamp,
                                "severityText": "INFO",
                                "body": {
                                    "stringValue": message
                                },
                                "attributes": attributes
                            }
                        ]
                    }
                ]
            }
        ]
    }

    data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        OTLP_ENDPOINT,
        data=data,
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status == 200

    except (urllib.error.URLError, TimeoutError) as error:
        print(f"[ERROR] OTLP: {error}", file=sys.stderr)
        return False

def main():
    global process

    print(f"[INFO] Host: {HOSTNAME}", flush=True)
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

            match = PATTERN.match(line)

            if not match:
                if line:
                    print(f"[BPFTRACE] {line}", flush=True)
                continue

            (
                direction,
                pid,
                process_name,
                source_ip,
                source_port,
                destination_ip,
                destination_port,
                state
            ) = match.groups()

            event = {
                "host": HOSTNAME,
                "direction": direction,
                "pid": int(pid),
                "process": process_name,
                "source_ip": source_ip,
                "source_port": int(source_port),
                "destination_ip": destination_ip,
                "destination_port": int(destination_port),
                "protocol": "TCP",
                "state": state
            }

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
