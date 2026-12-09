#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

/*
 * Information about a process that accepted
 * an incoming TCP connection.
 */
struct accept_event {
    __u64 timestamp_ns;
    __u64 socket_id;

    __u32 pid;
    __u32 tid;

    char comm[16];
};

/*
 * Ring buffer for accepted TCP connections.
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

/*
 * inet_csk_accept returns a pointer to
 * the accepted struct sock.
 *
 * This is an initial attribution experiment.
 */
SEC("fexit/inet_csk_accept")
int BPF_PROG(
    trace_tcp_accept,
    struct sock *sk,
    void *arg,
    struct sock *accepted_sk
)
{
    if (!accepted_sk)
        return 0;

    struct accept_event *event;

    event = bpf_ringbuf_reserve(
        &events,
        sizeof(*event),
        0
    );

    if (!event)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();

    event->timestamp_ns = bpf_ktime_get_ns();
    event->socket_id = (__u64)accepted_sk;

    event->pid = pid_tgid >> 32;
    event->tid = (__u32)pid_tgid;

    bpf_get_current_comm(
        event->comm,
        sizeof(event->comm)
    );

    bpf_ringbuf_submit(event, 0);

    return 0;
}
