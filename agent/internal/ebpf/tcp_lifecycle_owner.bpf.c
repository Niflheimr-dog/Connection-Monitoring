#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

/*
 * Information about the process that initiated
 * an outgoing TCP connection.
 */
struct owner_info {
    __u32 pid;
    __u32 tid;
    __u64 timestamp_ns;
    char comm[16];
};

/*
 * TCP lifecycle event sent to userspace.
 */
struct tcp_event {
    __u64 timestamp_ns;
    __u64 socket_id;

    __u32 owner_pid;
    __u32 owner_tid;

    __u32 current_pid;
    __u32 current_tid;

    __u32 old_state;
    __u32 new_state;

    __u16 family;
    __u16 sport;
    __u16 dport;
    __u16 padding;

    __u8 saddr[16];
    __u8 daddr[16];

    char owner_comm[16];
    char current_comm[16];

    __u64 owner_timestamp_ns;
};

/*
 * Socket pointer -> initiating process.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);

    __type(key, __u64);
    __type(value, struct owner_info);
} socket_owners SEC(".maps");

/*
 * TCP events ring buffer.
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");


/*
 * Track outgoing IPv4 TCP connections.
 */
SEC("fentry/tcp_v4_connect")
int BPF_PROG(track_tcp_connect, struct sock *sk)
{
    __u64 socket_id = (__u64)sk;
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    struct owner_info owner = {};

    owner.pid = pid_tgid >> 32;
    owner.tid = (__u32)pid_tgid;
    owner.timestamp_ns = bpf_ktime_get_ns();

    bpf_get_current_comm(
        owner.comm,
        sizeof(owner.comm)
    );

    bpf_map_update_elem(
        &socket_owners,
        &socket_id,
        &owner,
        BPF_ANY
    );

    return 0;
}


/*
 * Capture TCP state transitions.
 */
SEC("tracepoint/sock/inet_sock_set_state")
int handle_tcp_state(
    struct trace_event_raw_inet_sock_set_state *ctx
)
{
    if (ctx->protocol != 6)
        return 0;

    struct tcp_event *event;

    event = bpf_ringbuf_reserve(
        &events,
        sizeof(*event),
        0
    );

    if (!event)
        return 0;

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = bpf_ktime_get_ns();
    event->socket_id = (__u64)ctx->skaddr;

    event->old_state = ctx->oldstate;
    event->new_state = ctx->newstate;

    event->family = ctx->family;
    event->sport = ctx->sport;
    event->dport = ctx->dport;

    /*
     * Current execution context.
     */
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    event->current_pid = pid_tgid >> 32;
    event->current_tid = (__u32)pid_tgid;

    bpf_get_current_comm(
        event->current_comm,
        sizeof(event->current_comm)
    );

    /*
     * Original connection initiator.
     */
    __u64 socket_id = event->socket_id;

    struct owner_info *owner = bpf_map_lookup_elem(
        &socket_owners,
        &socket_id
    );

    if (owner) {
        event->owner_pid = owner->pid;
        event->owner_tid = owner->tid;

        event->owner_timestamp_ns =
            owner->timestamp_ns;

        __builtin_memcpy(
            event->owner_comm,
            owner->comm,
            sizeof(event->owner_comm)
        );
    }

    /*
     * IPv4 / IPv6 addresses.
     */
    if (ctx->family == 2) {
        bpf_probe_read_kernel(
            event->saddr,
            4,
            ctx->saddr
        );

        bpf_probe_read_kernel(
            event->daddr,
            4,
            ctx->daddr
        );
    } else if (ctx->family == 10) {
        bpf_probe_read_kernel(
            event->saddr,
            16,
            ctx->saddr_v6
        );

        bpf_probe_read_kernel(
            event->daddr,
            16,
            ctx->daddr_v6
        );
    }

    /*
     * Remove owner information on TCP CLOSE.
     *
     * Prototype cleanup only:
     * TCP CLOSE does not always mean the
     * socket object has been freed.
     */
    if (ctx->newstate == 7) {
        bpf_map_delete_elem(
            &socket_owners,
            &socket_id
        );
    }

    bpf_ringbuf_submit(event, 0);

    return 0;
}


