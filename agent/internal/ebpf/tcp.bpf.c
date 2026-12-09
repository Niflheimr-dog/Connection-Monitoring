#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct tcp_event {
    __u64 timestamp_ns;
    __u64 socket_id;

    __u32 pid;
    __u32 tid;

    __u32 old_state;
    __u32 new_state;

    __u16 family;
    __u16 sport;
    __u16 dport;
    __u16 padding;

    __u8 saddr[16];
    __u8 daddr[16];

    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

SEC("tracepoint/sock/inet_sock_set_state")
int handle_tcp_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
    if (ctx->protocol != 6)
        return 0;

    struct tcp_event *event;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);

    if (!event)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();

    event->timestamp_ns = bpf_ktime_get_ns();
    event->socket_id = (__u64)ctx->skaddr;

    event->pid = pid_tgid >> 32;
    event->tid = (__u32)pid_tgid;

    event->old_state = ctx->oldstate;
    event->new_state = ctx->newstate;

    event->family = ctx->family;
    event->sport = ctx->sport;
    event->dport = ctx->dport;
    event->padding = 0;

    __builtin_memset(event->saddr, 0, sizeof(event->saddr));
    __builtin_memset(event->daddr, 0, sizeof(event->daddr));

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
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    bpf_ringbuf_submit(event, 0);

    return 0;
}
