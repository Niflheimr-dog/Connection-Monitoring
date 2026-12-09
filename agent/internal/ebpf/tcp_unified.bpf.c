#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define EVENT_TCP_STATE        1
#define EVENT_OWNER_DISCOVERED 2
#define EVENT_SOCKET_DESTROYED 3

#define OWNER_UNKNOWN 0
#define OWNER_CONNECT 1
#define OWNER_ACCEPT  2

#define TCP_CLOSE 7

struct owner_info {
    __u32 pid;
    __u32 tid;
    __u64 timestamp_ns;
    __u32 source;
    __u32 padding;
    char comm[16];
    __u32 uid;
    __u32 euid;
    __u32 login_uid;
    __u32 audit_session_id;
};

struct tcp_event {
    __u64 timestamp_ns;
    __u64 socket_id;

    __u32 event_type;
    __u32 owner_source;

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
    __u32 owner_uid;
    __u32 owner_euid;
    __u32 owner_login_uid;
    __u32 owner_audit_session_id;
};

/* Shared owner map */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct owner_info);
} socket_owners SEC(".maps");

/* Shared event stream */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");


static __always_inline void capture_identity(struct owner_info *owner)
{
    /* bpf_get_current_task (helper #35) instead of bpf_get_current_task_btf
     * (#158, kernel 5.11+): all field access below goes through BPF_CORE_READ,
     * which works with a plain pointer — keeps 5.4/5.10-era kernels loadable. */
    struct task_struct *task = (void *)bpf_get_current_task();
    __u32 value;

    owner->uid = (__u32)-1;
    owner->euid = (__u32)-1;
    owner->login_uid = (__u32)-1;
    owner->audit_session_id = (__u32)-1;

    if (BPF_CORE_READ_INTO(&value, task, cred, uid.val) == 0)
        owner->uid = value;
    if (BPF_CORE_READ_INTO(&value, task, cred, euid.val) == 0)
        owner->euid = value;
    if (bpf_core_field_exists(task->loginuid.val)) {
        if (BPF_CORE_READ_INTO(&value, task, loginuid.val) == 0)
            owner->login_uid = value;
    }
    if (bpf_core_field_exists(task->sessionid)) {
        if (BPF_CORE_READ_INTO(&value, task, sessionid) == 0)
            owner->audit_session_id = value;
    }
}

static __always_inline void fill_current(
    struct tcp_event *event
)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    event->current_pid = pid_tgid >> 32;
    event->current_tid = (__u32)pid_tgid;

    bpf_get_current_comm(
        event->current_comm,
        sizeof(event->current_comm)
    );
}


static __always_inline void fill_owner(
    struct tcp_event *event,
    const struct owner_info *owner
)
{
    event->owner_source = owner->source;
    event->owner_pid = owner->pid;
    event->owner_tid = owner->tid;
    event->owner_timestamp_ns = owner->timestamp_ns;
    event->owner_uid = owner->uid;
    event->owner_euid = owner->euid;
    event->owner_login_uid = owner->login_uid;
    event->owner_audit_session_id = owner->audit_session_id;

    __builtin_memcpy(
        event->owner_comm,
        owner->comm,
        sizeof(event->owner_comm)
    );
}


/*
 * Emit an event when a socket owner becomes known.
 *
 * This is particularly important for accepted sockets:
 * TCP ESTABLISHED may happen before accept().
 */
static __always_inline void emit_owner_event(
    __u64 socket_id,
    const struct owner_info *owner
)
{
    struct tcp_event *event = bpf_ringbuf_reserve(
        &events,
        sizeof(struct tcp_event),
        0
    );

    if (!event)
        return;

    __builtin_memset(event, 0, sizeof(*event));
    event->owner_uid = (__u32)-1;
    event->owner_euid = (__u32)-1;
    event->owner_login_uid = (__u32)-1;
    event->owner_audit_session_id = (__u32)-1;

    event->timestamp_ns = bpf_ktime_get_ns();
    event->socket_id = socket_id;
    event->event_type = EVENT_OWNER_DISCOVERED;

    fill_current(event);
    fill_owner(event, owner);

    bpf_ringbuf_submit(event, 0);
}


/*
 * Outbound IPv4 attribution.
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
    owner.source = OWNER_CONNECT;

    bpf_get_current_comm(
        owner.comm,
        sizeof(owner.comm)
    );

    capture_identity(&owner);

    long ret = bpf_map_update_elem(
        &socket_owners,
        &socket_id,
        &owner,
        BPF_NOEXIST
    );

    if (ret == 0)
        emit_owner_event(socket_id, &owner);

    return 0;
}

/*
 * Outbound IPv6 attribution.
 */
SEC("fentry/tcp_v6_connect")
int BPF_PROG(track_tcp_v6_connect, struct sock *sk)
{
    __u64 socket_id = (__u64)sk;
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    struct owner_info owner = {};

    owner.pid = pid_tgid >> 32;
    owner.tid = (__u32)pid_tgid;
    owner.timestamp_ns = bpf_ktime_get_ns();
    owner.source = OWNER_CONNECT;

    bpf_get_current_comm(
        owner.comm,
        sizeof(owner.comm)
    );

    capture_identity(&owner);

    long ret = bpf_map_update_elem(
        &socket_owners,
        &socket_id,
        &owner,
        BPF_NOEXIST
    );

    if (ret == 0)
        emit_owner_event(socket_id, &owner);

    return 0;
}

/*
 * Inbound attribution.
 *
 * Read the accepted socket from the function return value
 * without depending on the inet_csk_accept argument signature.
 */
SEC("kretprobe/inet_csk_accept")
int track_tcp_accept(struct pt_regs *ctx)
{
    struct sock *accepted_sk = (struct sock *)PT_REGS_RC(ctx);

    if (!accepted_sk)
        return 0;

    __u64 socket_id = (__u64)accepted_sk;
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    struct owner_info owner = {};

    owner.pid = pid_tgid >> 32;
    owner.tid = (__u32)pid_tgid;
    owner.timestamp_ns = bpf_ktime_get_ns();
    owner.source = OWNER_ACCEPT;

    bpf_get_current_comm(
        owner.comm,
        sizeof(owner.comm)
    );

    capture_identity(&owner);

    long ret = bpf_map_update_elem(
        &socket_owners,
        &socket_id,
        &owner,
        BPF_NOEXIST
    );

    if (ret == 0)
        emit_owner_event(socket_id, &owner);

    return 0;
}


/*
 * TCP lifecycle.
 */
SEC("tracepoint/sock/inet_sock_set_state")
int handle_tcp_state(
    struct trace_event_raw_inet_sock_set_state *ctx
)
{
    if (ctx->protocol != 6)
        return 0;

    struct tcp_event *event = bpf_ringbuf_reserve(
        &events,
        sizeof(struct tcp_event),
        0
    );

    if (!event)
        return 0;

    __builtin_memset(event, 0, sizeof(*event));
    event->owner_uid = (__u32)-1;
    event->owner_euid = (__u32)-1;
    event->owner_login_uid = (__u32)-1;
    event->owner_audit_session_id = (__u32)-1;

    event->timestamp_ns = bpf_ktime_get_ns();
    event->socket_id = (__u64)ctx->skaddr;
    event->event_type = EVENT_TCP_STATE;

    event->old_state = ctx->oldstate;
    event->new_state = ctx->newstate;

    event->family = ctx->family;
    event->sport = ctx->sport;
    event->dport = ctx->dport;

    fill_current(event);

    __u64 socket_id = event->socket_id;

    struct owner_info *owner = bpf_map_lookup_elem(
        &socket_owners,
        &socket_id
    );

    if (owner)
        fill_owner(event, owner);

    if (ctx->family == 2) {
        bpf_probe_read_kernel(
            event->saddr, 4, ctx->saddr
        );

        bpf_probe_read_kernel(
            event->daddr, 4, ctx->daddr
        );
    } else if (ctx->family == 10) {
        bpf_probe_read_kernel(
            event->saddr, 16, ctx->saddr_v6
        );

        bpf_probe_read_kernel(
            event->daddr, 16, ctx->daddr_v6
        );
    }

    bpf_ringbuf_submit(event, 0);

    return 0;
}


/*
 * TCP socket destruction.
 * Notify userspace and remove the owner from the BPF map.
 */
SEC("fentry/inet_csk_destroy_sock")
int BPF_PROG(track_tcp_destroy, struct sock *sk)
{
    __u64 socket_id = (__u64)sk;

    struct tcp_event *event = bpf_ringbuf_reserve(
        &events,
        sizeof(struct tcp_event),
        0
    );

    if (event) {
        __builtin_memset(event, 0, sizeof(*event));
        event->owner_uid = (__u32)-1;
        event->owner_euid = (__u32)-1;
        event->owner_login_uid = (__u32)-1;
        event->owner_audit_session_id = (__u32)-1;

        event->timestamp_ns = bpf_ktime_get_ns();
        event->socket_id = socket_id;
        event->event_type = EVENT_SOCKET_DESTROYED;

        fill_current(event);

        struct owner_info *owner = bpf_map_lookup_elem(
            &socket_owners,
            &socket_id
        );

        if (owner)
            fill_owner(event, owner);

        bpf_ringbuf_submit(event, 0);
    }

    bpf_map_delete_elem(
        &socket_owners,
        &socket_id
    );

    return 0;
}
