#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

struct owner_info {
    __u32 pid;
    __u32 tid;
    __u64 timestamp_ns;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct owner_info);
} socket_owners SEC(".maps");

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
        &owner.comm,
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
