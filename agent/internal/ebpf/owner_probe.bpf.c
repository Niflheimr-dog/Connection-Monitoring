#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

SEC("fentry/tcp_v4_connect")
int BPF_PROG(test_tcp_connect, struct sock *sk)
{
    return 0;
}
