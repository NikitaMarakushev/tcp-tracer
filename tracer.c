//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

const volatile __u32 target_pid = 0;
const volatile char target_comm[16] = {};

struct event {
    __u32 pid;
    __u32 uid;
    char comm[16];
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u64 duration_ns;
    __u8 event_type;  // 0 = connect, 1 = close, 2 = retransmit
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct conn_info {
    __u64 start_ns;
    __u32 pid;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, struct conn_info);
} conn_info_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64); // pid_tgid
    __type(value, struct sock *);
} connect_args SEC(".maps");

static __always_inline bool should_trace(void) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    
    if (target_pid && pid != target_pid) return false;
    
    if (target_comm[0]) {
        char c[16];
        bpf_get_current_comm(&c, sizeof(c));
        for (int i = 0; i < 16; i++) {
            if (c[i] != target_comm[i]) return false;
            if (c[i] == '\0') break;
        }
    }
    return true;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(trace_tcp_v4_connect_entry, struct sock *sk) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&connect_args, &pid_tgid, &sk, BPF_ANY);
    return 0;
}

SEC("kretprobe/tcp_v4_connect")
int BPF_KRETPROBE(trace_tcp_v4_connect_exit, int ret) {
    if (ret < 0 && ret != -115) return 0;
    
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct sock **skp = bpf_map_lookup_elem(&connect_args, &pid_tgid);
    if (!skp) return 0;
    
    struct sock *sk = *skp;
    bpf_map_delete_elem(&connect_args, &pid_tgid);
    
    if (!should_trace()) return 0;
    
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    
    e->pid = pid_tgid >> 32;
    e->uid = bpf_get_current_uid_gid();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&e->sport, sk, __sk_common.skc_num);
    __u16 dport;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = __builtin_bswap16(dport);
    
    e->event_type = 0; // CONNECT
    e->duration_ns = 0;
    
    __u64 sock_ptr = (__u64)sk;
    struct conn_info info = {};
    info.start_ns = bpf_ktime_get_ns();
    info.pid = e->pid;
    for (int i = 0; i < 16; i++) info.comm[i] = e->comm[i];
    
    bpf_map_update_elem(&conn_info_map, &sock_ptr, &info, BPF_ANY);
    bpf_ringbuf_submit(e, 0);
    return 0;
}
SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(trace_tcp_retransmit_skb, const struct sock *sk, const struct sk_buff *skb) {
    __u64 sock_ptr = (__u64)sk;
    struct conn_info *info = bpf_map_lookup_elem(&conn_info_map, &sock_ptr);
    if (!info) return 0;
    
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    
    e->pid = info->pid;
    e->uid = bpf_get_current_uid_gid();
    for (int i = 0; i < 16; i++) e->comm[i] = info->comm[i];
    
    BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&e->sport, sk, __sk_common.skc_num);
    __u16 dport;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = __builtin_bswap16(dport);
    
    e->event_type = 2; // RETRANS
    e->duration_ns = 0;
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_close")
int BPF_KPROBE(trace_tcp_close, struct sock *sk) {
    __u64 sock_ptr = (__u64)sk;
    struct conn_info *info = bpf_map_lookup_elem(&conn_info_map, &sock_ptr);
    if (!info) return 0;
    
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    
    e->pid = info->pid;
    e->uid = bpf_get_current_uid_gid();
    for (int i = 0; i < 16; i++) e->comm[i] = info->comm[i];
    
    BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&e->sport, sk, __sk_common.skc_num);
    __u16 dport;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = __builtin_bswap16(dport);
    
    e->duration_ns = bpf_ktime_get_ns() - info->start_ns;
    e->event_type = 1; // CLOSE
    
    bpf_map_delete_elem(&conn_info_map, &sock_ptr);
    bpf_ringbuf_submit(e, 0);
    return 0;
}