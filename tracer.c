//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2

char LICENSE[] SEC("license") = "GPL";

const volatile __u32 target_pid = 0;
const volatile char target_comm[16] = {};

__u64 lost_events = 0;

enum { EV_CONNECT, EV_CLOSE, EV_RETRANS, EV_FAILED, EV_ACCEPT };

struct event {
    __u64 duration_ns;
    __u64 bytes_acked;
    __u64 bytes_received;
    __u32 pid;
    __u32 uid;
    __u32 saddr;
    __u32 daddr;
    __u32 srtt_us;
    __u32 cwnd;
    __u32 total_retrans;
    __u16 sport;
    __u16 dport;
    __u8 event_type;
    char comm[16];
};

struct conn_info {
    __u64 start_ns;
    __u32 pid;
    __u32 uid;
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, struct conn_info);
} conn_info_map SEC(".maps");

static __always_inline bool should_trace(void) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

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

static __always_inline void save_addrs(struct conn_info *info, const struct sock *sk) {
    __u32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    __u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);

    if (saddr) info->saddr = saddr;
    if (sport) info->sport = sport;
    info->daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    info->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
}

static __always_inline void emit(const struct sock *sk, const struct conn_info *info, __u8 type) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&lost_events, 1);
        return;
    }

    const struct tcp_sock *tp = (const struct tcp_sock *)sk;

    e->duration_ns = bpf_ktime_get_ns() - info->start_ns;
    e->bytes_acked = BPF_CORE_READ(tp, bytes_acked);
    e->bytes_received = BPF_CORE_READ(tp, bytes_received);
    e->pid = info->pid;
    e->uid = info->uid;
    e->saddr = info->saddr;
    e->daddr = info->daddr;
    e->srtt_us = BPF_CORE_READ(tp, srtt_us) >> 3;
    e->cwnd = BPF_CORE_READ(tp, snd_cwnd);
    e->total_retrans = BPF_CORE_READ(tp, total_retrans);
    e->sport = info->sport;
    e->dport = info->dport;
    e->event_type = type;
    __builtin_memcpy(e->comm, info->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
}

static __always_inline bool is_ipv4(const struct sock *sk) {
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family == AF_INET) return true;
    return family == 10 && BPF_CORE_READ(sk, __sk_common.skc_daddr) != 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(trace_set_state, const struct sock *sk, const int oldstate, const int newstate) {
    if (!is_ipv4(sk)) return 0;
    if (BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP) return 0;

    __u64 key = (__u64)sk;

    if (newstate == TCP_SYN_SENT) {
        if (!should_trace()) return 0;

        struct conn_info info = {};
        info.start_ns = bpf_ktime_get_ns();
        info.pid = bpf_get_current_pid_tgid() >> 32;
        info.uid = bpf_get_current_uid_gid();
        bpf_get_current_comm(&info.comm, sizeof(info.comm));
        save_addrs(&info, sk);
        bpf_map_update_elem(&conn_info_map, &key, &info, BPF_ANY);
        return 0;
    }

    struct conn_info *info = bpf_map_lookup_elem(&conn_info_map, &key);
    if (!info) return 0;

    if (newstate == TCP_ESTABLISHED) {
        save_addrs(info, sk);
        emit(sk, info, EV_CONNECT);
    } else if (newstate == TCP_CLOSE) {
        emit(sk, info, oldstate == TCP_SYN_SENT ? EV_FAILED : EV_CLOSE);
        bpf_map_delete_elem(&conn_info_map, &key);
    }
    return 0;
}

SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(trace_tcp_retransmit_skb, const struct sock *sk, const struct sk_buff *skb) {
    __u64 key = (__u64)sk;
    struct conn_info *info = bpf_map_lookup_elem(&conn_info_map, &key);
    if (!info) return 0;

    save_addrs(info, sk);
    emit(sk, info, EV_RETRANS);
    return 0;
}

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(trace_accept, struct sock *sk) {
    if (!sk || !is_ipv4(sk) || !should_trace()) return 0;
    if (BPF_CORE_READ(sk, __sk_common.skc_state) == TCP_CLOSE) return 0;

    __u64 key = (__u64)sk;
    struct conn_info info = {};
    info.start_ns = bpf_ktime_get_ns();
    info.pid = bpf_get_current_pid_tgid() >> 32;
    info.uid = bpf_get_current_uid_gid();
    bpf_get_current_comm(&info.comm, sizeof(info.comm));
    save_addrs(&info, sk);

    bpf_map_update_elem(&conn_info_map, &key, &info, BPF_ANY);
    emit(sk, &info, EV_ACCEPT);
    return 0;
}
