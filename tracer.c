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
    __u8 event_type;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, __u64);
} conn_start SEC(".maps");

static __always_inline bool should_trace(void) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    
    if (target_pid && pid != target_pid)
        return false;
    
    if (target_comm[0]) {
        char comm[16];
        bpf_get_current_comm(&comm, sizeof(comm));
        
        for (int i = 0; i < 16; i++) {
            if (comm[i] != target_comm[i])
                return false;
            if (comm[i] == '\0')
                break;
        }
    }
    
    return true;
}

SEC("kretprobe/tcp_v4_connect")
int BPF_KRETPROBE(tcp_v4_connect_exit, int ret) {
    if (ret != 0)
        return 0;
    
    if (!should_trace())
        return 0;
    
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    
    struct event *e;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 uid = bpf_get_current_uid_gid();
    
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    
    e->pid = pid;
    e->uid = uid;
    e->event_type = 0;
    e->duration_ns = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&e->sport, sk, __sk_common.skc_num);
    __u16 dport;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = __builtin_bswap16(dport);
    
    __u64 sock_ptr = (__u64)sk;
    __u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&conn_start, &sock_ptr, &ts, BPF_ANY);
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_close")
int BPF_KPROBE(tcp_close_entry, struct sock *sk) {
    if (!should_trace())
        return 0;
    
    struct event *e;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 uid = bpf_get_current_uid_gid();
    
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    
    e->pid = pid;
    e->uid = uid;
    e->event_type = 1;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&e->sport, sk, __sk_common.skc_num);
    __u16 dport;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = __builtin_bswap16(dport);
    
    __u64 sock_ptr = (__u64)sk;
    __u64 *start_ts = bpf_map_lookup_elem(&conn_start, &sock_ptr);
    if (start_ts) {
        __u64 now = bpf_ktime_get_ns();
        e->duration_ns = now - *start_ts;
        bpf_map_delete_elem(&conn_start, &sock_ptr);
    } else {
        e->duration_ns = 0;
    }
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}