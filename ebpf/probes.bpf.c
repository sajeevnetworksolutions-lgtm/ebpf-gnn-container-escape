// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * eBPF-GNN: In-Kernel Telemetry Engine for Container Escape & Privilege Escalation Detection
 * Captures fine-grained syscall provenance telemetry with sub-2% CPU overhead.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "probes.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* High-throughput lockless Ring Buffer map (4 MB shared buffer) */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

/* Per-CPU telemetry counters for submitted vs dropped ringbuf events */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} telemetry_stats SEC(".maps");

/* Global monotonic sequence counter (single-entry array for atomic increment) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} seq_counter SEC(".maps");

/* Monitored Host Namespaces Map (to identify host namespace inodes) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);   /* Namespace Inode */
    __type(value, __u8);  /* 1 = Host Namespace */
} host_ns_map SEC(".maps");

static __always_inline void inc_stat(__u32 idx) {
    __u64 *cnt = bpf_map_lookup_elem(&telemetry_stats, &idx);
    if (cnt) {
        (*cnt)++;
    }
}

static __always_inline __u32 next_seq(void) {
    __u32 key = 0;
    __u32 *val = bpf_map_lookup_elem(&seq_counter, &key);
    if (!val) {
        return 0;
    }
    return __sync_fetch_and_add(val, 1) + 1;
}

/* Reserve an event slot and track drops if ringbuf is saturated */
static __always_inline struct sys_event_t *reserve_event(void) {
    struct sys_event_t *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        inc_stat(STAT_EVENTS_DROPPED);
        return NULL;
    }
    __builtin_memset(event, 0, sizeof(*event));
    return event;
}

/* Submit event and increment submitted counter */
static __always_inline void submit_event(struct sys_event_t *event) {
    inc_stat(STAT_EVENTS_SUBMITTED);
    bpf_ringbuf_submit(event, 0);
}

/* Helper to populate common process, capability, cgroup, and namespace fields */
static __always_inline void fill_common_fields(struct sys_event_t *event, __u16 event_type) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();

    event->timestamp_ns = bpf_ktime_get_ns();
    event->cgroup_id = bpf_get_current_cgroup_id();
    event->pid = (__u32)(pid_tgid >> 32);   /* Host TGID (userspace PID) */
    event->tgid = (__u32)pid_tgid;          /* Kernel thread ID */
    event->uid = (__u32)uid_gid;
    event->gid = (__u32)(uid_gid >> 32);
    event->event_type = event_type;
    event->seq_no = next_seq();

    /* Extract effective capabilities safely across kernel 5.x (cap[2]) and 6.3+ (val) */
    const struct cred *cred = BPF_CORE_READ(task, cred);
    if (cred) {
        if (bpf_core_field_exists(cred->cap_effective.val)) {
            event->cap_effective = BPF_CORE_READ(cred, cap_effective.val);
        } else {
            __u32 c0 = BPF_CORE_READ(cred, cap_effective.cap[0]);
            __u32 c1 = BPF_CORE_READ(cred, cap_effective.cap[1]);
            event->cap_effective = ((__u64)c1 << 32) | (__u64)c0;
        }
    }

    /* Extract Parent TGID */
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    if (parent) {
        event->ppid = BPF_CORE_READ(parent, tgid);
    }

    /* Extract Namespace Inodes */
    struct nsproxy *nsproxy = BPF_CORE_READ(task, nsproxy);
    if (nsproxy) {
        struct mnt_namespace *mnt_ns = BPF_CORE_READ(nsproxy, mnt_ns);
        struct pid_namespace *pid_ns = BPF_CORE_READ(nsproxy, pid_ns_for_children);
        struct net *net_ns = BPF_CORE_READ(nsproxy, net_ns);

        if (mnt_ns) event->mnt_ns_id = BPF_CORE_READ(mnt_ns, ns.inum);
        if (pid_ns) event->pid_ns_id = BPF_CORE_READ(pid_ns, ns.inum);
        if (net_ns) event->net_ns_id = BPF_CORE_READ(net_ns, ns.inum);
    }

    bpf_get_current_comm(&event->comm, sizeof(event->comm));
}

/* Tracepoint: sys_enter_setns (Detects namespace switching / escape to host) */
SEC("tp/syscalls/sys_enter_setns")
int trace_sys_enter_setns(struct trace_event_raw_sys_enter *ctx) {
    struct sys_event_t *event = reserve_event();
    if (!event) return 0;

    fill_common_fields(event, EVENT_TYPE_SETNS);

    int fd = (int)ctx->args[0];
    int nstype = (int)ctx->args[1];
    event->sub_type = (__u16)nstype;
    event->flags = (__u32)fd;

    submit_event(event);
    return 0;
}

/* Tracepoint: sys_enter_execve (Tracks process binary and shell execution) */
SEC("tp/syscalls/sys_enter_execve")
int trace_sys_enter_execve(struct trace_event_raw_sys_enter *ctx) {
    struct sys_event_t *event = reserve_event();
    if (!event) return 0;

    fill_common_fields(event, EVENT_TYPE_EXECVE);

    const char *filename = (const char *)ctx->args[0];
    if (filename) {
        bpf_probe_read_user_str(&event->target_path, sizeof(event->target_path), filename);
    }

    submit_event(event);
    return 0;
}

/* Kprobe: vfs_write (Tracks filesystem tampering, release-agent writes, and socket writes) */
SEC("kprobe/vfs_write")
int trace_vfs_write(struct pt_regs *ctx) {
    struct sys_event_t *event = reserve_event();
    if (!event) return 0;

    fill_common_fields(event, EVENT_TYPE_VFS_WRITE);

    size_t count = (size_t)PT_REGS_PARM3(ctx);
    event->bytes_transferred = (__u64)count;

    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    if (file) {
        struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
        struct dentry *parent = dentry ? BPF_CORE_READ(dentry, d_parent) : NULL;

        if (dentry) {
            const unsigned char *name = BPF_CORE_READ(dentry, d_name.name);
            if (name) {
                bpf_probe_read_kernel_str(&event->target_path, sizeof(event->target_path), name);
            }
        }
        if (parent && parent != dentry) {
            event->flags = (__u32)BPF_CORE_READ(parent, d_inode, i_ino);
        }
    }

    submit_event(event);
    return 0;
}

/* Tracepoint: sys_enter_ptrace (Detects cross-boundary memory injection into host processes) */
SEC("tp/syscalls/sys_enter_ptrace")
int trace_sys_enter_ptrace(struct trace_event_raw_sys_enter *ctx) {
    struct sys_event_t *event = reserve_event();
    if (!event) return 0;

    fill_common_fields(event, EVENT_TYPE_PTRACE);

    long request = (long)ctx->args[0];
    long pid = (long)ctx->args[1];

    event->sub_type = (__u16)request;
    event->target_pid = (__u32)pid;
    event->flags = (__u32)request;

    submit_event(event);
    return 0;
}

/* Tracepoint: sched_process_fork (Captures parent -> child process ancestry) */
SEC("tp/sched/sched_process_fork")
int trace_sched_process_fork(struct trace_event_raw_sched_process_fork *ctx) {
    struct sys_event_t *event = reserve_event();
    if (!event) return 0;

    fill_common_fields(event, EVENT_TYPE_CLONE);
    event->target_pid = (__u32)ctx->child_pid;
    bpf_probe_read_kernel_str(&event->target_path, sizeof(event->target_path), ctx->child_comm);

    submit_event(event);
    return 0;
}

/* Tracepoint: sys_enter_socket (Tracks anomalous raw/netlink socket creation) */
SEC("tp/syscalls/sys_enter_socket")
int trace_sys_enter_socket(struct trace_event_raw_sys_enter *ctx) {
    struct sys_event_t *event = reserve_event();
    if (!event) return 0;

    fill_common_fields(event, EVENT_TYPE_SOCK_CREATE);

    int family = (int)ctx->args[0];
    int type = (int)ctx->args[1];
    int protocol = (int)ctx->args[2];

    event->sub_type = (__u16)family;
    event->flags = (__u32)type;
    event->bytes_transferred = (__u64)((((__u64)type & 0xFFFF) << 16) | ((__u64)protocol & 0xFFFF));

    submit_event(event);
    return 0;
}

/* Tracepoint: sys_enter_mount (Detects privileged cgroup/host filesystem mounts) */
SEC("tp/syscalls/sys_enter_mount")
int trace_sys_enter_mount(struct trace_event_raw_sys_enter *ctx) {
    struct sys_event_t *event = reserve_event();
    if (!event) return 0;

    fill_common_fields(event, EVENT_TYPE_MOUNT);

    const char *dir_name = (const char *)ctx->args[1];
    unsigned long flags = (unsigned long)ctx->args[3];
    event->flags = (__u32)flags;
    if (dir_name) {
        bpf_probe_read_user_str(&event->target_path, sizeof(event->target_path), dir_name);
    }

    submit_event(event);
    return 0;
}
