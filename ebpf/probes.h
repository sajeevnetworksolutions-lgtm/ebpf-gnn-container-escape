#ifndef __PROBES_H__
#define __PROBES_H__

#include <linux/types.h>

#define TASK_COMM_LEN 16
#define PATH_MAX_LEN 128

/* System Call Event Types */
enum event_type {
    EVENT_TYPE_UNKNOWN = 0,
    EVENT_TYPE_EXECVE = 1,      /* tp/syscalls/sys_enter_execve */
    EVENT_TYPE_SETNS = 2,       /* tp/syscalls/sys_enter_setns */
    EVENT_TYPE_VFS_WRITE = 3,   /* kprobe/vfs_write */
    EVENT_TYPE_PTRACE = 4,      /* tp/syscalls/sys_enter_ptrace */
    EVENT_TYPE_CLONE = 5,       /* tp/sched/sched_process_fork */
    EVENT_TYPE_SOCK_CREATE = 6, /* tp/syscalls/sys_enter_socket */
    EVENT_TYPE_MOUNT = 7        /* tp/syscalls/sys_enter_mount */
};

/* Namespace Types */
enum ns_type {
    NS_TYPE_PID = 1,
    NS_TYPE_MNT = 2,
    NS_TYPE_NET = 3,
    NS_TYPE_IPC = 4,
    NS_TYPE_UTS = 5,
    NS_TYPE_USER = 6
};

/* Telemetry RingBuffer & Drop Statistics Indices */
enum stats_idx {
    STAT_EVENTS_SUBMITTED = 0,
    STAT_EVENTS_DROPPED = 1,
    STAT_MAX = 2
};

/*
 * In-Kernel Event Telemetry Struct (Streamed via BPF Ring Buffer).
 * Fields are ordered by descending natural alignment (u64 -> u32 -> u16 -> char[])
 * so there is ZERO implicit compiler padding across C and Python ctypes (224 bytes).
 */
struct sys_event_t {
    __u64 timestamp_ns;              /* Kernel monotonic timestamp in nanoseconds */
    __u64 cap_effective;             /* Linux effective capability bitmask */
    __u64 bytes_transferred;         /* I/O byte count or socket type|proto */
    __u64 cgroup_id;                 /* Cgroup v2 ID for container attribution */
    __u32 pid;                       /* Current Host TGID (user-space PID) */
    __u32 tgid;                      /* Thread ID (kernel pid) */
    __u32 ppid;                      /* Parent Host TGID */
    __u32 uid;                       /* Real User ID */
    __u32 gid;                       /* Real Group ID */
    __u32 mnt_ns_id;                 /* Mount Namespace Inode */
    __u32 pid_ns_id;                 /* PID Namespace Inode */
    __u32 net_ns_id;                 /* Network Namespace Inode */
    __u32 target_pid;                /* Target PID (ptrace / child fork) */
    __u32 flags;                     /* Event-specific flags (e.g., nstype, mount flags) */
    __u16 event_type;                /* Enum event_type */
    __u16 sub_type;                  /* Sub-action / family / request */
    __u32 seq_no;                    /* Monotonic per-event sequence hint */
    char comm[TASK_COMM_LEN];        /* Process short command name */
    char target_path[PATH_MAX_LEN];  /* File path, binary path, or mount target */
};

#ifdef __cplusplus
_Static_assert(sizeof(struct sys_event_t) == 224, "sys_event_t must be 224 bytes");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct sys_event_t) == 224, "sys_event_t must be 224 bytes");
#endif

#endif /* __PROBES_H__ */
