#ifndef __PROBES_H__
#define __PROBES_H__

#include <linux/types.h>

#define TASK_COMM_LEN 16
#define PATH_MAX_LEN 128

/* System Call Event Types */
enum event_type {
    EVENT_TYPE_UNKNOWN = 0,
    EVENT_TYPE_EXECVE = 1,      /* sys_enter_execve */
    EVENT_TYPE_SETNS = 2,       /* sys_enter_setns */
    EVENT_TYPE_VFS_WRITE = 3,   /* sys_enter_vfs_write */
    EVENT_TYPE_PTRACE = 4,      /* sys_enter_ptrace */
    EVENT_TYPE_CLONE = 5,       /* sys_enter_clone / fork */
    EVENT_TYPE_SOCK_CREATE = 6, /* sys_enter_socket */
    EVENT_TYPE_MOUNT = 7        /* sys_enter_mount */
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

/* In-Kernel Event Telemetry Struct (Streamed via BPF Ring Buffer) */
struct sys_event_t {
    __u64 timestamp_ns;              /* Kernel monotonic timestamp in nanoseconds */
    __u32 pid;                       /* Current Host PID */
    __u32 tgid;                      /* Thread Group ID */
    __u32 ppid;                      /* Parent Host PID */
    __u32 uid;                       /* User ID */
    __u32 gid;                       /* Group ID */
    __u64 cap_effective;             /* Linux effective capability bitmask */
    __u32 mnt_ns_id;                 /* Container Mount Namespace Inode */
    __u32 pid_ns_id;                 /* Container PID Namespace Inode */
    __u32 net_ns_id;                 /* Container Network Namespace Inode */
    __u16 event_type;                /* Enum event_type */
    __u16 sub_type;                  /* Sub-action / Flags */
    __u32 target_pid;                /* Target PID for ptrace / signals */
    __u64 bytes_transferred;         /* For I/O writes */
    char comm[TASK_COMM_LEN];        /* Process binary short name */
    char target_path[PATH_MAX_LEN];  /* File target, socket address, or binary path */
};

#endif /* __PROBES_H__ */
