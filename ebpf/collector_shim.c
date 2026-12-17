// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * eBPF-GNN: Userspace libbpf Ring-Buffer Collector Shim
 * Loads probes.bpf.o, attaches all tracepoints/kprobes, and streams raw
 * struct sys_event_t records to a Python ctypes callback.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "probes.h"

typedef void (*event_cb_t)(const void *data, size_t size);

struct collector_ctx {
    struct bpf_object *obj;
    struct bpf_link *links[16];
    int link_count;
    struct ring_buffer *rb;
    int stats_fd;
    event_cb_t callback;
};

static int handle_rb_event(void *ctx, void *data, size_t data_sz) {
    struct collector_ctx *c = (struct collector_ctx *)ctx;
    if (c && c->callback && data_sz >= sizeof(struct sys_event_t)) {
        c->callback(data, data_sz);
    }
    return 0;
}

struct collector_ctx *ebpf_collector_open(const char *obj_path, event_cb_t cb) {
    struct collector_ctx *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->callback = cb;

    c->obj = bpf_object__open_file(obj_path, NULL);
    if (!c->obj) {
        free(c);
        return NULL;
    }

    if (bpf_object__load(c->obj) != 0) {
        bpf_object__close(c->obj);
        free(c);
        return NULL;
    }

    struct bpf_program *prog;
    bpf_object__for_each_program(prog, c->obj) {
        if (c->link_count >= 16) break;
        struct bpf_link *link = bpf_program__attach(prog);
        if (link) {
            c->links[c->link_count++] = link;
        }
    }

    int events_fd = bpf_object__find_map_fd_by_name(c->obj, "events");
    c->stats_fd = bpf_object__find_map_fd_by_name(c->obj, "telemetry_stats");
    if (events_fd < 0) {
        for (int i = 0; i < c->link_count; i++) bpf_link__destroy(c->links[i]);
        bpf_object__close(c->obj);
        free(c);
        return NULL;
    }

    c->rb = ring_buffer__new(events_fd, handle_rb_event, c, NULL);
    if (!c->rb) {
        for (int i = 0; i < c->link_count; i++) bpf_link__destroy(c->links[i]);
        bpf_object__close(c->obj);
        free(c);
        return NULL;
    }
    return c;
}

int ebpf_collector_poll(struct collector_ctx *c, int timeout_ms) {
    if (!c || !c->rb) return -EINVAL;
    return ring_buffer__poll(c->rb, timeout_ms);
}

int ebpf_collector_get_stats(struct collector_ctx *c, __u64 *submitted, __u64 *dropped) {
    if (!c || c->stats_fd < 0) return -EINVAL;
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) return -EINVAL;

    __u64 *vals = calloc((size_t)ncpus, sizeof(__u64));
    if (!vals) return -ENOMEM;

    __u32 k0 = STAT_EVENTS_SUBMITTED;
    __u32 k1 = STAT_EVENTS_DROPPED;
    __u64 sum0 = 0, sum1 = 0;

    if (bpf_map_lookup_elem(c->stats_fd, &k0, vals) == 0) {
        for (int i = 0; i < ncpus; i++) sum0 += vals[i];
    }
    if (bpf_map_lookup_elem(c->stats_fd, &k1, vals) == 0) {
        for (int i = 0; i < ncpus; i++) sum1 += vals[i];
    }

    if (submitted) *submitted = sum0;
    if (dropped) *dropped = sum1;
    free(vals);
    return 0;
}

void ebpf_collector_close(struct collector_ctx *c) {
    if (!c) return;
    if (c->rb) ring_buffer__free(c->rb);
    for (int i = 0; i < c->link_count; i++) {
        if (c->links[i]) bpf_link__destroy(c->links[i]);
    }
    if (c->obj) bpf_object__close(c->obj);
    free(c);
}
