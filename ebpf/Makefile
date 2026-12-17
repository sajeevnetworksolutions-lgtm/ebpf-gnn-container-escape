# Makefile for compiling eBPF CO-RE probes and libbpf userspace shim
CLANG ?= clang
CC ?= gcc
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

INCLUDES := -I. -I/usr/include -I/usr/include/$(shell uname -m)-linux-gnu
CFLAGS := -g -O2 -Wall -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES)

all: vmlinux.h probes.bpf.o libebpf_collector.so

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

probes.bpf.o: probes.bpf.c probes.h vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

libebpf_collector.so: collector_shim.c probes.h
	$(CC) -O2 -Wall -fPIC -shared $< -o $@ -lbpf -lelf -lz

clean:
	rm -f probes.bpf.o libebpf_collector.so vmlinux.h

.PHONY: all clean
