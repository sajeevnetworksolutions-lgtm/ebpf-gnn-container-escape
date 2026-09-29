# Makefile for compiling eBPF programs with Clang and LLVM
CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

INCLUDES := -I. -I/usr/include -I/usr/include/$(shell uname -m)-linux-gnu

CFLAGS := -g -O2 -Wall -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES)

all: probes.bpf.o vmlinux.h

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

probes.bpf.o: probes.bpf.c probes.h
	$(CLANG) $(CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

clean:
	rm -f probes.bpf.o

.PHONY: all clean
