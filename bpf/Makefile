# Build the standalone eBPF objects. Requires clang + libbpf-dev.
# The x86 include path supplies asm/types.h on Debian/Ubuntu multiarch.
# (The server loads ja4lt via bpf2go; these are for the bpftool walkthrough.)

CLANG   ?= clang
ARCH    := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')
CFLAGS  := -O2 -g -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -I/usr/include/$(shell uname -m)-linux-gnu

all: ja4t.bpf.o ja4lt.bpf.o

%.bpf.o: %.bpf.c
	$(CLANG) $(CFLAGS) -c $< -o $@

.PHONY: all clean
clean:
	rm -f ja4t.bpf.o ja4lt.bpf.o
