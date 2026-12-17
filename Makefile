# ktls-guard - build the BPF object, then the loader that embeds it.
#
# The object is architecture independent: -target bpf emits little-endian
# bytecode that x86_64 and aarch64 load alike, and it needs no vmlinux.h.
# The loader is a static Go binary, one per architecture.

CLANG ?= clang-18
OBJ   := ktls_guard.bpf.o

CFLAGS := -O2 -g -Wall -Werror -target bpf \
	-fdebug-prefix-map=$(CURDIR)=. -ffile-prefix-map=$(CURDIR)=. \
	-I/usr/include/$(shell uname -m)-linux-gnu

all: ktls-guard

$(OBJ): bpf/ktls_guard.bpf.c
	$(CLANG) $(CFLAGS) -c $< -o $@

ktls-guard: $(OBJ) $(wildcard *.go)
	CGO_ENABLED=0 go build -trimpath -o $@ .

# go vet and the unit tests, then the rig, which needs root and the tls
# module loaded.
test: ktls-guard
	go vet ./...
	go test ./...
	$(MAKE) -C test
	sudo modprobe tls
	sudo ./test/run.sh

clean:
	rm -f ktls-guard $(OBJ)
	$(MAKE) -C test clean

.PHONY: all test clean
