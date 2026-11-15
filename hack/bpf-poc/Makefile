# Proof of concept (docs/cilium-ebpf.md). Builds the BPF object and the static loader.
CLANG ?= clang
all: bin/divertctl
bpf/divert.o: bpf/divert.c
	$(CLANG) -O2 -g -target bpf -I/usr/include/$(shell uname -m)-linux-gnu -c $< -o $@
divertctl/divert.o: bpf/divert.o
	cp $< $@
bin/divertctl: $(wildcard divertctl/*.go) divertctl/divert.o
	cd divertctl && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../bin/divertctl .
clean:
	rm -rf bin bpf/divert.o divertctl/divert.o
