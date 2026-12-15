export CGO_ENABLED ?= 0

CONTROLLER_GEN ?= go run sigs.k8s.io/controller-tools/cmd/controller-gen@latest
IMG ?= berth:dev

.PHONY: all generate manifests bpf build test vet docker-build clean
all: generate manifests build test

# The BPF object of the tcx divert (--bpf-divert, internal/divert) is not
# committed: bpf2go compiles internal/divert/bpf/divert.c with clang (plus
# the libbpf and kernel UAPI headers, e.g. Debian/Ubuntu packages clang,
# libbpf-dev, linux-libc-dev) into internal/divert/obj/. The Dockerfile does
# this in its build stage, so `make docker-build` needs no clang on the host.
BPF_SRC := internal/divert/bpf/divert.c $(wildcard internal/divert/bpf/include/asm/*.h) internal/divert/object.go
BPF_OBJ := internal/divert/obj/divert_bpfel.o
CLANG ?= clang
bpf: $(BPF_OBJ)
$(BPF_OBJ): $(BPF_SRC)
	@command -v $(CLANG) >/dev/null || { echo "error: $(CLANG) not found; it is needed to compile the BPF object of --bpf-divert (internal/divert/bpf/divert.c). Install clang and libbpf-dev, or build the image with 'make docker-build'." >&2; exit 1; }
	BPF2GO_CC=$(CLANG) go generate ./internal/divert

generate:
	$(CONTROLLER_GEN) object:headerFile=hack/boilerplate.go.txt paths=./api/...

manifests:
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:artifacts:config=config/crd

build: bpf
	CGO_ENABLED=0 go build -o bin/berth ./cmd/berth
	CGO_ENABLED=0 go build -o bin/berth-cni ./cmd/berth-cni
	go build ./...

vet: bpf
	go vet ./...

test: vet
	go test ./...

docker-build:
	docker build -t $(IMG) .

clean:
	rm -rf bin
	find internal/divert/obj -type f ! -name .gitkeep -delete
