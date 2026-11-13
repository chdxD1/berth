export CGO_ENABLED ?= 0

CONTROLLER_GEN ?= go run sigs.k8s.io/controller-tools/cmd/controller-gen@latest
IMG ?= srv6-nat:dev

.PHONY: all generate manifests build test vet docker-build clean
all: generate manifests build test

generate:
	$(CONTROLLER_GEN) object paths=./api/...

manifests:
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:artifacts:config=config/crd

build:
	CGO_ENABLED=0 go build -o bin/srv6-nat ./cmd/srv6-nat
	CGO_ENABLED=0 go build -o bin/srv6-nat-cni ./cmd/srv6-nat-cni
	go build ./...

vet:
	go vet ./...

test: vet
	go test ./...

docker-build:
	docker build -t $(IMG) .

clean:
	rm -rf bin
