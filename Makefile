export CGO_ENABLED ?= 0

CONTROLLER_GEN ?= go run sigs.k8s.io/controller-tools/cmd/controller-gen@latest
IMG ?= berth:dev

.PHONY: all generate manifests build test vet docker-build clean
all: generate manifests build test

generate:
	$(CONTROLLER_GEN) object paths=./api/...

manifests:
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:artifacts:config=config/crd

build:
	CGO_ENABLED=0 go build -o bin/berth ./cmd/berth
	CGO_ENABLED=0 go build -o bin/berth-cni ./cmd/berth-cni
	go build ./...

vet:
	go vet ./...

test: vet
	go test ./...

docker-build:
	docker build -t $(IMG) .

clean:
	rm -rf bin
