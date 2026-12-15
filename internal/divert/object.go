// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package divert

// The compiled BPF object is not committed. `make bpf` (or `go generate
// ./internal/divert`) compiles bpf/divert.c with clang via bpf2go into obj/
// (git-ignored except obj/.gitkeep); the Dockerfile does the same in its
// build stage. The object is embedded through the obj directory, so the Go
// build never fails because it is missing; a binary built without it refuses
// --bpf-divert=on with ErrNoObject, and `make test` fails (TestObjectBuilt).

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-strip -output-dir obj -go-package obj divert bpf/divert.c -- -O2 -g -Wall -Werror -Ibpf/include

import (
	"bytes"
	"embed"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/cpu"
)

//go:embed all:obj
var objFS embed.FS

// ErrNoObject: this binary was built without the BPF object.
var ErrNoObject = errors.New("this berth binary was built without the BPF object for --bpf-divert " +
	"(run `make bpf` before `go build`; it needs clang and the libbpf headers, see README.md)")

// objectName is the object bpf2go compiled for this machine's byte order.
func objectName() string {
	if cpu.IsBigEndian {
		return "obj/divert_bpfeb.o"
	}
	return "obj/divert_bpfel.o"
}

// object returns the embedded object (ErrNoObject if it was not built).
func object() ([]byte, error) {
	b, err := objFS.ReadFile(objectName())
	if err != nil {
		return nil, ErrNoObject
	}
	return b, nil
}

// LoadSpec parses the embedded object.
func LoadSpec() (*ebpf.CollectionSpec, error) {
	b, err := object()
	if err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("parsing the embedded BPF object: %w", err)
	}
	return spec, nil
}
