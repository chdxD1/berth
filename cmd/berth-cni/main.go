// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Command berth-cni is the berth CNI chain plugin. The agent installs it
// as "berth" into the host's CNI bin directory. See docs/cni-chaining.md.
package main

import (
	"io"
	"os"

	"github.com/chdxD1/berth/internal/cniplugin"
)

func main() {
	stdin, _ := io.ReadAll(os.Stdin)
	p := &cniplugin.Plugin{Stdout: os.Stdout, Stderr: os.Stderr}
	os.Exit(p.Run(cniplugin.EnvFrom(os.Getenv), stdin))
}
