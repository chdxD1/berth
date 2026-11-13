// Command srv6-nat-cni is the srv6-nat CNI chain plugin. The agent installs it
// as "srv6-nat" into the host's CNI bin directory. See docs/cni-chaining.md.
package main

import (
	"io"
	"os"

	"github.com/srv6-nat/srv6-nat/internal/cniplugin"
)

func main() {
	stdin, _ := io.ReadAll(os.Stdin)
	p := &cniplugin.Plugin{Stdout: os.Stdout, Stderr: os.Stderr}
	os.Exit(p.Run(cniplugin.EnvFrom(os.Getenv), stdin))
}
