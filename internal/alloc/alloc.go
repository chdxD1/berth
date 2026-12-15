// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Package alloc contains the pure port-block arithmetic: enumerating aligned
// blocks, deterministic naming, per-node candidate ordering and validity or
// overlap checks. It has no Kubernetes dependencies.
package alloc

import (
	"fmt"
	"hash/fnv"
)

// Block is an inclusive port range [Start, End].
type Block struct {
	Start, End int
}

// Size returns the number of ports in the block.
func (b Block) Size() int { return b.End - b.Start + 1 }

// Overlaps reports whether two blocks share any port.
func (b Block) Overlaps(o Block) bool { return b.Start <= o.End && o.Start <= b.End }

// Config describes how a port range is cut into blocks.
type Config struct {
	Min, Max  int // inclusive port range
	BlockSize int
}

// Validate checks the configuration.
func (c Config) Validate() error {
	if c.Min < 1 || c.Max > 65535 || c.Min > c.Max {
		return fmt.Errorf("invalid port range [%d,%d]", c.Min, c.Max)
	}
	if c.BlockSize < 64 || c.BlockSize > 4096 || c.BlockSize&(c.BlockSize-1) != 0 {
		return fmt.Errorf("block size %d must be a power of two in [64,4096]", c.BlockSize)
	}
	return nil
}

// Blocks enumerates every aligned block that fits entirely inside the range.
// Starts are multiples of BlockSize.
func (c Config) Blocks() []Block {
	if c.Validate() != nil {
		return nil
	}
	first := (c.Min + c.BlockSize - 1) / c.BlockSize * c.BlockSize
	var out []Block
	for s := first; s+c.BlockSize-1 <= c.Max; s += c.BlockSize {
		out = append(out, Block{Start: s, End: s + c.BlockSize - 1})
	}
	return out
}

// Total is the number of blocks in the range.
func (c Config) Total() int { return len(c.Blocks()) }

// CheckBlock returns an error unless [start,end] is exactly one aligned block
// of this configuration.
func (c Config) CheckBlock(start, end int) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if start%c.BlockSize != 0 {
		return fmt.Errorf("start %d is not aligned to %d", start, c.BlockSize)
	}
	if end != start+c.BlockSize-1 {
		return fmt.Errorf("end %d does not match start %d + size %d", end, start, c.BlockSize)
	}
	if start < c.Min || end > c.Max {
		return fmt.Errorf("block [%d,%d] outside range [%d,%d]", start, end, c.Min, c.Max)
	}
	return nil
}

// BlockName is the deterministic PortBlock object name. family is 4 or 6.
func BlockName(egress string, family int, start int) string {
	return fmt.Sprintf("%s-v%d-%d", egress, family, start)
}

// Candidates returns blocks ordered for the given node: the walk starts at an
// offset derived from hash(nodeName) and wraps around, so different nodes
// tend to try different blocks first and collide less.
func Candidates(blocks []Block, nodeName string) []Block {
	n := len(blocks)
	if n == 0 {
		return nil
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(nodeName))
	off := int(h.Sum32() % uint32(n))
	out := make([]Block, 0, n)
	out = append(out, blocks[off:]...)
	out = append(out, blocks[:off]...)
	return out
}

// FindOverlaps returns index pairs (i<j) of blocks that overlap.
func FindOverlaps(blocks []Block) [][2]int {
	var out [][2]int
	for i := range blocks {
		for j := i + 1; j < len(blocks); j++ {
			if blocks[i].Overlaps(blocks[j]) {
				out = append(out, [2]int{i, j})
			}
		}
	}
	return out
}

// OverlapsAny reports whether b overlaps any block in the list.
func OverlapsAny(b Block, list []Block) bool {
	for _, o := range list {
		if b.Overlaps(o) {
			return true
		}
	}
	return false
}
