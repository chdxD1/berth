// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package cnichain

import (
	"os"
	"syscall"
)

func statOwner(st os.FileInfo) ([2]int, bool) {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return [2]int{}, false
	}
	return [2]int{int(s.Uid), int(s.Gid)}, true
}
