// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package cni

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRegistryPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	r, errs := OpenRegistry(dir)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	s0 := r.Seq()
	s1, err := r.Add(Registration{ContainerID: "c1", Namespace: "ns", Name: "p1", UID: "u1", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}, Labels: map[string]string{"a": "b"}})
	if err != nil || s1 <= s0 {
		t.Fatal(err, s0, s1)
	}
	_, _ = r.Add(Registration{ContainerID: "c2", Namespace: "ns", Name: "p2", UID: "u2"})
	if _, found, _ := r.Delete("c2"); !found {
		t.Fatal("delete")
	}
	if _, found, s := r.Delete("c2"); !found || s != r.Seq() {
		t.Fatal("second DEL is a no-op")
	}
	if _, found, _ := r.Delete("unknown"); found {
		t.Fatal("unknown")
	}
	if _, err := r.Add(Registration{ContainerID: "../evil"}); err == nil {
		t.Fatal("path traversal")
	}
	_ = os.WriteFile(filepath.Join(dir, "garbage.json"), []byte("{"), 0o600)

	// "agent restart"
	r2, errs := OpenRegistry(dir)
	if len(errs) != 1 {
		t.Fatalf("the garbage file must be reported: %v", errs)
	}
	if _, err := os.Stat(filepath.Join(dir, "garbage.json")); !os.IsNotExist(err) {
		t.Fatal("garbage file must be removed")
	}
	snap := r2.Snapshot()
	if len(snap) != 2 || snap[0].ContainerID != "c1" || snap[0].IPs[0] != netip.MustParseAddr("10.0.0.5") || snap[0].Labels["a"] != "b" ||
		!snap[0].Active() || snap[1].Active() {
		t.Fatalf("%+v", snap)
	}
	v := ByUID(snap)
	if !v["u1"].Active || len(v["u1"].IPs) != 1 || v["u2"].Active || !v["u2"].Known {
		t.Fatalf("%+v", v)
	}
	if n := r2.Forget(func(reg Registration) bool { return !reg.Active() }); n != 1 {
		t.Fatal(n)
	}
	if _, err := os.Stat(filepath.Join(dir, "c2.json")); !os.IsNotExist(err) {
		t.Fatal("forgotten file must be removed")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestByUIDSandboxRecreated(t *testing.T) {
	now := time.Unix(100, 0)
	del := now
	v := ByUID([]Registration{
		{ContainerID: "old", UID: "u", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}, Added: now, Deleted: &del},
		{ContainerID: "new", UID: "u", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}, Added: now.Add(time.Second)},
	})["u"]
	if !v.Active || len(v.IPs) != 1 || v.IPs[0] != netip.MustParseAddr("10.0.0.2") || v.Latest.ContainerID != "new" {
		t.Fatalf("%+v", v)
	}
}
