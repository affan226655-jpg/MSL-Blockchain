package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestArchive13(t *testing.T) {
	d, e := index13("evidence")
	if e != nil || len(d.Blocks) != 140 || len(d.Payments) != 5 || len(d.Accounts) != 12 || d.Network != network111 {
		t.Fatal(e)
	}
}
func TestRecovery13(t *testing.T) {
	d := t.TempDir()
	key := filepath.Join(d, "key")
	must(os.WriteFile(key, random(32), 0600))
	replica := filepath.Join(d, "replica")
	must(os.Mkdir(replica, 0700))
	t.Setenv("MSL_BACKUP_KEY", key)
	t.Setenv("MSL_REPLICAS", replica)
	var r Record111
	must(read("evidence/block140.json", &r))
	root := root11(r.State)
	must(backup13(filepath.Join(d, "primary"), r))
	path := filepath.Join(replica, fmt.Sprintf("msl6-%s-140.archive", network111))
	recovered, e := recover13(path, 140, root)
	must(e)
	restored := t.TempDir()
	must(publish12(restored, pinned13(), recovered))
	if _, e := recover13(path, 140, hash("wrong")); e == nil {
		t.Fatal("wrong anchor")
	}
	raw, e := os.ReadFile(path)
	must(e)
	raw[len(raw)/2] ^= 1
	must(os.WriteFile(path, raw, 0600))
	if _, e := recover13(path, 140, root); e == nil {
		t.Fatal("corruption")
	}
	if backup13(filepath.Join(d, "primary"), r) == nil {
		t.Fatal("bad replica")
	}
}
