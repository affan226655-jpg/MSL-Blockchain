package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIndependentShardReplicaArchives(t *testing.T) {
	var r Record111
	must(read("evidence/block140.json", &r))
	c := replicaConfig12{Network: network111, Pin: pin111, Roots: make([][]string, r.State.Plan.Count)}
	for i := range c.Roots {
		c.Roots[i] = []string{t.TempDir(), t.TempDir()}
		for _, root := range c.Roots[i] {
			if e := os.Chmod(root, 0700); e != nil {
				t.Fatal(e)
			}
		}
	}
	manifest := filepath.Join(t.TempDir(), "manifest.json")
	if e := writeReplicas12(r, c, manifest); e != nil {
		t.Fatal("write replicas", e)
	}
	var m replicaManifest12
	must(read(manifest, &m))
	if _, e := readReplicas12(m, c, m.Height-1, m.Root); e == nil {
		t.Fatal("rollback height accepted")
	}
	// One corrupt/lost copy per lane must not prevent full signed recovery.
	for lane, roots := range c.Roots {
		f := replicaFile12(roots[0], c.Network, m.Parts[lane], lane)
		must(os.WriteFile(f, []byte("{}"), 0600))
	}
	got, e := readReplicas12(m, c, m.Height, m.Root)
	if e != nil || root11(got.State) != root11(r.State) {
		t.Fatal("failover", e)
	}
	must(os.Remove(replicaFile12(c.Roots[0][1], c.Network, m.Parts[0], 0)))
	if _, e = readReplicas12(m, c, m.Height, m.Root); e == nil {
		t.Fatal("accepted missing shard")
	}
}
