package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestZstd9(t *testing.T) {
	s, _, _ := fixture7()
	for i := 0; i < 1000; i++ {
		s.History = append(s.History, Payment5{ID: hash(i), Height: int64(i + 1), From: s.Members[i%4].Account, To: s.Members[(i+1)%4].Account, Amount: "100000000", Fee: "100000"})
	}
	s.Height = 1000
	gz, e := compressed(s)
	must(e)
	var round Snapshot5
	must(inflate6(gz, &round))
	if hash(round) != hash(s) {
		t.Fatal("legacy gzip")
	}
	for _, level := range []int{3, 9} {
		b, e := encode9(s, level)
		must(e)
		t.Logf("1000 synthetic payments, JSON %d gzip %d Zstd level %d %d bytes", len(enc(s)), len(gz), level, len(b))
		got, e := checked9(b, digest5(s), s.Network, s.Height)
		must(e)
		if hash(got) != hash(s) {
			t.Fatal("roundtrip")
		}
		if _, e = checked9(b, digest5(s), "foreign", s.Height); e == nil {
			t.Fatal("foreign snapshot")
		}
		if decode9(b[:len(b)-1], &round) == nil {
			t.Fatal("truncated")
		}
		b[18] ^= 1
		if decode9(b, &round) == nil {
			t.Fatal("checksum")
		}
		binary.BigEndian.PutUint32(b[4:], 0xffffffff)
		if decode9(b, &round) == nil {
			t.Fatal("excessive allocation")
		}
	}
}
func TestRetention9(t *testing.T) {
	dir, replica := t.TempDir(), t.TempDir()
	key := filepath.Join(dir, "backup.key")
	must(os.WriteFile(key, random(32), 0600))
	t.Setenv("MSL_KEEP_SECONDS", "")
	t.Setenv("MSL_BACKUP_KEY", key)
	t.Setenv("MSL_REPLICAS", replica)
	s, _, _ := fixture7()
	s.Reg.Now = 1000
	must(init9(dir, s))
	path := filepath.Join(dir, "state9.rocks")
	d, e := open9(path, false)
	must(e)
	if d.keep != 90*86400 {
		t.Fatal("retention default")
	}
	for i := int64(64); i <= 192; i += 64 {
		s.Height = i
		s.Reg.Now = 1000 + i
		b, e := encode9(s, 3)
		must(e)
		must(d.commit(s, b, true))
		must(archive6(dir, s))
	}
	must(d.prune(s))
	if d.first() != 64 {
		t.Fatal("young checkpoint removed")
	}
	d.keep = 0
	t.Setenv("MSL_REPLICAS", "")
	if d.prune(s) == nil {
		t.Fatal("missing replica")
	}
	t.Setenv("MSL_REPLICAS", dir)
	if d.prune(s) == nil {
		t.Fatal("same archive counted twice")
	}
	t.Setenv("MSL_REPLICAS", replica)
	f := filepath.Join(replica, fmt.Sprintf("msl6-%s-64.archive", s.Network))
	original, e := os.ReadFile(f)
	must(e)
	must(os.WriteFile(f, []byte("broken"), 0600))
	if d.prune(s) == nil || d.first() != 64 {
		t.Fatal("corrupt replica did not block pruning")
	}
	must(os.WriteFile(f, original, 0600))
	t.Setenv("MSL_BACKUP_KEY", "")
	if d.prune(s) == nil {
		t.Fatal("missing key")
	}
	t.Setenv("MSL_BACKUP_KEY", key)
	must(d.prune(s))
	d.close()
	d, e = open9(path, false)
	must(e)
	defer d.close()
	if d.first() != 128 {
		t.Fatal("latest two not protected")
	}
	if _, e = d.get(version9(64)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("checkpoint still present")
	}
	head, e := d.load(s.Network)
	must(e)
	if !bytes.Equal(digest5(head), digest5(s)) {
		t.Fatal("changed root")
	}
	_, e = d.checkpoint(192, s.Network)
	must(e)
	if _, e = os.Stat(f); e != nil {
		t.Fatal("archive removed")
	}
}
func TestCutover9(t *testing.T) {
	dir := t.TempDir()
	must(os.WriteFile(filepath.Join(dir, "STORAGE9"), []byte("migrated"), 0600))
	if _, _, e := attach9(dir, Founding{}); e == nil {
		t.Fatal("silent rollback")
	}
}
