package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Optional operator-reviewed durable checkpoint floor. The operator creates
// the initial private file from an independently verified checkpoint; it is
// never initialized automatically from an RPC/mirror or recreated after loss.
type floorConfig struct {
	Path          string
	TrustedHeight int64
	TrustedRoot   string
}
type floorRecord struct {
	Network, Pin string
	Height       int64
	Root         string
}

// A nil Floor keeps older configurations compatible. When enabled, the
// anchor and private external file are mandatory. Only the verified refresh
// path may pass advance=true, and the persisted floor precedes publication.
func (c config) checkFloor(g *generation, advance, exact bool) error {
	f := c.Floor
	if f == nil {
		return nil
	}
	if f.TrustedHeight < 1 || !digest.MatchString(f.TrustedRoot) || !filepath.IsAbs(f.Path) || filepath.Base(f.Path) != "checkpoint-floor.json" || !digest.MatchString(c.Network) || !digest.MatchString(c.Pin) {
		return bad
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(f.Path))
	if err != nil {
		return bad
	}
	mirror, err := filepath.EvalSymlinks(c.Mirror)
	if err != nil {
		return bad
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return bad
	}
	mirror, err = filepath.Abs(mirror)
	if err != nil {
		return bad
	}
	rel, err := filepath.Rel(mirror, dir)
	if err != nil || rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return bad
	}
	// The directory must be a dedicated private operator-owned state directory
	// outside the mirror. The lock serializes floor verification and advance.
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return bad
	}
	lock, err := os.Open(dir)
	if err != nil {
		return bad
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return bad
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	// An operator-created state directory contains this file only. Reject
	// mixed-use directories (including a validator home) and orphaned
	// temporary files; the operator must inspect them before restart.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(f.Path) {
		return bad
	}
	path := filepath.Join(dir, filepath.Base(f.Path))
	info, err = os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0177 != 0 || info.Size() < 1 || info.Size() > 4096 {
		return bad
	}
	var stored floorRecord
	if read(path, &stored) != nil || stored.Network != c.Network || stored.Pin != c.Pin || stored.Height < f.TrustedHeight || !digest.MatchString(stored.Root) || stored.Height == f.TrustedHeight && stored.Root != f.TrustedRoot {
		return bad
	}
	if g == nil {
		return nil
	}
	if g.Height < stored.Height || g.Height == stored.Height && g.Root != stored.Root || !digest.MatchString(g.Root) || exact && g.Height != stored.Height {
		return bad
	}
	if !advance || g.Height == stored.Height {
		return nil
	}
	stored.Height, stored.Root = g.Height, g.Root
	// No write into mounted mirror generations, validator homes or keys.
	// The dedicated floor file is atomically replaced and fsynced before any
	// proof for this higher generation can be returned.
	tmp, err := os.CreateTemp(dir, ".checkpoint-floor-")
	if err != nil {
		return bad
	}
	defer os.Remove(tmp.Name())
	if err = json.NewEncoder(tmp).Encode(stored); err != nil {
		tmp.Close()
		return bad
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return bad
	}
	if err = tmp.Close(); err != nil {
		return bad
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return bad
	}
	if err = lock.Sync(); err != nil {
		return bad
	}
	return nil
}
