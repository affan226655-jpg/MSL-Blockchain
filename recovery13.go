package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// Pair the existing authenticated, compressed archive with the public signed
// header and founding record. Never export any validator private material.
func backup13(dir string, r Record111) error {
	c := pinned13()
	if r.verify(c.Network, c.Pin) != nil || os.Getenv("MSL_BACKUP_KEY") == "" {
		return denied
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	n := Node{dir: dir}
	for _, dest := range n.targets() {
		fi, e := os.Lstat(dest)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
			return denied
		}
	}
	if e := archive6(dir, r.State); e != nil {
		return e
	}
	for _, dest := range n.targets() {
		path := filepath.Join(dest, fmt.Sprintf("msl6-%s-%d.archive", c.Network, r.State.Height))
		meta := Record111{Founding: r.Founding, Header: r.Header}
		if e := persist(path+".proof", meta); e != nil && !os.IsExist(e) {
			return e
		}
		if _, e := recover13(path, r.State.Height, root11(r.State)); e != nil {
			return e
		}
	}
	return nil
}
func recover13(path string, height int64, root string) (r Record111, err error) {
	defer func() {
		if recover() != nil {
			err = denied
		}
	}()
	c := pinned13()
	var a Archive
	for _, p := range []string{path, path + ".proof"} {
		info, e := os.Lstat(p)
		if e != nil || !info.Mode().IsRegular() || info.Size() > max9*2 {
			return r, denied
		}
	}
	if height < 1 || len(root) != 64 || read(path, &a) != nil || int64(a.Height) != height || read(path+".proof", &r) != nil {
		return r, denied
	}
	n := &Node{G: Genesis{Protocol: "MSL6/" + c.Network}}
	box, e := a.cipher(n)
	if e != nil {
		return r, e
	}
	raw, e := box.Open(nil, a.IV, a.Box, a.context(n))
	if e != nil {
		return r, e
	}
	r.State = Snapshot5{}
	if inflate6(raw, &r.State) != nil || r.State.Height != height || hash(r.State) != a.Digest || root11(r.State) != root || r.verify(c.Network, c.Pin) != nil {
		return r, denied
	}
	return r, nil
}
func recoveryCLI13(args []string) {
	switch args[1] {
	case "backup13":
		if len(args) != 4 {
			panic("backup13 SIGNED_RECORD PRIVATE_DIR")
		}
		var r Record111
		must(read(args[2], &r))
		must(backup13(args[3], r))
		fmt.Println("verified replicas", r.State.Height, root11(r.State))
	case "restore13":
		if len(args) != 6 {
			panic("restore13 ARCHIVE TRUSTED_HEIGHT TRUSTED_ROOT NEW_OBSERVER_DIR")
		}
		h, e := strconv.ParseInt(args[3], 10, 64)
		must(e)
		r, e := recover13(args[2], h, args[4])
		must(e)
		must(os.Mkdir(args[5], 0700))
		must(publish12(args[5], pinned13(), r))
		fmt.Println("restored observer", h, root11(r.State))
	case "scrub13":
		if len(args) != 5 {
			panic("scrub13 OBSERVER TRUSTED_HEIGHT TRUSTED_ROOT")
		}
		r, e := current12(args[2], pinned13())
		must(e)
		if fmt.Sprint(r.State.Height) != args[3] || !bytes.Equal([]byte(root11(r.State)), []byte(args[4])) {
			panic("checkpoint mismatch")
		}
		fmt.Println("verified partitions", r.State.Plan.Count, "height", r.State.Height)
	}
}
