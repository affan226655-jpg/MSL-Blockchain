package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/hkdf"
	"io"
	"os"
	"path/filepath"
)

type Archive struct {
	Height        int
	Digest        string
	Salt, IV, Box []byte
}
type Anchor struct {
	Height int
	Digest string
}

func (a Archive) context(n *Node) []byte {
	return enc([]any{"MSL4/archive", hash(n.G), n.id, a.Height, a.Digest})
}
func (a Archive) cipher(n *Node) (cipher.AEAD, error) {
	key, e := os.ReadFile(os.Getenv("MSL_BACKUP_KEY"))
	if e != nil || len(key) != 32 || len(a.Salt) != 32 || len(a.IV) != 12 {
		return nil, denied
	}
	k := make([]byte, 32)
	_, e = io.ReadFull(hkdf.New(sha256.New, key, a.Salt, a.context(n)), k)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(k)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}
func (n *Node) targets() []string {
	dirs := []string{n.dir}
	for _, d := range filepath.SplitList(os.Getenv("MSL_REPLICAS")) {
		if !filepath.IsAbs(d) {
			panic("replica mounts must be absolute")
		}
		if filepath.IsAbs(d) {
			dirs = append(dirs, d)
		}
	}
	return dirs
}
func (n *Node) archiveFile(d string, a Anchor) string {
	return filepath.Join(d, fmt.Sprintf("%s-%d-%d-%s.msl", hash(n.G), n.id, a.Height, a.Digest))
}
func (n *Node) backup(c Checkpoint) error {
	if os.Getenv("MSL_BACKUP_KEY") == "" {
		if _, e := os.Stat(filepath.Join(n.dir, "anchor.json")); !os.IsNotExist(e) {
			return denied
		}
		return nil
	}
	anchor := Anchor{c.State.Height, hash(c)}
	a := Archive{Height: anchor.Height, Digest: anchor.Digest, Salt: random(32), IV: random(12)}
	box, e := a.cipher(n)
	if e != nil {
		return e
	}
	a.Box = box.Seal(nil, a.IV, enc(c), a.context(n))
	for _, d := range n.targets() {
		if e = replaceSync(n.archiveFile(d, anchor), a); e != nil {
			return e
		}
	}
	return replaceSync(filepath.Join(n.dir, "anchor.json"), anchor)
}
func (n *Node) restoreArchive(anchor Anchor) error {
	for _, d := range n.targets() {
		var a Archive
		f := n.archiveFile(d, anchor)
		st, e := os.Stat(f)
		if e != nil || st.Size() > 2*snapshotLimit || read(f, &a) != nil || a.Height != anchor.Height || a.Digest != anchor.Digest {
			continue
		}
		box, e := a.cipher(n)
		if e != nil {
			continue
		}
		raw, e := box.Open(nil, a.IV, a.Box, a.context(n))
		var c Checkpoint
		if e != nil || json.Unmarshal(raw, &c) != nil || c.State.Height != anchor.Height || hash(c) != anchor.Digest || c.verify(n.G) != nil {
			continue
		}
		return replaceSync(n.checkpointFile(), c)
	}
	return denied
}
func (n *Node) repair() error {
	var ref Anchor
	e := read(filepath.Join(n.dir, "anchor.json"), &ref)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || ref.Height <= 0 || ref.Height%interval != 0 || len(ref.Digest) != 64 {
		return denied
	}
	var c Checkpoint
	if read(n.checkpointFile(), &c) == nil && hash(c) == ref.Digest && c.State.Height == ref.Height {
		return nil
	}
	return n.restoreArchive(ref)
}
