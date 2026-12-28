package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const interval = 64
const snapshotLimit = 16 << 20

// A checkpoint is authenticated by the same votes as the committed block.
// Only compact certificates are needed; transaction bodies can expire.
type Checkpoint struct {
	State State
	Seal  Block
}

func checkpoint(s State, b Block) Checkpoint { b.Txs = nil; return Checkpoint{s, b} }
func (c Checkpoint) verify(g Genesis) error {
	s, b := c.State, c.Seal
	h := b.Header
	_, reg, e := roster(g, s.Changes, h.Height+1)
	if e != nil || reg != s.Registry {
		return errors.New("invalid checkpoint roster")
	}
	prior := s.Changes
	if h.Admission != "" {
		if len(prior) == 0 || prior[len(prior)-1].Header != h {
			return errors.New("missing membership change")
		}
		prior = prior[:len(prior)-1]
	}
	active, _, e := roster(g, prior, h.Height)
	if e != nil {
		return e
	}
	if h.Height <= 0 || s.Height != h.Height || s.Tip != tip(b) || h.Network != hash(g) || len(b.Txs) != 0 ||
		!cert(active, h, b.Round, b.Prepared, "prepare") || !cert(active, h, b.Round, b.Votes, "commit") || !beaconOK(g, b) {
		return errors.New("unverified checkpoint")
	}
	if s.Shards != 1 && s.Shards != 2 && s.Shards != 4 && s.Shards != 8 || s.Quiet < 0 || s.Quiet > 3 {
		return errors.New("invalid layout")
	}
	for id, a := range s.Accounts {
		if _, ok := public(id); !ok || a.Nonce == nil {
			return errors.New("invalid account")
		}
	}
	s.cache = nil
	if root(s) != h.Root {
		return errors.New("checkpoint root mismatch")
	}
	return nil
}
func (n *Node) checkpointFile() string { return filepath.Join(n.dir, "checkpoint.json") }
func (n *Node) writeCheckpoint(c Checkpoint) error {
	if e := c.verify(n.G); e != nil {
		return e
	}
	if len(enc(c)) > snapshotLimit {
		return errors.New("snapshot too large, retaining full history")
	}
	if e := n.backup(c); e != nil {
		return e
	}
	if e := replaceSync(n.checkpointFile(), c); e != nil {
		return e
	}
	var saved Checkpoint
	if e := read(n.checkpointFile(), &saved); e != nil {
		return e
	}
	if e := saved.verify(n.G); e != nil {
		return e
	}
	n.snap = &saved
	return nil
}
func (n *Node) prune() error {
	if n.snap == nil {
		return nil
	}
	before := n.snap.State.Height - interval
	entries, e := os.ReadDir(n.dir)
	if e != nil {
		return e
	}
	for _, f := range entries {
		base := strings.TrimSuffix(f.Name(), ".journal")
		if !strings.HasSuffix(base, ".block") {
			continue
		}
		h, e := strconv.Atoi(strings.TrimSuffix(base, ".block"))
		if e == nil && h > 0 && h <= before && base == fmt.Sprintf("%012d.block", h) {
			if e = os.Remove(filepath.Join(n.dir, f.Name())); e != nil {
				return e
			}
		}
	}
	return nil
}
func (n *Node) loadCheckpoint() error {
	n.snap = nil
	var c Checkpoint
	e := read(n.checkpointFile(), &c)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if e = c.verify(n.G); e != nil {
		return e
	}
	n.snap = &c
	n.S = c.State
	n.S.cache = buildTree(n.S.Accounts)
	active, _, err := roster(n.G, n.S.Changes, n.S.Height+1)
	if err != nil {
		return err
	}
	n.S.active = &active
	return nil
}
func (n *Node) installCheckpoint(c Checkpoint) error {
	if c.State.Height <= n.S.Height || c.State.Height%interval != 0 {
		return errors.New("stale or off-cycle snapshot")
	}
	if e := n.writeCheckpoint(c); e != nil {
		return e
	}
	n.S = n.snap.State
	n.S.cache = buildTree(n.S.Accounts)
	active, _, err := roster(n.G, n.S.Changes, n.S.Height+1)
	if err != nil {
		return err
	}
	n.S.active = &active
	n.refreshSigner()
	n.pool = nil
	n.reset()
	if n.mesh != nil {
		n.mesh.recoveredSnapshots.Add(1)
	}
	return n.prune()
}
func (n *Node) trySnapshot(i int, height int) {
	var c Checkpoint
	if !n.call(i, "/checkpoint", height, &c) {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if c.State.Height == height && height > n.S.Height {
		_ = n.installCheckpoint(c)
	}
}
