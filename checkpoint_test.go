package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCertifiedCheckpoint(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	must(os.WriteFile(key, random(32), 0600))
	t.Setenv("MSL_BACKUP_KEY", key)
	replica := t.TempDir()
	t.Setenv("MSL_REPLICAS", replica)
	a, b := newWallet("classic"), newWallet("classic")
	g := Genesis{Protocol: protocol, Wallets: []string{a.ID, b.ID}}
	var keys []VotingKey
	for range 6 {
		g.Transport = append(g.Transport, random(32))
		keys = append(keys, addKey(&g, false))
	}
	shares := drawSetup(&g)
	n := &Node{dir: t.TempDir(), G: g}
	must(n.recover())
	for height := 1; height <= 129; height++ {
		tx := a.send(n.net, b.ID, "10", "100", uint64(height-1))
		txs := []Transfer{tx}
		_, h, e := execute(n.net, n.S, txs)
		must(e)
		blk := Block{Header: h, Txs: txs, Prepared: map[int][]byte{}, Votes: map[int][]byte{}}
		parts := map[int][]byte{}
		order := n.view(0).order()
		for _, i := range order[:4] {
			blk.Prepared[i] = keys[i].sign(msg("prepare", h, 0))
			blk.Votes[i] = keys[i].sign(msg("commit", h, 0))
			parts[i] = drawShare(i, shares[i], h)
		}
		blk.Beacon, e = combine(g, h, parts)
		must(e)
		if height == 1 {
			delete(parts, order[0])
			if _, e = combine(g, h, parts); e == nil {
				t.Fatal("three shares accepted")
			}
			parts[order[4]] = drawShare(order[4], shares[order[4]], h)
			other, e := combine(g, h, parts)
			if e != nil || !bytes.Equal(other, blk.Beacon) {
				t.Fatal("draw depends on voters")
			}
			faulty := blk
			faulty.Beacon = nil
			if n.commit(faulty, false) == nil {
				t.Fatal("missing draw accepted")
			}
		}
		if e = n.commit(blk, false); e != nil {
			t.Fatal(height, e)
		}
	}
	files, _ := filepath.Glob(filepath.Join(n.dir, "*.block"))
	if len(files) != 65 || n.snap == nil || n.snap.State.Height != 128 {
		t.Fatal("pruning", len(files))
	}
	if _, e := os.Stat(path(n.dir, 64)); !os.IsNotExist(e) {
		t.Fatal("old body retained")
	}
	dest := &Node{G: g, dir: t.TempDir()}
	must(dest.recover())
	bad := *n.snap
	bad.State.Burn++
	if dest.installCheckpoint(bad) == nil || dest.S.Height != 0 {
		t.Fatal("tampered snapshot")
	}
	if n.rangeAfter(dest.view(0)).CheckpointHeight != 128 {
		t.Fatal("snapshot not offered")
	}
	if e := dest.installCheckpoint(*n.snap); e != nil {
		t.Fatal(e)
	}
	tail := n.rangeAfter(dest.view(0))
	if len(tail.Blocks) != 1 {
		t.Fatal("missing suffix")
	}
	must(dest.commit(tail.Blocks[0], false))
	if dest.installCheckpoint(*n.snap) == nil {
		t.Fatal("rollback")
	}
	must(dest.recover())
	must(n.recover())
	if dest.S.Tip != n.S.Tip || dest.S.Height != 129 {
		t.Fatal("divergent sync")
	}
	var anchor Anchor
	must(read(filepath.Join(n.dir, "anchor.json"), &anchor))
	must(os.WriteFile(n.checkpointFile(), []byte("corrupt"), 0600))
	must(os.WriteFile(n.archiveFile(n.dir, anchor), []byte("bad"), 0600))
	must(n.recover())
	if n.S.Tip != dest.S.Tip {
		t.Fatal("remote repair")
	}
	must(os.WriteFile(n.checkpointFile(), []byte("broken"), 0600))
	must(os.WriteFile(key, random(32), 0600))
	if n.recover() == nil {
		t.Fatal("wrong key accepted")
	}
	t.Log("129 certified blocks, pruned through 64, resumed from checkpoint 128 plus one block")
}
func TestShardAtomicityAndMerge(t *testing.T) {
	var wallets []Wallet
	g := Genesis{Protocol: protocol}
	for range 64 {
		w := newWallet("classic")
		g.Wallets = append(g.Wallets, w.ID)
		wallets = append(wallets, w)
	}
	s := initial(g)
	net := s.Tip
	for i := range 2 {
		var txs []Transfer
		for j := range 32 {
			txs = append(txs, wallets[j].send(net, wallets[j+32].ID, "200", s.Fee, uint64(i)))
		}
		next, h, e := execute(net, s, txs)
		must(e)
		check := next
		check.cache = nil
		if root(check) != h.Root {
			t.Fatal("merkle mismatch")
		}
		s = next
	}
	if s.Shards != 8 {
		t.Fatal("failed split")
	}
	old := root(s)
	dst := 32
	for dst < 64 && shard(prefix(wallets[dst].ID), 8) == shard(prefix(wallets[0].ID), 8) {
		dst++
	}
	if dst == 64 {
		t.Skip()
	}
	s.Accounts[wallets[dst].ID] = Account{"999999999999999999", new(uint64)}
	s.cache = nil
	old = root(s)
	bad := wallets[0].send(net, wallets[dst].ID, "1", s.Fee, 2)
	other := wallets[1].send(net, wallets[2].ID, "1", s.Fee, 2)
	failed, _, e := execute(net, s, []Transfer{other, bad})
	if e == nil || root(failed) != old || *s.Accounts[wallets[1].ID].Nonce != 2 {
		t.Fatal("partial cross-shard write")
	}
	for i := range 12 {
		tx := wallets[0].send(net, wallets[1].ID, "1", s.Fee, uint64(i+2))
		next, h, e := execute(net, s, []Transfer{tx})
		must(e)
		ref := next
		ref.cache = nil
		if h.Root != root(ref) {
			t.Fatal("tree divergence")
		}
		s = next
	}
	if s.Shards != 1 {
		t.Fatal("merge")
	}
}
