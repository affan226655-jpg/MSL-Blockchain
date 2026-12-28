package main

import (
	"bytes"

	"testing"
)

func TestHybrid(t *testing.T) {
	for _, kind := range []string{"q1", "q2"} {
		a, b := newWallet(kind), newWallet("classic")
		g := Genesis{Wallets: []string{a.ID, b.ID}}
		s := initial(g)
		tx := a.send(s.Tip, b.ID, "100", "100", 0)
		if _, _, e := execute(s.Tip, s, []Transfer{tx}); e != nil {
			t.Fatal(e)
		}
		tx.Proof[0] ^= 1
		if _, _, e := execute(s.Tip, s, []Transfer{tx}); e == nil {
			t.Fatal("bad PQ signature")
		}
	}
}
func TestParallel(t *testing.T) {
	var g Genesis
	var keys []Wallet
	for range 64 {
		w := newWallet("classic")
		g.Wallets = append(g.Wallets, w.ID)
		keys = append(keys, w)
	}
	s := initial(g)
	req := Request{Network: s.Tip, Accounts: s.Accounts, Minimum: s.Fee}
	for i := range 32 {
		req.Transfers = append(req.Transfers, keys[i].send(s.Tip, keys[i+32].ID, "100", "100", 0))
	}
	a, b := run(req), serial(req)
	if a.Burn != "3200" || !bytes.Equal(enc(a), enc(b)) {
		t.Fatal("parallel mismatch")
	}
	req.Transfers[0] = keys[0].send(s.Tip, keys[33].ID, "100", "100", 0)
	if run(req).Error == "" {
		t.Fatal("overlap")
	}
}
func TestReceipt(t *testing.T) {
	g := Genesis{}
	var keys []VotingKey
	for range 6 {
		g.Transport = append(g.Transport, random(32))
		keys = append(keys, addKey(&g, false))
	}
	b := Block{Txs: []Transfer{{Value: "1"}, {Value: "2"}, {Value: "3"}}, Votes: map[int][]byte{}}
	b.Header = Header{Network: hash(g), Parent: hash(g), Height: 1, Transactions: merkle([]string{hash(b.Txs[0]), hash(b.Txs[1]), hash(b.Txs[2])})}
	b.Prepared = map[int][]byte{}
	for i := range 6 {
		b.Prepared[i] = keys[i].sign(msg("prepare", b.Header, 0))
		b.Votes[i] = keys[i].sign(msg("commit", b.Header, 0))
	}
	for i := range 3 {
		p, e := receipt(b, i)
		if e != nil || p.check(g) != nil {
			t.Fatal("receipt")
		}
		p.Tx.Value = "9"
		if p.check(g) == nil {
			t.Fatal("modified proof")
		}
	}
}
