package main

import (
	"crypto/ecdsa"

	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestFiveGovernance(t *testing.T) {
	s := Snapshot5{Network: hash("net")}
	var keys []VotingKey
	for i := range 5 {
		var g Genesis
		k := addKey(&g, false)
		pub := g.Keys[0]
		keys = append(keys, k)
		f := Founder{PQ: g.PQ[0], Validator: random(32), Exchange: random(96), Admin: pub, Account: b64(random(32))}
		f.Signature = k.sign(f.message())
		if i < 4 {
			s.Members = append(s.Members, f)
			continue
		}
		s.Reg = Registry7{Lab: true, Now: 10, Queue: map[string]Candidate7{hash(f): {Member: f, Start: 4, Last: 10, Count: 4, Review: hash("owner")}}}
		c := Change5{Add: true, Member: f}
		submit := func(v Change5) bool { _, _, e := s.apply(enc(Item5{Change: &v}), 1); return e == nil }
		for j := range 3 {
			c.Votes = append(c.Votes, Ballot5{s.Members[j].Admin, keys[j].sign(c.message(s.Network))})
		}
		if !submit(c) {
			t.Fatal("quorum denied")
		}
		c.Votes[2] = c.Votes[0]
		if submit(c) {
			t.Fatal("duplicate vote")
		}
		c.Votes = c.Votes[:2]
		if submit(c) {
			t.Fatal("insufficient quorum")
		}
	}
}
func TestWallet5Transfer(t *testing.T) {
	sk, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	pk := elliptic.Marshal(sk.Curve, sk.X, sk.Y)
	h := sha256.Sum256(pk)
	from := "p5" + b64(h[:])
	s := Snapshot5{Network: hash("mobile"), Ledger: initial(Genesis{Wallets: []string{from}})}
	tx := Transfer{From: from, To: "p5" + b64(random(32)), Nonce: new(uint64), Ed: pk, Fee: "100", Value: "12"}
	d := sha256.Sum256(body(s.Network, tx))
	r, v, e := ecdsa.Sign(rand.Reader, sk, d[:])
	must(e)
	tx.Signature = hex.EncodeToString(append(r.FillBytes(make([]byte, 32)), v.FillBytes(make([]byte, 32))...))
	raw := enc(Item5{Transfer: &tx})
	next, _, e := s.apply(raw, 1)
	if e != nil || next.Ledger.Accounts[tx.To].Balance != "12" {
		t.Fatal(e)
	}
	if _, _, e = next.apply(raw, 2); e == nil {
		t.Fatal("replay")
	}
	tx.To = "p5" + b64(random(32))
	if _, _, e = s.apply(enc(Item5{Transfer: &tx}), 1); e == nil {
		t.Fatal("recipient substitution")
	}
}
