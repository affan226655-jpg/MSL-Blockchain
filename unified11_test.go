package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"reflect"
	"testing"
)

func TestShardQuorum11(t *testing.T) {
	var keys []ed25519.PrivateKey
	s := Snapshot5{Network: hash("example"), Plan: &Plan11{Count: 2, Revision: 1}}
	for range 8 {
		pub, sk, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		keys = append(keys, sk)
		s.Members = append(s.Members, Founder{Duty: pub})
	}
	pub, sk, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	other := random(32)
	other[0] = pub[0] ^ 1
	tx := Transfer{From: b64(pub), To: b64(other), Nonce: new(uint64), Value: "125", Fee: "100"}
	tx.Signature = hex.EncodeToString(ed25519.Sign(sk, body(s.Network, tx)))
	s.Ledger = initial(Genesis{Wallets: []string{tx.From}})
	m := Item5{Transfer: &tx, Certificate: &Cert11{Revision: 1}}
	msg := s.message11(m)
	group := s.groups11()[lane11(tx.From, 2)]
	for _, side := range []bool{true, false} {
		for _, key := range keys {
			match := false
			for _, v := range group {
				if b64(key[32:]) == v {
					match = true
				}
			}
			if match == side {
				m.Certificate.Votes = append(m.Certificate.Votes, Ballot5{key[32:], ed25519.Sign(key, msg)})
			}
		}
		if side {
			if s.check11(m) {
				t.Fatal("single committee accepted")
			}
			if _, _, err := s.apply(enc(m), 1); err == nil {
				t.Fatal("partial write")
			}
			if _, n := s.batch6([][]byte{enc(m), enc(m)}, 1); n != 0 {
				t.Fatal("batch bypass")
			}
		}
	}
	if !s.check11(m) {
		t.Fatal("missing both approvals")
	}
	next, _, err := s.apply(enc(m), 1)
	if err != nil || account(next.Ledger, tx.To).Balance != "125" || account(next.Ledger, tx.From).Balance != "9999999775" {
		t.Fatal("atomic payment", err)
	}
	if _, _, err = next.apply(enc(m), 2); err == nil {
		t.Fatal("replay")
	}
	if account(s.Ledger, tx.To).Balance != "0" {
		t.Fatal("original changed")
	}
	tx.Value = "5"
	if s.check11(m) {
		t.Fatal("substitution")
	}
	tx.Value = "125"
	first := m.Certificate.Votes[0]
	m.Certificate.Votes[0] = m.Certificate.Votes[1]
	if s.check11(m) {
		t.Fatal("duplicate")
	}
	m.Certificate.Votes[0] = first
	s.Plan.Revision++
	if s.check11(m) {
		t.Fatal("stale")
	}
}
func TestRolling11(t *testing.T) {
	s := Snapshot5{Network: "n", Plan: &Plan11{Count: 2}, Members: make([]Founder, 8)}
	for i := range s.Members {
		s.Members[i].Duty = random(32)
	}
	for h := int64(6); h <= 9; h++ {
		s.History = append(s.History, Payment5{Height: h})
		s.advance11(s, h)
	}
	if s.Plan.Count != 4 {
		t.Fatal(s.Plan)
	}
	for h := int64(10); h <= 21; h++ {
		s.advance11(s, h)
	}
	if s.Plan.Count != 2 || s.Plan.Merges != 1 {
		t.Fatal(s.Plan)
	}
	a := s.groups11()
	s.advance11(s, 64)
	if reflect.DeepEqual(a, s.groups11()) {
		t.Fatal("no rotation")
	}
}
