package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestMirror12(t *testing.T) {
	var a, b Record111
	must(read("evidence/block131.json", &a))
	must(read("evidence/block140.json", &b))
	c := config12{Network: network111, Pin: pin111, Region: "local"}
	p := update12{false, delta11(a.State, b.State), root11(b.State), b.Header}
	full := update12{true, Delta11{From: 131, Base: root11(a.State), State: b.State}, p.Root, b.Header}
	if _, e := full.verified(a, c); e != nil {
		t.Fatal(e)
	}
	bad := p
	bad.Header = a.Header
	if _, e := bad.verified(a, c); e == nil {
		t.Fatal("wrong commit")
	}
	d := t.TempDir()
	must(publish12(d, c, a))
	var hits atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write(enc(bad)) }))
	defer local.Close()
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(enc(p)) }))
	defer remote.Close()
	c.Sources = []source12{{"remote", remote.URL}, {"local", local.URL}}
	must(pull12(d, c))
	got, e := current12(d, c)
	if e != nil || got.State.Height != 140 || hits.Load() != 1 || publish12(d, c, a) == nil {
		t.Fatal("failover or rollback")
	}
	must(os.Remove(filepath.Join(d, p.Root, "shard-0.json")))
	if _, e = current12(d, c); e == nil {
		t.Fatal("missing partition")
	}
	must(publish12(t.TempDir(), c, got))
}
func TestDirectory12(t *testing.T) {
	var b Record111
	must(read("evidence/block140.json", &b))
	s := b.State
	a := &App5{state: s}
	path := filepath.Join(t.TempDir(), "directory")
	t.Setenv("MSL12_DIRECTORY", path)
	var id string
	for k := range s.Ledger.Accounts {
		id = k
		break
	}
	m := Item5{Transfer: &Transfer{From: id, To: id}}
	p := endpoint12{"https://peer.invalid", s.groups11()[lane11(id, s.Plan.Count)][0]}
	must(persist(path, directory12{s.Network, []endpoint12{p}}))
	if l, e := a.targets12(s, m); e != nil || len(l) != 1 {
		t.Fatal(e)
	}
	if a.checkPeer12(p, nil, Ballot5{}) {
		t.Fatal("bad peer")
	}
	if l, e := a.targets12(s, m); e != nil || len(l) != 0 {
		t.Fatal("endpoint still active")
	}
	must(replaceSync(path, directory12{"wrong", nil}))
	if _, e := a.targets12(s, m); e == nil {
		t.Fatal("foreign directory")
	}
}
func TestApprovals12(t *testing.T) {
	s, ks, _ := fixture7()
	var votes []Ballot5
	d := t.TempDir()
	for i := 0; i < quor(len(s.Members)); i++ {
		v, e := endorse12(s, d, ks[i])
		must(e)
		votes = append(votes, v)
	}
	if !approved12(s, votes) || approved12(s, votes[1:]) || approved12(s, append(votes[1:], votes[1])) {
		t.Fatal("quorum")
	}
	votes[0].Signature[100] ^= 1
	if approved12(s, votes) {
		t.Fatal("modified hybrid vote")
	}
	s.Version++
	if _, e := endorse12(s, d, ks[0]); e == nil {
		t.Fatal("conflicting endorsement")
	}
}

func TestCrossServer12(t *testing.T) {
	s := Snapshot5{Network: hash("cross-server fixture"), Plan: &Plan11{Count: 2, Revision: 1}}
	var keys []ed25519.PrivateKey
	for range 8 {
		pub, k, e := ed25519.GenerateKey(nil)
		must(e)
		keys = append(keys, k)
		s.Members = append(s.Members, Founder{Duty: pub})
	}
	pub, k, e := ed25519.GenerateKey(nil)
	must(e)
	other := random(32)
	other[0] = pub[0] ^ 1
	tx := Transfer{From: b64(pub), To: b64(other), Nonce: new(uint64), Value: "125", Fee: "100"}
	tx.Signature = hex.EncodeToString(ed25519.Sign(k, body(s.Network, tx)))
	s.Ledger = initial(Genesis{Wallets: []string{tx.From}})
	d := directory12{Network: s.Network}
	for _, key := range keys {
		server := httptest.NewServer(&App5{state: s, duty: key})
		defer server.Close()
		d.Peers = append(d.Peers, endpoint12{server.URL, b64(key[32:])})
	}
	path := filepath.Join(t.TempDir(), "peers.json")
	t.Setenv("MSL12_DIRECTORY", path)
	a := &App5{state: s}
	raw := enc(Item5{Transfer: &tx})
	partial := directory12{Network: s.Network}
	for _, p := range d.Peers {
		for _, key := range s.groups11()[0] {
			if p.Duty == key {
				partial.Peers = append(partial.Peers, p)
			}
		}
	}
	must(persist(path, partial))
	if _, e := a.collect11(raw); e == nil {
		t.Fatal("missing committee")
	}
	must(replaceSync(path, d))
	signed, e := a.collect11(raw)
	must(e)
	next, _, e := s.apply(signed, 1)
	if e != nil || account(next.Ledger, tx.To).Balance != "125" || account(next.Ledger, tx.From).Balance != "9999999775" {
		t.Fatal(e)
	}
	if _, _, e := next.apply(signed, 2); e == nil {
		t.Fatal("replay")
	}
}
