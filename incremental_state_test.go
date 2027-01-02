package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"msl.local/executor/light6"
)

func TestIncrementalCommitmentKeepsExactRoot(t *testing.T) {
	var a, b Record111
	must(read("evidence/block131.json", &a))
	must(read("evidence/block140.json", &b))
	var previous *light6.Tree
	for _, s := range []Snapshot5{a.State, b.State, a.State, b.State} {
		m, tree := commitmentFrom(s, previous)
		full, ref := commitment(s)
		if tree.Nodes != ref.Nodes || m != full || !bytes.Equal(light6.Root(m, tree.Nodes[1]), digest5(s)) {
			t.Fatal("incremental root differs from full root")
		}
		for id := range s.Ledger.Accounts {
			p := tree.Path(id)
			p.Meta = m
			if !bytes.Equal(p.Root(id), digest5(s)) {
				t.Fatal("proof mismatch", id)
			}
		}
		previous = tree
	}
	// Exercise account additions, removal, nonce, amount, limits and history
	// using isolated fixture data, not a signed network update.
	s := b.State
	prev := previous
	for i := 0; i < 40; i++ {
		s.Ledger.Accounts = maps.Clone(s.Ledger.Accounts)
		digest := sha256.Sum256([]byte(fmt.Sprint(i)))
		id := b64(digest[:])
		s.Ledger.Accounts[id] = Account{"123", new(uint64)}
		if i%3 == 0 {
			delete(s.Ledger.Accounts, id)
		}
		if i%4 == 0 {
			s.History = append(append([]Payment5(nil), s.History...), Payment5{Height: s.Height, ID: fmt.Sprint(i), From: id, To: id, Amount: "1", Fee: "0"})
			// commitment assumes transfer history refers to existing account buckets.
			if _, ok := s.Ledger.Accounts[id]; !ok {
				s.Ledger.Accounts[id] = Account{"123", new(uint64)}
			}
		}
		m, next := commitmentFrom(s, prev)
		_, full := commitment(s)
		if next.Nodes != full.Nodes || !bytes.Equal(light6.Root(m, next.Nodes[1]), digest5(s)) {
			t.Fatalf("mutation %d", i)
		}
		prev = next
	}
}

func TestIncrementalLeafAndBranchChanges(t *testing.T) {
	old := new(light6.Tree)
	old.Buckets[7] = map[string]light6.Row{"a": {Balance: "5"}}
	old.Build()
	next := new(light6.Tree)
	next.Buckets[7] = map[string]light6.Row{"a": {Balance: "6"}}
	next.Buckets[10] = map[string]light6.Row{} // nil and empty differ on wire
	if got := next.BuildFrom(old); got != 2 {
		t.Fatal("rehashed leaves", got)
	}
	full := new(light6.Tree)
	full.Buckets = next.Buckets
	full.Build()
	if full.Nodes != next.Nodes || old.Nodes[1] == next.Nodes[1] {
		t.Fatal("changed tree mismatch")
	}
	if got := full.BuildFrom(next); got != 0 {
		t.Fatal("unchanged leaf rehash", got)
	}
}

// Signed historical fixtures, two local HTTP origins and intentionally added
// RTT simulate a slow/unavailable source. This is not a geographic WAN test.
func TestCompressedIncrementalMirror(t *testing.T) {
	var a, b Record111
	must(read("evidence/block131.json", &a))
	must(read("evidence/block140.json", &b))
	c := config12{Network: network111, Pin: pin111, Region: "local"}
	p := update12{false, delta11(a.State, b.State), root11(b.State), b.Header}
	d := t.TempDir()
	must(publish12(d, c, a))
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(75 * time.Millisecond)
		http.Error(w, "unavailable", 503)
	}))
	defer local.Close()
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(125 * time.Millisecond)
		writeUpdate12(w, r, p)
	}))
	defer remote.Close()
	c.Sources = []source12{{Region: "local", Origin: local.URL}, {Region: "remote", Origin: remote.URL}}
	started := time.Now()
	must(pull12(d, c))
	got, e := current12(d, c)
	if e != nil || got.State.Height != b.State.Height {
		t.Fatal("mirror", e)
	}
	if publish12(d, c, a) == nil {
		t.Fatal("rollback succeeded")
	}
	// Wire compatibility: no Accept-Encoding returns uncompressed JSON.
	req := httptest.NewRequest("POST", "/v12/delta", nil)
	rec := httptest.NewRecorder()
	writeUpdate12(rec, req, p)
	var decoded update12
	if rec.Header().Get("Content-Encoding") != "" || json.Unmarshal(rec.Body.Bytes(), &decoded) != nil || decoded.Root != p.Root {
		t.Fatal("legacy JSON")
	}
	req.Header.Set("Accept-Encoding", "gzip")
	compressed := httptest.NewRecorder()
	writeUpdate12(compressed, req, p)
	if compressed.Header().Get("Content-Encoding") != "gzip" || compressed.Body.Len() >= rec.Body.Len() {
		t.Fatal("compression did not reduce bytes")
	}
	t.Logf("signed checkpoint delta raw=%d compressed=%d bytes; simulated delayed replica failover=%s", rec.Body.Len(), compressed.Body.Len(), time.Since(started))
}
