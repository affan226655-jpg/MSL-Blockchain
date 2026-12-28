package main

import (
	bolt "go.etcd.io/bbolt"
	"msl.local/executor/light6"
	"path/filepath"
	"testing"
	"time"
)

func TestSandbox81(t *testing.T) {
	a, b := "p5"+b64(random(32)), "p5"+b64(random(32))
	net, pin := hash("n"), hash("p")
	for _, n := range []string{"0", "-1", "100000001", "2500000000", "999999999999999999"} {
		if _, e := quote81(net, pin, a, b, n, 10, 100); e == nil {
			t.Fatal(n)
		}
	}
	q, e := quote81(net, pin, a, b, "100000000", 10, 100)
	must(e)
	db, e := bolt.Open(filepath.Join(t.TempDir(), "sandbox.db"), 0600, nil)
	must(e)
	defer db.Close()
	must(store81(db, q))
	if e := store81(db, q); e == nil {
		t.Fatal("duplicate")
	}
	if _, e := settle81(db, q.ID, [2]light6.Proof{}, time.Unix(110, 0)); e == nil {
		t.Fatal("invalid proof")
	}
	r, e := settle81(db, q.ID, [2]light6.Proof{}, time.Unix(700, 0))
	must(e)
	if r.Status != "EXPIRED" || r.Payment != "" {
		t.Fatal("expiry")
	}
}
func TestModel81(t *testing.T) {
	if modelScore81(5, 5, 9) != -1 || modelScore81(40, 40, 100) <= modelScore81(0, 4, 100) || trained81() != fit81() {
		t.Fatal("model")
	}
}
