package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	bolt "go.etcd.io/bbolt"
	"math/bits"
	"os"
	"path/filepath"
	"testing"
)

func mobileFixture() (string, []byte, func([]byte) string) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	pk := elliptic.Marshal(k.Curve, k.X, k.Y)
	d := sha256.Sum256(pk)
	return "p5" + b64(d[:]), pk, func(b []byte) string {
		h := sha256.Sum256(b)
		r, s, e := ecdsa.Sign(rand.Reader, k, h[:])
		must(e)
		return hex.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
	}
}
func TestDelayed6(t *testing.T) {
	id, pub, sign := mobileFixture()
	dest, _, _ := mobileFixture()
	s := Snapshot5{Network: hash("lab"), Ledger: initial(Genesis{Wallets: []string{id}})}
	x := Transfer{From: id, To: dest, Value: "2500000000", Ed: pub, Fee: "100", Nonce: new(uint64)}
	x.Signature = sign(body(s.Network, x))
	m := Item5{Transfer: &x}
	pending, _, e := s.apply(enc(m), 8)
	if e != nil || pending.Limits[id].Unlock != 38 || pending.Ledger.Height != 0 || len(s.Limits) != 0 {
		t.Fatal("notice", e)
	}
	if _, _, e = pending.apply(enc(m), 38); e == nil {
		t.Fatal("notice replay")
	}
	m.Release = sign(enc([]any{"MSL6/release", s.Network, id, dest, x.Value, 0, x.Fee, 38}))
	if _, _, e = pending.apply(enc(m), 37); e == nil {
		t.Fatal("early")
	}
	done, _, e := pending.apply(enc(m), 38)
	if e != nil || done.Limits[id].Used != large6 || done.Limits[id].Unlock != 0 {
		t.Fatal(e)
	}
	x.Value = "7500000001"
	if done.spend6(x) {
		t.Fatal("cap")
	}
	done.Day++
	if !done.spend6(x) {
		t.Fatal("day reset")
	}
}
func TestParallel6(t *testing.T) {
	var ids []string
	var raw [][]byte
	net := hash("net")
	for range 32 {
		id, key, sign := mobileFixture()
		ids = append(ids, id)
		x := Transfer{From: id, To: "p5" + b64(random(32)), Value: "3", Ed: key, Fee: "100", Nonce: new(uint64)}
		x.Signature = sign(body(net, x))
		raw = append(raw, enc(Item5{Transfer: &x}))
	}
	s := Snapshot5{Network: net, Ledger: initial(Genesis{Wallets: ids})}
	next, n := s.batch6(raw, 1)
	if n != 32 || len(next.History) != 32 || len(next.Limits) != 32 || len(s.Limits) != 0 {
		t.Fatal("batch", n)
	}
	if _, n = s.batch6([][]byte{raw[0], raw[0]}, 1); n != 0 {
		t.Fatal("overlap")
	}
}
func TestQuorumIntersection6(t *testing.T) {
	for n := 4; n <= 10; n++ {
		for a := 0; a < 1<<n; a++ {
			if bits.OnesCount(uint(a))*3 <= 2*n {
				continue
			}
			for b := 0; b < 1<<n; b++ {
				if bits.OnesCount(uint(b))*3 > 2*n && bits.OnesCount(uint(a&b)) <= (n-1)/3 {
					t.Fatal(n, a, b)
				}
			}
		}
	}
}
func TestMirror6(t *testing.T) {
	d := t.TempDir()
	db, e := bolt.Open(filepath.Join(d, "state6.db"), 0600, nil)
	must(e)
	defer db.Close()
	var f Founding
	for range 4 {
		var g Genesis
		k := addKey(&g, false)
		v := Founder{PQ: g.PQ[0], Validator: random(32), Exchange: random(96), Admin: g.Keys[0], Account: b64(random(32))}
		v.Signature = k.sign(v.message())
		f.Members = append(f.Members, v)
	}
	s := start5(f)
	s.Height = 64
	a := App5{db: db, state: start5(f)}
	must(a.save6(s))
	corrupt := func(key string) {
		must(db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucket6).Put([]byte(key), []byte("damaged")) }))
	}
	corrupt("state")
	must(a.load6())
	if a.state.Height != 64 {
		t.Fatal("mirror")
	}
	corrupt("mirror")
	must(a.load6())
	corrupt("state")
	if a.load6() == nil {
		t.Fatal("both corrupted")
	}
	key := filepath.Join(d, "backup.key")
	must(os.WriteFile(key, random(32), 0600))
	t.Setenv("MSL_BACKUP_KEY", key)
	t.Setenv("MSL_REPLICAS", "")
	must(archive6(d, s))
	var arc Archive
	must(read(filepath.Join(d, "msl6-"+s.Network+"-64.archive"), &arc))
	n := &Node{G: Genesis{Protocol: "MSL6/" + s.Network}}
	box, e := arc.cipher(n)
	must(e)
	plain, e := box.Open(nil, arc.IV, arc.Box, arc.context(n))
	must(e)
	var copy Snapshot5
	must(inflate6(plain, &copy))
	if hash(copy) != hash(s) {
		t.Fatal("archive mismatch")
	}
	arc.Box[0] ^= 1
	if _, e := box.Open(nil, arc.IV, arc.Box, arc.context(n)); e == nil {
		t.Fatal("altered backup")
	}
}
func FuzzItem6(f *testing.F) {
	f.Add([]byte("{}"))
	f.Add([]byte(`{"Transfer":{"fee":"100"}}`))
	s := Snapshot5{Network: hash("fixture"), Ledger: initial(Genesis{})}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) < 8192 {
			_, _, _ = s.apply(b, 1)
		}
	})
}
