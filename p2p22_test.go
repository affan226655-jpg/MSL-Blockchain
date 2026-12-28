package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	ab "github.com/cometbft/cometbft/abci/types"
	"testing"
	"time"
)

type lab22 struct {
	*lab15
	keys []*ecdsa.PrivateKey
	ids  []string
	now  int64
}

func newLab22() *lab22 {
	l := &lab22{lab15: newLab15(), now: 2000000}
	for i := range 8 {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(e)
		raw, e := key.PublicKey.Bytes()
		must(e)
		id := idKey22(raw)
		l.ids = append(l.ids, id)
		l.keys = append(l.keys, key)
		l.s.Ledger.Accounts[id] = l.s.Ledger.Accounts[l.w[i].ID]
		delete(l.s.Ledger.Accounts, l.w[i].ID)
		l.s.Members[i].Account = id
		l.s.Members[i].Signature = l.admins[i].sign(l.s.Members[i].message())
	}
	return l
}
func (l *lab22) build(from, to int, value uint64, a Action22, signers ...int) Item5 {
	if a.Expiry == 0 {
		a.Expiry = l.now + 600
	}
	tx := Transfer{From: l.ids[from], To: l.ids[to], Value: fmt.Sprint(value), Fee: l.s.Ledger.Fee, Nonce: account(l.s.Ledger, l.ids[from]).Nonce}
	if len(signers) == 0 {
		signers = []int{from}
	}
	msg := sha256.Sum256(a.message(l.s.Network, tx))
	for i, k := range signers {
		key := l.keys[k]
		pk, e := key.PublicKey.Bytes()
		must(e)
		r, s, e := ecdsa.Sign(rand.Reader, key, msg[:])
		must(e)
		sig := fmt.Sprintf("%064x%064x", r, s)
		if i == 0 {
			tx.Ed = pk
			tx.Signature = sig
		} else {
			b, _ := hex.DecodeString(sig)
			a.Votes = append(a.Votes, Ballot5{pk, b})
		}
	}
	m := Item5{P2P: &a, Transfer: &tx, Certificate: &Cert11{Revision: l.s.Plan.Revision}}
	for _, d := range l.duty {
		m.Certificate.Votes = append(m.Certificate.Votes, Ballot5{d[32:], ed25519.Sign(d, l.s.message11(m))})
	}
	return m
}
func (l *lab22) block(t *testing.T, ok bool, ms ...Item5) {
	t.Helper()
	old := hash(l.s)
	a := App5{state: l.s}
	req := &ab.RequestFinalizeBlock{Height: l.s.Height + 1, Time: time.Unix(l.now, 0)}
	for _, m := range ms {
		req.Txs = append(req.Txs, enc(m))
	}
	r, e := a.FinalizeBlock(context.Background(), req)
	if e != nil || hash(l.s) != old || !valid8(a.pending) {
		t.Fatal("atomicity", e)
	}
	for _, v := range r.TxResults {
		if (v.Code == 0) != ok {
			t.Fatalf("height %d unexpected result %d", req.Height, v.Code)
		}
	}
	l.s = a.pending
}
func TestP2P22(t *testing.T) {
	l := newLab22()
	x := Action22{Kind: "register", Name: "rahul@msl"}
	l.block(t, true, l.build(0, 0, 0, x))
	l.block(t, false, l.build(1, 1, 0, x))
	if l.s.People.Names["100000001"] != l.ids[0] {
		t.Fatal("number")
	}
	l.block(t, true, l.build(0, 0, unit8, Action22{Kind: "request", At: l.now + 300}))
	x = Action22{Kind: "invoice", Ref: "1", Name: "rahul@msl"}
	l.block(t, false, l.build(1, 0, unit8+1, x))
	pay := l.build(1, 0, unit8, x)
	l.block(t, true, pay)
	l.block(t, false, pay)
	l.block(t, false, l.build(1, 0, unit8, x))
	l.block(t, true, l.build(1, 0, unit8, Action22{Kind: "hold", At: l.now + 120}))
	l.block(t, false, l.build(1, 0, unit8, Action22{Kind: "release", Ref: "1"}))
	l.block(t, true, l.build(0, 1, 0, Action22{Kind: "accept", Ref: "1"}))
	l.block(t, true, l.build(1, 0, unit8, Action22{Kind: "release", Ref: "1"}))
	l.block(t, true, l.build(0, 1, unit8, Action22{Kind: "india-uae"}))
	if len(l.s.History) != 3 {
		t.Fatal("receipt")
	}
	l.block(t, false, l.build(1, 2, unit8, Action22{Kind: "pay", Name: "rahul@msl"}))
	l.block(t, false, l.build(1, 0, unit8, Action22{Kind: "pay", Expiry: l.now}))
}
func TestTimed22(t *testing.T) {
	l := newLab22()
	l.block(t, true, l.build(0, 1, unit8, Action22{Kind: "schedule", At: l.now + 30, Every: 60, Count: 3}))
	l.block(t, true, l.build(0, 1, unit8, Action22{Kind: "hold", At: l.now + 50}))
	l.now += 30
	l.block(t, true)
	l.block(t, true)
	if len(l.s.History) != 1 {
		t.Fatal("double execution")
	}
	l.now += 60
	l.block(t, true)
	l.block(t, true, l.build(0, 0, 0, Action22{Kind: "cancel", Ref: "0"}))
	l.now += 600
	l.block(t, true)
	if len(l.s.History) != 2 || len(l.s.profile22(l.ids[0]).Jobs) != 0 {
		t.Fatal("cancel or return")
	}
}
func TestRecovery22(t *testing.T) {
	l := newLab22()
	en := Action22{Kind: "enroll", Guardian: l.ids[2], Backup: l.ids[3]}
	l.block(t, false, l.build(0, 0, 0, en, 0, 2, 2))
	l.block(t, true, l.build(0, 0, 0, en, 0, 2, 3))
	l.block(t, true, l.build(0, 1, 25*unit8, Action22{Kind: "notice"}, 0, 2))
	pay := Action22{Kind: "pay", Ref: "1"}
	l.block(t, false, l.build(0, 1, 25*unit8, pay, 0, 2))
	for range 30 {
		l.block(t, true)
	}
	l.block(t, true, l.build(0, 1, 25*unit8, pay, 0, 2))
	l.block(t, true, l.build(0, 0, 0, Action22{Kind: "freeze"}, 2))
	l.block(t, false, l.build(0, 1, unit8, Action22{Kind: "pay"}))
	l.block(t, false, l.build(0, 4, 0, Action22{Kind: "recover"}, 2, 4))
	l.block(t, true, l.build(0, 4, 0, Action22{Kind: "recover"}, 2, 3, 4))
	l.block(t, false, l.build(0, 4, 0, Action22{Kind: "rotate"}, 4))
	l.now += 2 * day22
	l.block(t, true, l.build(0, 4, 0, Action22{Kind: "rotate"}, 4))
	l.block(t, false, l.build(0, 1, unit8, Action22{Kind: "pay"}, 4))
	l.now += day22
	l.block(t, false, l.build(0, 1, unit8, Action22{Kind: "pay"}))
	l.block(t, true, l.build(0, 1, unit8, Action22{Kind: "pay"}, 4))
	if !l.s.managed22(l.ids[0]) {
		t.Fatal("legacy guard")
	}
}

func TestBurst22(t *testing.T) {
	l := newLab22()
	start := time.Now()
	for range 32 {
		var batch []Item5
		for i := range 8 {
			batch = append(batch, l.build(i, (i+1)%8, unit8/10, Action22{Kind: "pay"}))
		}
		l.block(t, true, batch...)
	}
	if len(l.s.History) != 256 {
		t.Fatal("lost payments")
	}
	seen := map[string]bool{}
	for _, p := range l.s.History {
		if seen[p.ID] {
			t.Fatal("duplicate receipt")
		}
		seen[p.ID] = true
	}
	for _, id := range l.ids {
		if *l.s.Ledger.Accounts[id].Nonce != 32 {
			t.Fatal("nonce drift")
		}
	}
	t.Log("256 signed payments, 32 finalized ABCI blocks, elapsed", time.Since(start))
}
func TestOldRoute22(t *testing.T) {
	l := newLab22()
	l.block(t, true, l.build(0, 0, 0, Action22{Kind: "enroll", Guardian: l.ids[2], Backup: l.ids[3]}, 0, 2, 3))
	l.block(t, true, l.build(0, 4, 0, Action22{Kind: "recover"}, 2, 3, 4))
	l.now += 2 * day22
	l.block(t, true, l.build(0, 4, 0, Action22{Kind: "rotate"}, 4))
	l.now += day22
	// A correctly signed old-format transfer from the retired device must fail.
	raw, e := l.keys[0].PublicKey.Bytes()
	must(e)
	tx := Transfer{From: l.ids[0], To: l.ids[1], Ed: raw, Nonce: l.s.Ledger.Accounts[l.ids[0]].Nonce, Value: "100", Fee: l.s.Ledger.Fee}
	sign := func(domain string) {
		h := sha256.Sum256(body(domain, tx))
		r, s, e := ecdsa.Sign(rand.Reader, l.keys[0], h[:])
		must(e)
		tx.Signature = fmt.Sprintf("%064x%064x", r, s)
		if !mobileOK(domain, tx) {
			t.Fatal("invalid test signature")
		}
	}
	sign(l.s.Network)
	m := Item5{Transfer: &tx, Certificate: &Cert11{Revision: l.s.Plan.Revision}}
	for _, k := range l.duty {
		m.Certificate.Votes = append(m.Certificate.Votes, Ballot5{k[32:], ed25519.Sign(k, l.s.message11(m))})
	}
	if !l.s.check11(m) {
		t.Fatal("fixture missing shard signatures")
	}
	l.block(t, false, m)
	if _, n := l.s.batch6([][]byte{enc(m), enc(m)}, l.s.Height+1); n != 0 {
		t.Fatal("old key accepted by batch")
	}
	p := Action15{Kind: "register", Terms: Terms15{ID: "merchant22", Merchant: tx.From, Expiry: 100}}
	tx.Value = "0"
	tx.To = tx.From
	sign(p.domain(l.s.Network))
	if _, e := l.s.pay15(Item5{Transfer: &tx, Pay: &p}, l.s.Height+1); e == nil {
		t.Fatal("old key accepted by merchant route")
	}
}
