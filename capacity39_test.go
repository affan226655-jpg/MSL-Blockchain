package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	ab "github.com/cometbft/cometbft/abci/types"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func adaptive39(t *testing.T) Snapshot5 {
	t.Helper()
	s, k, _ := fixture7()
	q := poPlan(s, k)
	q.Policy.MaxKiB39 = 2048
	if _, _, e := s.proposePo(q); e == nil {
		t.Fatal("unsigned upgrade")
	}
	q.Votes = nil
	for i := range quor(len(s.Members)) {
		q.Votes = append(q.Votes, Ballot5{s.Members[i].Admin, k[i].sign(q.message(s.Network))})
	}
	n, _, e := s.apply(enc(Item5{PoES: &q}), 1)
	if e != nil {
		t.Fatal(e)
	}
	for i := 1; i <= 192; i++ {
		n = step8(t, n, int64(i)*86400)
	}
	if n.Capacity == nil || n.Capacity.KiB != 1024 || n.Capacity.Blocks != 0 {
		t.Fatal("activation")
	}
	return n
}
func payment39(s *Snapshot5) (Item5, func([]byte) string) {
	id, key, sign := mobileFixture()
	to, _, _ := mobileFixture()
	s.Eco.Funds["security"] -= 10 * unit8
	s.credit8(id, 10*unit8)
	s.Ledger.cache = nil
	x := &Transfer{From: id, To: to, Value: "100000000", Fee: s.Ledger.Fee, Nonce: new(uint64), Ed: key, Window: &Window39{poChain, s.Height + 1, s.Height + 100, s.Ledger.Fee}}
	x.Signature = sign(body(s.Network, *x))
	return Item5{Transfer: x}, sign
}
func TestAdaptive39(t *testing.T) {
	s := adaptive39(t)
	old := s.Capacity
	epoch := func(p int) {
		for range 64 {
			if e := s.finish39(budget39{bytes: s.Capacity.KiB * 1024 * p / 100}); e != nil {
				t.Fatal(e)
			}
		}
	}
	epoch(100)
	epoch(100)
	if s.Capacity.KiB != 2048 || s.Ledger.Fee != "1000000" || old.Blocks != 0 || old.KiB != 1024 {
		t.Fatal(s.Capacity)
	}
	m, _ := payment39(&s)
	if _, _, e := s.apply(enc(m), s.Height+1); e != nil {
		t.Fatal("high fee", e)
	}
	epoch(0)
	epoch(0)
	epoch(0)
	if s.Capacity.KiB != 1024 || s.Ledger.Fee != "10000" {
		t.Fatal(s.Capacity)
	}
	if _, _, e := s.apply(enc(m), s.Height+1); e == nil {
		t.Fatal("stale fee")
	}
	s.Eco.Emergency = true
	epoch(100)
	epoch(100)
	if s.Capacity.KiB != 1024 {
		t.Fatal("growth in emergency")
	}
	for _, c := range []budget39{{bytes: 1024}, {work: maxWork39}, {count: maxCount39}, {writes: maxWrites39}} {
		if _, ok := c.add(entry39{cost: budget39{bytes: 1, work: 1, writes: 1}}, 1024); ok {
			t.Fatal("budget bypass")
		}
	}
}
func TestProposal39(t *testing.T) {
	s := adaptive39(t)
	m, sign := payment39(&s)
	a := App5{state: s}
	raw := s.compact39(m)
	if len(raw) != 213 {
		t.Fatal(len(raw))
	}
	ctx := context.Background()
	check := func(b []byte, ok bool) {
		p, e := a.CheckTx(ctx, &ab.RequestCheckTx{Tx: b})
		if e != nil || (p.Code == 0) != ok {
			t.Fatal("pool", p, e)
		}
	}
	check(raw, true)
	check(raw, false)
	for _, n := range []uint64{16, 17} {
		x := *m.Transfer
		x.Nonce = &n
		x.Signature = sign(body(s.Network, x))
		check(s.compact39(Item5{Transfer: &x}), n == 16)
	}
	corrupt := bytes.Clone(raw)
	corrupt[105] ^= 1
	h := s.Height + 1
	now := time.Unix(s.Reg.Now+2, 0)
	prep := func(limit int64) [][]byte {
		r, e := a.PrepareProposal(ctx, &ab.RequestPrepareProposal{Height: h, Time: now, MaxTxBytes: limit, Txs: [][]byte{corrupt, raw, raw}})
		if e != nil {
			t.Fatal(e)
		}
		return r.Txs
	}
	if len(prep(215)) != 0 || len(prep(216)) != 1 {
		t.Fatal("framing")
	}
	root := root11(s)
	for i, b := range [][][]byte{{raw}, {raw, raw}, {corrupt}, {raw[:100]}, {append(raw, 0)}, {bytes.Repeat([]byte{1}, 256001)}} {
		p, e := a.ProcessProposal(ctx, &ab.RequestProcessProposal{Height: h, Time: now, Txs: b})
		if e != nil || (p.Status == ab.ResponseProcessProposal_ACCEPT) != (i == 0) || root11(a.state) != root {
			t.Fatal("validator", i, e)
		}
	}
	if _, e := a.FinalizeBlock(ctx, &ab.RequestFinalizeBlock{Height: h, Time: now, Txs: [][]byte{raw}}); e != nil {
		t.Fatal(e)
	}
	n := a.pending
	if account(n.Ledger, m.Transfer.To).Balance != "100000000" || n.Capacity.LastBytes != 216 || !valid8(n) || !valid8(s) {
		t.Fatal("settlement")
	}
	a.rocks, _ = open9(t.TempDir()+"/db", true)
	if a.rocks == nil {
		t.Fatal("rocks")
	}
	defer a.rocks.close()
	if _, e := a.Commit(ctx, &ab.RequestCommit{}); e != nil {
		t.Fatal(e)
	}
	v, e := a.rocks.load(n.Network)
	if e != nil || root11(v) != root11(n) {
		t.Fatal("restart", e)
	}
	if len(a.pool.entries) != 1 {
		t.Fatal("eviction")
	}
	v.Height = h + 99
	a.pool.prune(v, nil)
	if len(a.pool.entries) != 0 || a.pool.bytes != 0 {
		t.Fatal("ttl")
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/v39/capacity", nil))
	if w.Code != 200 || !json.Valid(w.Body.Bytes()) {
		t.Fatal("metrics")
	}
}
func TestCertified39(t *testing.T) {
	s := adaptive39(t)
	m, _ := payment39(&s)
	s.Plan = &Plan11{Count: 2, Revision: 1}
	m.Certificate = &Cert11{Revision: 1}
	for i := range s.Members {
		pub, sk, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		s.Members[i].Duty = pub
		m.Certificate.Votes = append(m.Certificate.Votes, Ballot5{pub, ed25519.Sign(sk, s.message11(m))})
	}
	raw := s.compact39(m)
	t.Logf("four duty signatures, JSON %d binary %d", len(enc(m)), len(raw))
	if len(raw) != 481 {
		t.Fatal("compact")
	}
	entry, ok := s.inspect39(raw, s.Height+1)
	if !ok || !s.check11(entry.m) {
		t.Fatal("certificate")
	}
	if _, ok = s.inspect39(raw, s.Height+101); ok {
		t.Fatal("expired")
	}
	for i := 0; i < len(raw); i++ {
		var x Item5
		s.decode39(raw[:i], &x)
	}
	for _, f := range []string{"1", "1000000"} {
		x := *m.Transfer.Window
		x.MaxFee = f
		m.Transfer.Window = &x
		if mobileOK(s.Network, *m.Transfer) {
			t.Fatal("unsigned fee change")
		}
	}
}
func TestStorage39(t *testing.T) {
	var r Record111
	must(read("evidence/block140.json", &r))
	d := t.TempDir()
	must(archive39("evidence/blocks.jsonl.gz", d+"/raw", r, network111, pin111, false))
	must(archive39(d+"/raw", d+"/z", r, network111, pin111, true))
	must(archive39(d+"/z", d+"/copy", r, network111, pin111, false))
	a, _ := os.ReadFile(d + "/raw")
	b, _ := os.ReadFile(d + "/copy")
	if !bytes.Equal(a, b) || len(a) == 0 {
		t.Fatal("round trip")
	}
	z, _ := os.ReadFile(d + "/z")
	t.Logf("archive %d bytes to %d", len(a), len(z))
	z[len(z)-1] ^= 1
	must(os.WriteFile(d+"/z", z, 0600))
	if archive39(d+"/z", d+"/bad", r, network111, pin111, false) == nil {
		t.Fatal("corrupt")
	}
	if _, e := os.Stat(d + "/bad"); !os.IsNotExist(e) {
		t.Fatal("published damaged archive")
	}
	cfg := []byte("[mempool]\nsize=5\nmax_txs_bytes=5\nmax_tx_bytes=5\nrecheck=false\n[consensus]\ntimeout_commit=1\nskip_timeout_commit=true\n[rpc]\nladdr=123\n")
	must(os.WriteFile(d+"/cfg", cfg, 0600))
	must(profile39(d+"/cfg", d+"/new"))
	raw, _ := os.ReadFile(d + "/new")
	if !bytes.Contains(raw, []byte("268435456")) || !bytes.Contains(raw, []byte("laddr=123")) || profile39(d+"/cfg", d+"/new") == nil {
		t.Fatal("profile")
	}
}

func TestFeeAndParallel39(t *testing.T) {
	s := adaptive39(t)
	for _, kind := range []string{"q1", "q2"} {
		w := newWallet(kind)
		s.Eco.Funds["security"] -= unit8
		s.credit8(w.ID, unit8)
		dest, _, _ := mobileFixture()
		x := w.send(s.Network, dest, "100", s.Ledger.Fee, 0)
		if _, _, e := s.apply(enc(Item5{Transfer: &x}), s.Height+1); e == nil {
			t.Fatal("underpayment")
		}
		x = w.send(s.Network, dest, "100", s.price39(w.ID), 0)
		n, _, e := s.apply(enc(Item5{Transfer: &x}), s.Height+1)
		if e != nil || n.Ledger.Fee != s.Ledger.Fee {
			t.Fatal(kind, e)
		}
	}
	var txs [][]byte
	for range 32 {
		m, _ := payment39(&s)
		txs = append(txs, s.compact39(m))
	}
	a := App5{state: s}
	ctx := context.Background()
	r := &ab.RequestFinalizeBlock{Height: s.Height + 1, Time: time.Unix(s.Reg.Now+2, 0), Txs: txs}
	if _, e := a.FinalizeBlock(ctx, r); e != nil || len(a.pending.History) != 32 || !valid8(a.pending) {
		t.Fatal("parallel", e)
	}
	root := root11(a.pending)
	if _, e := a.FinalizeBlock(ctx, r); e != nil || root != root11(a.pending) {
		t.Fatal("replay diverged")
	}

}
func TestDelta39(t *testing.T) {
	var rec Record111
	must(read("evidence/block140.json", &rec))
	s := adaptive39(t)
	s.Plan = rec.State.Plan
	n := step8(t, s, s.Reg.Now+2-1000000)
	trusted := root11(n)
	d := delta11(s, n)
	got, e := d.apply(s, root11(n))
	if e != nil || root11(got) != root11(n) {
		t.Fatal("incremental sync", e)
	}
	d.State.Capacity.KiB = 512
	if _, e = d.apply(s, trusted); e == nil {
		t.Fatal("wrong root")
	}
}
