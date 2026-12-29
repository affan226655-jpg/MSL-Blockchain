package main

import (
	"crypto/ed25519"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func env23(t *testing.T, merchant string) (string, *business23) {
	t.Helper()
	for _, name := range []string{"MASTER", "S0", "S1", "S2", "SIM", "WALLET", "BACKUP"} {
		t.Setenv("MSL23_"+name, b64(random(24)))
	}
	dir := filepath.Join(t.TempDir(), "offline")
	if e := setup23(dir, merchant, 18); e != nil {
		t.Fatal(e)
	}
	var m manifest23
	if read(filepath.Join(dir, "manifest.v23"), &m) != nil {
		t.Fatal("manifest")
	}
	b, e := newBusiness23(m)
	if e != nil {
		t.Fatal(e)
	}
	b.KYB = hash("test review")
	b.Active = true
	return dir, b
}
func req23(i int) request23 {
	return request23{ID: fmt.Sprintf("invoice_%d", i), Asset: native23, Amount: "500", Payer: idKey22([]byte("buyer")), TTL: 10}
}
func incoming23(o *invoice23, h int64, n string) Payment5 {
	return Payment5{ID: hash([]any{o.ID, h, n}), From: o.Payer, To: o.Address, Amount: n, Height: h, Fee: "0"}
}
func TestMSL23Ledger(t *testing.T) {
	l := newLab15()
	x := l.merchant(t, 0)
	_, b := env23(t, x.Merchant)
	if e := b.native(l.s); e != nil || !b.Active {
		t.Fatal(e)
	}
	q := req23(1)
	b.KYB = ""
	if _, e := b.create(q); e == nil {
		t.Fatal("no review")
	}
	b.KYB = hash("review")
	o, e := b.create(q)
	if e != nil {
		t.Fatal(e)
	}
	if other, e := b.create(q); e != nil || o != other {
		t.Fatal("retry")
	}
	q.Amount = "501"
	if _, e := b.create(q); e == nil {
		t.Fatal("conflict")
	}
	step := func(h int64, ps ...Payment5) {
		t.Helper()
		if e := b.apply(native23, h, hash(h), ps, map[string]string{o.Address: "500"}); e != nil {
			t.Fatal(e)
		}
	}
	step(3, incoming23(o, 3, "200"))
	if o.Status != "partial" {
		t.Fatal(o)
	}
	step(4, incoming23(o, 4, "300"))
	step(4)
	if o.Status != "settled" || len(b.Journal) != 3 {
		t.Fatal(o)
	}
	extra, _ := b.create(req23(2))
	late, _ := b.create(req23(3))
	unknown, _ := b.create(req23(4))
	risk, _ := b.create(req23(5))
	wrong := incoming23(unknown, 5, "123")
	wrong.From = x.Merchant
	step(5, incoming23(extra, 5, "700"), wrong, incoming23(risk, 5, "100000000000"))
	step(15, incoming23(late, 15, "500"))
	if extra.Status != "overpaid" || unknown.Status != "review" || unknown.Received != 0 || late.Status != "review" || risk.Status != "review" {
		t.Fatal("risk or mismatch")
	}
	rep, e := b.report(native23)
	if e != nil || rep["openLiabilities"] != "100000001323" || rep["coverage"] != false {
		t.Fatal(rep, e)
	}
	if b.apply(native23, 14, "x", nil, nil) == nil || b.apply(native23, 15, "x", nil, nil) == nil {
		t.Fatal("rollback")
	}
	gap := make([]Payment5, 1000)
	gap[0].Height = 16
	if b.apply(native23, 17, "x", gap, nil) == nil {
		t.Fatal("gap")
	}
}
func TestMSL23Refund(t *testing.T) {
	dir, b := env23(t, idKey22(random(65)))
	q := req23(1)
	q.Asset = usd23
	o, e := b.create(q)
	if e != nil {
		t.Fatal(e)
	}
	var priv ed25519.PrivateKey
	if unlock23(filepath.Join(dir, "sim.v23"), "sim", os.Getenv("MSL23_SIM"), &priv) != nil {
		t.Fatal("sim")
	}
	block := block23{Merchant: b.Manifest.Merchant, Height: 1, Payments: []Payment5{incoming23(o, 1, "500")}}
	if b.simulate(block) == nil {
		t.Fatal("unsigned")
	}
	block.Signature = ed25519.Sign(priv, block.msg())
	if b.simulate(block) != nil || b.simulate(block) == nil || o.Status != "settled" {
		t.Fatal("replay")
	}
	q.Reason = hash("customer request")
	if _, e = b.dispute(q); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		var s signer23
		name := fmt.Sprintf("S%d", i)
		if unlock23(filepath.Join(dir, name+".v23"), name, os.Getenv("MSL23_"+name), &s) != nil {
			t.Fatal("open")
		}
		part, e := partial23(s, *o.Refund)
		if e != nil {
			t.Fatal(e)
		}
		q.Parts = append(q.Parts, part)
	}
	changed := *o.Refund
	changed.Amount = "501"
	if _, e = b.Manifest.approve(changed, q.Parts); e == nil {
		t.Fatal("changed")
	}
	if _, e = b.Manifest.approve(*o.Refund, [][]byte{q.Parts[0], q.Parts[0]}); e == nil {
		t.Fatal("duplicate")
	}
	if _, e = b.authorize(q); e != nil || o.Status != "refund_authorized" || o.Refunded != 0 {
		t.Fatal(e)
	}
	block = block23{Merchant: b.Manifest.Merchant, Height: 2, Parent: hash(block), Payments: []Payment5{{ID: hash("out"), From: o.Address, To: o.Payer, Amount: "500", Height: 2, Fee: "0"}}}
	block.Signature = ed25519.Sign(priv, block.msg())
	if b.simulate(block) != nil || o.Status != "refunded" || o.Refunded != 500 {
		t.Fatal(o)
	}
	for _, asset := range []string{native23, usd23} {
		rep, e := b.report(asset)
		if e != nil || rep["watched"] != "0" || rep["openLiabilities"] != "0" {
			t.Fatal(rep)
		}
	}
}
func TestMSL23Recovery(t *testing.T) {
	dir, b := env23(t, idKey22(random(65)))
	tmp := t.TempDir()
	db := filepath.Join(tmp, "db")
	restored := filepath.Join(tmp, "restored")
	backup := filepath.Join(tmp, "backup.v23")
	run := func(d string, x ...string) error { return cli23(append([]string{"msl", "business23", d}, x...)) }
	if e := run(dir, "export", "2", filepath.Join(tmp, "child.v23")); e != nil {
		t.Fatal(e)
	}
	token, _ := b.rotate("read", false)
	if !b.check("order", "Bearer "+token) || b.check("create", "Bearer "+token) {
		t.Fatal("scope")
	}
	token2, _ := b.rotate("read", false)
	if b.check("order", "Bearer "+token) {
		t.Fatal("rotation")
	}
	if e := install23(db, b); e != nil {
		t.Fatal(e)
	}
	t.Setenv("MSL23_DIR", db)
	for key, code := range map[string]int{token: 401, token2: 503} {
		r := httptest.NewRequest("POST", "/v23/order", strings.NewReader("{}"))
		r.RemoteAddr = "127.0.0.1:30000"
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		new(App5).ServeHTTP(w, r)
		if w.Code != code {
			t.Fatal(w.Code)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e := book23(db, true, func(b *business23) error { _, e := b.create(req23(i)); return e }); e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if run(db, "backup", backup) != nil || run(restored, "restore", backup, "wrong") == nil || run(restored, "restore", backup, hash(b.Manifest)) != nil || run(restored, "restore", backup, hash(b.Manifest)) == nil {
		t.Fatal("restore")
	}
	if e := book23(restored, false, func(b *business23) error {
		if len(b.Tokens) != 0 || b.Active || b.KYB != "" || len(b.Orders) != 8 {
			return denied
		}
		seen := map[string]bool{}
		for _, o := range b.Orders {
			if seen[o.Address] {
				return denied
			}
			seen[o.Address] = true
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
