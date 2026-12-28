package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	ab "github.com/cometbft/cometbft/abci/types"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type lab15 struct {
	s      Snapshot5
	w      []Wallet
	duty   []ed25519.PrivateKey
	admins []VotingKey
}

func newLab15() *lab15 {
	l := new(lab15)
	f := Founding{}
	for range 8 {
		var g Genesis
		k := addKey(&g, false)
		d := ed25519.NewKeyFromSeed(random(32))
		w := newWallet("q1")
		m := Founder{Account: w.ID, Admin: g.Keys[0], PQ: g.PQ[0], Duty: d[32:], Validator: random(32), Exchange: random(96)}
		m.Signature = k.sign(m.message())
		f.Members = append(f.Members, m)
		l.duty = append(l.duty, d)
		l.w = append(l.w, w)
		l.admins = append(l.admins, k)
	}
	l.s = start5(f)
	l.s.Network = network15
	return l
}
func (l *lab15) item(i int, p Action15) Item5 {
	s, w := l.s, l.w[i]
	tx := w.send(p.domain(s.Network), p.Terms.Merchant, fmt.Sprint(p.Terms.Amount), s.Ledger.Fee, *account(s.Ledger, w.ID).Nonce)
	if p.Kind == "verify" || p.Kind == "freeze" || p.Kind == "unfreeze" {
		msg := enc([]any{"MSL15/review", s.Network, s.Version, p.domain(s.Network), tx})
		for _, k := range l.admins[:6] {
			p.Votes = append(p.Votes, Ballot5{k.Ed[32:], k.sign(msg)})
		}
	}
	m := Item5{Pay: &p, Transfer: &tx, Certificate: &Cert11{Revision: s.Plan.Revision}}
	for _, d := range l.duty {
		m.Certificate.Votes = append(m.Certificate.Votes, Ballot5{d[32:], ed25519.Sign(d, s.message11(m))})
	}
	return m
}
func (l *lab15) run(t *testing.T, i int, p Action15, ok bool) Item5 {
	t.Helper()
	m := l.item(i, p)
	old := hash(l.s)
	a := App5{state: l.s}
	r, e := a.FinalizeBlock(context.Background(), &ab.RequestFinalizeBlock{Txs: [][]byte{enc(m)}, Height: l.s.Height + 1, Time: time.Unix(1000000, 0)})
	if e != nil || len(r.TxResults) != 1 || (r.TxResults[0].Code == 0) != ok || hash(l.s) != old || !valid8(a.pending) {
		t.Fatalf("height %d operation %s want %v err %v", l.s.Height+1, p.Kind, ok, e)
	}
	l.s = a.pending
	return m
}
func (l *lab15) merchant(t *testing.T, i int) Terms15 {
	x := Terms15{Merchant: l.w[i].ID, ID: "register01", Expiry: 200}
	l.run(t, i, Action15{Kind: "register", Terms: x}, true)
	p := Action15{Kind: "verify", Terms: x}
	m := l.item(i, p)
	m.Pay.Votes = m.Pay.Votes[:5]
	if _, e := l.s.pay15(m, 3); e == nil {
		t.Fatal("missing governance quorum")
	}
	l.run(t, i, p, true)
	return x
}
func (l *lab15) balance(i int) uint64 {
	v, _ := money(account(l.s.Ledger, l.w[i].ID).Balance)
	return v
}
func TestPayments15(t *testing.T) {
	l := newLab15()
	reg := l.merchant(t, 0)
	l.merchant(t, 2)
	x := Terms15{Merchant: l.w[0].ID, Payer: l.w[1].ID, ID: "order_001", Expiry: 30, Amount: 1000000, Sponsor: true, Split: map[string]uint64{l.w[2].ID: 200000}}
	act := func(k string) Action15 { return Action15{Kind: k, Terms: x} }
	l.run(t, 0, act("create"), true)
	l.run(t, 0, act("create"), false)
	l.run(t, 3, act("pay"), false)
	first := l.item(1, act("pay"))
	first.Certificate.Votes = nil
	if _, _, e := l.s.apply(enc(first), 8); e == nil {
		t.Fatal("accepted missing shard quorum")
	}
	first.Pay.Terms.Amount++
	if _, e := l.s.pay15(first, 8); e == nil {
		t.Fatal("tamper")
	}
	a, b, c := l.balance(0), l.balance(1), l.balance(2)
	paid := l.run(t, 1, act("pay"), true)
	if l.balance(0) != a+800000 || l.balance(1) != b-x.Amount || l.balance(2) != c+200000 {
		t.Fatal("allocation")
	}
	if _, _, e := l.s.apply(enc(paid), 9); e == nil {
		t.Fatal("replay")
	}
	if _, n := l.s.batch6([][]byte{enc(paid), enc(paid)}, 9); n != 0 {
		t.Fatal("batch bypass")
	}
	l.run(t, 0, act("refund"), true)
	l.run(t, 0, act("refund"), false)
	if l.balance(1) != b {
		t.Fatal("refund")
	}
	x.ID = "order_002"
	x.Sponsor = false
	x.HoldUntil = 50
	l.run(t, 0, act("create"), true)
	l.run(t, 1, act("pay"), true)
	l.run(t, 0, act("release"), false)
	l.run(t, 0, Action15{Kind: "freeze", Terms: reg}, true)
	l.run(t, 1, act("release"), false)
	l.run(t, 0, Action15{Kind: "unfreeze", Terms: reg}, true)
	l.run(t, 1, act("release"), true)
	raw, e := compressed(l.s)
	var restored Snapshot5
	if e != nil || inflate6(raw, &restored) != nil || root11(restored) != root11(l.s) {
		t.Fatal("recovery")
	}
}
func TestMandate15(t *testing.T) {
	l := newLab15()
	l.merchant(t, 0)
	d := Terms15{Merchant: l.w[0].ID, Payer: l.w[1].ID, ID: "monthly1", Expiry: 90, Amount: 1000000}
	l.run(t, 1, Action15{Kind: "mandate", Terms: d, Interval: 10, Count: 2}, true)
	x := d
	x.ID = "invoice1"
	charge := func() Action15 { return Action15{Kind: "charge", Terms: x, Mandate: d.ID} }
	l.run(t, 0, Action15{Kind: "create", Terms: x}, true)
	l.run(t, 0, charge(), true)
	x.ID = "invoice2"
	l.run(t, 0, Action15{Kind: "create", Terms: x}, true)
	l.run(t, 0, charge(), false)
	l.run(t, 1, Action15{Kind: "revoke", Terms: d}, true)
	if _, e := l.s.pay15(l.item(0, charge()), 50); e == nil {
		t.Fatal("revoked")
	}
	x.ID = "invoice3"
	x.Expiry = l.s.Height + 2
	x.Sponsor = true
	l.run(t, 0, Action15{Kind: "create", Terms: x}, true)
	l.run(t, 1, Action15{Kind: "pay", Terms: x}, false)
	l.run(t, 0, Action15{Kind: "expire", Terms: x}, true)
}
func TestGateway16(t *testing.T) {
	l := newLab15()
	l.merchant(t, 0)
	x := Terms15{Merchant: l.w[0].ID, Payer: l.w[1].ID, ID: "invoice1", Expiry: 90, Amount: 1000000}
	l.run(t, 0, Action15{Kind: "create", Terms: x}, true)
	token := strings.Repeat("a", 32)
	t.Setenv("MSL16_TOKEN", token)
	t.Setenv("MSL16_MERCHANT", x.Merchant)
	call := func(method, path, key string, body []byte, want int) {
		t.Helper()
		a := App5{state: l.s}
		r := httptest.NewRequest(method, "/v1/"+path+"?id="+x.ID, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", l.s.Pay.Orders[x.Merchant+"/"+x.ID].Receipt)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d", path, w.Code, want)
		}
		if path == "qr" && want == 200 && !bytes.HasPrefix(w.Body.Bytes(), []byte("\x89PNG")) {
			t.Fatal("qr")
		}
	}
	call("GET", "orders", "wrong", nil, 401)
	call("GET", "qr", token, nil, 200)
	call("GET", "payment-links", token, nil, 200)
	call("GET", "payments/verify", token, nil, 409)
	call("POST", "orders", token, []byte("{}"), 400)
	l.run(t, 1, Action15{Kind: "pay", Terms: x}, true)
	call("GET", "qr", token, nil, 409)
	call("GET", "risk", token, nil, 200)
	secret := strings.Repeat("b", 32)
	t.Setenv("MSL21_SECRET", secret)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(r.Header.Get("MSL-Time") + "."))
		mac.Write(raw)
		if r.Header.Get("MSL-Signature") != hex.EncodeToString(mac.Sum(nil)) {
			t.Error("signature")
		}
	}))
	defer hook.Close()
	t.Setenv("MSL21_HOOK", hook.URL)
	call("POST", "webhooks", token, nil, 204)
}

func TestEightPeerSubmit16(t *testing.T) {
	l := newLab15()
	l.merchant(t, 0)
	x := Terms15{Merchant: l.w[0].ID, Payer: l.w[1].ID, ID: "invoice1", Expiry: 90, Amount: 1000000}
	token := strings.Repeat("a", 32)
	t.Setenv("MSL16_TOKEN", token)
	t.Setenv("MSL16_MERCHANT", x.Merchant)
	t.Setenv("MSL12_DIRECTORY", "")
	a := &App5{state: l.s}
	for _, d := range l.duty {
		peer := httptest.NewServer(&App5{state: l.s, duty: d})
		defer peer.Close()
		a.peers11 = append(a.peers11, peer.URL)
	}
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v struct{ Params struct{ Tx []byte } }
		if json.NewDecoder(r.Body).Decode(&v) != nil {
			t.Error("submission encoding")
			return
		}
		var m Item5
		if json.Unmarshal(v.Params.Tx, &m) != nil || m.Certificate == nil || len(m.Certificate.Votes) != 8 {
			t.Error("missing votes")
			return
		}
		next, _, e := l.s.apply(v.Params.Tx, l.s.Height+1)
		if e != nil || next.Pay.Orders[x.Merchant+"/"+x.ID].Status != "open" {
			t.Error("invalid order")
			return
		}
		fmt.Fprintf(w, `{"result":{"code":0,"hash":"%s"}}`, hash(v.Params.Tx))
	}))
	defer rpc.Close()
	a.rpc = rpc.URL
	m := l.item(0, Action15{Kind: "create", Terms: x})
	m.Certificate = nil
	r := httptest.NewRequest("POST", "/v1/orders", bytes.NewReader(enc(m)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Idempotency-Key", x.ID)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 202 || !strings.Contains(w.Body.String(), "queued") || len(a.state.Pay.Orders) != 0 {
		t.Fatalf("unexpected acknowledgement %d %s", w.Code, w.Body.String())
	}
}

func TestP5EscrowTimeout15(t *testing.T) {
	l := newLab15()
	l.merchant(t, 0)
	priv, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	raw, e := priv.PublicKey.Bytes()
	must(e)
	pub := sha256.Sum256(raw)
	payer := "p5" + b64(pub[:])
	l.s.Ledger.Accounts[payer] = account(l.s.Ledger, l.w[1].ID)
	delete(l.s.Ledger.Accounts, l.w[1].ID)
	x := Terms15{Merchant: l.w[0].ID, Payer: payer, ID: "timeout1", Expiry: 6, HoldUntil: 8, Amount: 1000000}
	l.run(t, 0, Action15{Kind: "create", Terms: x}, true)
	p := Action15{Kind: "pay", Terms: x}
	tx := Transfer{From: payer, To: x.Merchant, Ed: raw, Nonce: new(uint64), Value: "1000000", Fee: l.s.Ledger.Fee}
	digest := sha256.Sum256(body(p.domain(network15), tx))
	r, s, e := ecdsa.Sign(rand.Reader, priv, digest[:])
	must(e)
	tx.Signature = fmt.Sprintf("%064x%064x", r, s)
	m := Item5{Transfer: &tx, Pay: &p}
	before, _ := money(account(l.s.Ledger, payer).Balance)
	old := l.s
	old.Network = network111
	if _, e := old.pay15(m, 4); e == nil {
		t.Fatal("retired network")
	}
	l.s, e = l.s.pay15(m, 4)
	must(e)
	cancel := l.item(0, Action15{Kind: "expire", Terms: x})
	if _, e := l.s.pay15(cancel, 7); e == nil {
		t.Fatal("early unlock")
	}
	released, e := l.s.pay15(cancel, 8)
	must(e)
	after, _ := money(account(released.Ledger, payer).Balance)
	if after+100000 != before {
		t.Fatal("escrow return")
	}
}
func TestRisk21(t *testing.T) {
	l := newLab15()
	m := l.w[0].ID
	l.s.Pay = &Book15{Orders: map[string]Order15{}}
	for i := range 16 {
		l.s.Pay.Orders[fmt.Sprint(i)] = Order15{Terms: Terms15{Merchant: m, Payer: l.w[1].ID}, Status: "refunded"}
	}
	report := l.s.risk21(m)
	if report["review"] != true || report["syntheticModelScore"].(int) < 0 {
		t.Fatal(report)
	}
}
