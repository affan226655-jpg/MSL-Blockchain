package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makeKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := k.PublicKey.Bytes()
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(pub)
	return k, "p5" + base64.RawURLEncoding.EncodeToString(h[:])
}
func sign(t *testing.T, k *ecdsa.PrivateKey, msg []byte) string {
	t.Helper()
	h := sha256.Sum256(msg)
	r, s, e := ecdsa.Sign(rand.Reader, k, h[:])
	if e != nil {
		t.Fatal(e)
	}
	return fmt.Sprintf("%064x%064x", r, s)
}
func TestProtocol(t *testing.T) {
	k, a := makeKey(t)
	_, b := makeKey(t)
	pub, _ := k.PublicKey.Bytes()
	network := strings.Repeat("a", 64)
	n := uint64(3)
	tr := transfer{Ed: pub, From: a, To: b, Value: "100000000", Fee: "100000", Nonce: &n}
	tr.Signature = sign(t, k, tr.message(network))
	p := proofState{Net: network, Balance: "200000000", Fee: "100000", Nonce: 3, Height: 10}
	if !validTransfer(tr, p, network, a, b, "100000000") {
		t.Fatal("valid signed transfer rejected")
	}
	if validTransfer(tr, p, network, b, a, "100000000") {
		t.Fatal("wrong owner accepted")
	}
	tr.Value = "100000001"
	if validTransfer(tr, p, network, a, b, tr.Value) {
		t.Fatal("tampered transfer accepted")
	}
	msg := challengeMessage(network, a, "nonce", 123)
	sig := sign(t, k, msg)
	if !verifySig(a, pub, sig, msg) || verifySig(a, pub, sig, challengeMessage(network, a, "nonce", 124)) {
		t.Fatal("challenge domain")
	}
	if _, e := gotChain(mainNetwork, network, "http://127.0.0.1:1", "http://127.0.0.1:2", "http://127.0.0.1:3"); e == nil {
		t.Fatal("production network accepted")
	}
	if localOrigin("http://127.0.0.1:1/admin") || localOrigin("https://public.example") || localOrigin("http://192.168.1.1:1") {
		t.Fatal("unexpected upstream")
	}
}

type countedChain struct {
	chain
	count atomic.Int32
}

func (c *countedChain) Submit(ctx context.Context, p packet) (int, error) {
	c.count.Add(1)
	return c.chain.Submit(ctx, p)
}
func request(t *testing.T, base, method, route, token, key string, body any, want int) map[string]any {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(enc(body))
	}
	q, e := http.NewRequest(method, base+route, reader)
	if e != nil {
		t.Fatal(e)
	}
	if body != nil {
		q.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		q.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		q.Header.Set("Idempotency-Key", key)
	}
	c := http.Client{Timeout: 35 * time.Second}
	r, e := c.Do(q)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	var v map[string]any
	if e = json.NewDecoder(r.Body).Decode(&v); e != nil {
		t.Fatal(e)
	}
	if r.StatusCode != want {
		t.Fatalf("%s %s: status %d want %d (%v)", method, route, r.StatusCode, want, v)
	}
	return v
}
func login(t *testing.T, base string, k *ecdsa.PrivateKey, a string) string {
	t.Helper()
	q := request(t, base, "POST", "/v1/auth/challenge", "", "", map[string]string{"Wallet": a}, 201)
	pub, _ := k.PublicKey.Bytes()
	body := map[string]any{"Challenge": q["challenge"], "PublicKey": pub, "Signature": sign(t, k, []byte(q["message"].(string)))}
	v := request(t, base, "POST", "/v1/auth/verify", "", "", body, 200)
	request(t, base, "POST", "/v1/auth/verify", "", "", body, 401)
	return v["token"].(string)
}
func await(t *testing.T, description string, fn func() bool) {
	t.Helper()
	end := time.Now().Add(90 * time.Second)
	for time.Now().Before(end) {
		if fn() {
			return
		}
		time.Sleep(550 * time.Millisecond)
	}
	t.Fatal("timeout: " + description)
}
func makeTransfer(t *testing.T, k *ecdsa.PrivateKey, a, b, network, value string, p proofState) transfer {
	t.Helper()
	pub, _ := k.PublicKey.Bytes()
	nonce := p.Nonce
	tr := transfer{Ed: pub, From: a, To: b, Value: value, Fee: p.Fee, Nonce: &nonce}
	if p.Adaptive {
		tr.Window = &window{Chain: numericID, From: p.Height + 1, Until: p.Height + 50, MaxFee: p.Fee}
	}
	tr.Signature = sign(t, k, tr.message(network))
	return tr
}

// This integration is explicitly opt-in and will start a new disposable QA
// network. It never accesses a production validator directory or real wallet.
// Supply a loopback PostgreSQL QA database with no existing tables.
func TestPaymentAPIIsolated(t *testing.T) {
	dsn := os.Getenv("MSL_PAYMENT_QA_DSN")
	core := os.Getenv("MSL_PAYMENT_QA_CORE")
	if dsn == "" || core == "" {
		t.Skip("requires disposable PostgreSQL and lab core")
	}
	if !strings.Contains(dsn, "host=127.0.0.1") || !strings.Contains(dsn, "user=mslqa") {
		t.Fatal("require disposable loopback QA database")
	}
	kM, m := makeKey(t)
	kB, b := makeKey(t)
	kOther, outside := makeKey(t)
	accounts := []string{m, b, outside}
	for len(accounts) < 8 {
		_, a := makeKey(t)
		accounts = append(accounts, a)
	}
	root := t.TempDir()
	logpath := filepath.Join(root, "nodes.log")
	logfile, e := os.Create(logpath)
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("bash", "testnet/demo11.sh", filepath.Join(root, "nodes"), m)
	cmd.Dir = core
	env := []string{}
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "MSL") {
			env = append(env, v)
		}
	}
	cmd.Env = append(env, "MSL10_BASE=38600", "MSL10_FAST=disposable", "MSL_LAB_ADDRESSES="+strings.Join(accounts, " "))
	cmd.Stdout = logfile
	cmd.Stderr = logfile
	// The shell has its own process group; kill only this QA process tree.
	configureProcess(cmd)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { stopProcess(cmd); _ = cmd.Wait(); logfile.Close() }()
	var network, pin string
	await(t, "testnet charter", func() bool {
		raw, _ := os.ReadFile(logpath)
		a := regexp.MustCompile("Network ([a-f0-9]{64})").FindSubmatch(raw)
		p := regexp.MustCompile("Validator pin ([a-f0-9]{64})").FindSubmatch(raw)
		if len(a) == 2 && len(p) == 2 {
			network, pin = string(a[1]), string(p[1])
			return true
		}
		return false
	})
	if network == mainNetwork || network == "da772e68752bafc3dc248fc5dc889a288ab20bc27b2219fbb361e3b715185e3b" {
		t.Fatal("unexpected network")
	}
	origin := "http://127.0.0.1:38603"
	c, e := gotChain(network, pin, origin, origin, origin)
	if e != nil {
		t.Fatal(e)
	}
	await(t, "signed proofs", func() bool { _, e := c.Proof(context.Background(), m, 1); return e == nil })
	bad, _ := gotChain(network, strings.Repeat("f", 64), origin, origin, origin)
	if _, e = bad.Proof(context.Background(), m, 1); e == nil {
		t.Fatal("wrong pin accepted")
	}
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	var n int
	if e = db.QueryRow("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'").Scan(&n); e != nil || n != 0 {
		t.Fatal("QA database must be empty", e, n)
	}
	if e = initialize(db, network, pin); e != nil {
		t.Fatal(e)
	}
	if e = initialize(db, strings.Repeat("b", 64), pin); e == nil {
		t.Fatal("database network binding absent")
	}
	cc := &countedChain{chain: c}
	s := &service{db: db, chain: cc, network: network, pin: pin}
	api := httptest.NewServer(s)
	defer api.Close()
	tm := login(t, api.URL, kM, m)
	tb := login(t, api.URL, kB, b)
	request(t, api.URL, "GET", "/v1/wallet/balance", tm, "", nil, 200)
	request(t, api.URL, "GET", "/v1/wallet/balance", "", "", nil, 401)
	request(t, api.URL, "POST", "/v1/merchants", tm, "", map[string]string{"Name": "QA merchant"}, 200)
	invoiceBody := map[string]any{"Payer": b, "Reference": "ORDER001", "Amount": "100000000", "TTL": 150}
	inv := request(t, api.URL, "POST", "/v1/invoices", tm, "", invoiceBody, 201)
	id := inv["id"].(string)
	if !strings.Contains(inv["qr"].(string), b) || !strings.HasPrefix(inv["payment_link"].(string), "mslpay://request?code=") {
		t.Fatal("unbound QR")
	}
	again := request(t, api.URL, "POST", "/v1/invoices", tm, "", invoiceBody, 200)
	if again["id"] != id {
		t.Fatal("duplicate invoice")
	}
	request(t, api.URL, "POST", "/v1/invoices", tm, "", map[string]any{"Payer": b, "Reference": "ORDER002", "Amount": "100000000", "TTL": 150}, 409)
	request(t, api.URL, "POST", "/v1/invoices", tm, "", map[string]any{"Payer": outside, "Reference": "ORDER001", "Amount": "100000000", "TTL": 150}, 409)
	request(t, api.URL, "POST", "/v1/payments/estimate", tb, "", map[string]string{"InvoiceID": id}, 200)
	p, e := c.Proof(context.Background(), b, 1)
	if e != nil {
		t.Fatal(e)
	}
	tr := makeTransfer(t, kB, b, m, network, "100000000", p)
	pay := map[string]any{"InvoiceID": id, "Transfer": tr}
	request(t, api.URL, "POST", "/v1/payments/submit", tm, "bad-owner", pay, 404)
	result := request(t, api.URL, "POST", "/v1/payments/submit", tb, "payment001", pay, 202)
	if result["submission_status"] != "broadcast" {
		t.Fatal(result)
	}
	same := request(t, api.URL, "POST", "/v1/payments/submit", tb, "payment001", pay, 200)
	if same["receipt_id"] != result["receipt_id"] {
		t.Fatal("idempotency changed")
	}
	request(t, api.URL, "POST", "/v1/payments/submit", tb, "payment002", pay, 409)
	if cc.count.Load() != 1 {
		t.Fatal("duplicate forwarded")
	}
	await(t, "signed invoice receipt", func() bool {
		v := request(t, api.URL, "GET", "/v1/invoices/"+id, tm, "", nil, 200)
		if v["status"] == "confirmed" {
			if v["receipt_id"] != result["receipt_id"] {
				t.Fatal("wrong receipt")
			}
			return true
		}
		return false
	})
	request(t, api.URL, "POST", "/v1/refunds/request", tm, "", map[string]string{"InvoiceID": id}, 201)
	request(t, api.URL, "POST", "/v1/refunds/request", tm, "", map[string]string{"InvoiceID": id}, 409)
	mp, e := c.Proof(context.Background(), m, 1)
	if e != nil {
		t.Fatal(e)
	}
	rt := makeTransfer(t, kM, m, b, network, "100000000", mp)
	code, e := c.Submit(context.Background(), packet{rt})
	if e != nil || code != 202 {
		t.Fatal("refund broadcast", code, e)
	}
	rid := hash(enc(rt))
	await(t, "signed refund receipt", func() bool {
		p, e := c.Proof(context.Background(), m, 1)
		if e != nil {
			return false
		}
		for _, x := range p.History {
			if x.ID == rid {
				return true
			}
		}
		return false
	})
	request(t, api.URL, "POST", "/v1/refunds/record", tm, "", map[string]string{"InvoiceID": id, "ReceiptID": rid}, 200)
	request(t, api.URL, "POST", "/v1/refunds/record", tm, "", map[string]string{"InvoiceID": id, "ReceiptID": rid}, 409)
	report := request(t, api.URL, "GET", "/v1/reports/sales?period="+time.Now().UTC().Format("2006-01-02"), tm, "", nil, 200)
	if report["gross"] != "100000000" || report["returned"] != "100000000" || report["net"] != "0" {
		t.Fatal(report)
	}
	// Direct payment without a reserved API submission is review-only, not auto-settled.
	other := request(t, api.URL, "POST", "/v1/invoices", tm, "", map[string]any{"Payer": outside, "Reference": "DIRECT001", "Amount": "100000000", "TTL": 100}, 201)
	op, e := c.Proof(context.Background(), outside, 1)
	if e != nil {
		t.Fatal(e)
	}
	ot := makeTransfer(t, kOther, outside, m, network, "100000000", op)
	code, e = c.Submit(context.Background(), packet{ot})
	if e != nil || code != 202 {
		t.Fatal("direct transfer", code, e)
	}
	await(t, "unsolicited deposit review", func() bool {
		v := request(t, api.URL, "GET", "/v1/invoices/"+other["id"].(string), tm, "", nil, 200)
		if v["status"] == "confirmed" {
			t.Fatal("unreserved payment auto-confirmed")
		}
		return v["status"] == "review"
	})
	event := request(t, api.URL, "GET", "/v1/events", tm, "", nil, 200)
	if len(event["events"].([]any)) < 3 {
		t.Fatal("missing outbox", event)
	}
	t.Log("real PostgreSQL; authenticated two P-256 accounts; actual signed invoice and refund; unique receipt and idempotency; verified native fee; outbox")
}
