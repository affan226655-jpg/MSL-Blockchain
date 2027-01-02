package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

type webhookMockTransport func(*http.Request) (*http.Response, error)

func (f webhookMockTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func webhookTestAddress(b byte) string {
	return "p5" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func TestWebhookURLAndIPPolicy(t *testing.T) {
	if _, e := webhookURL("https://merchant.example.com/msl/receipts"); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{
		"http://merchant.example.com/msl", "https://localhost/c", "https://foo.local/c",
		"https://127.0.0.1/c", "https://[::1]/c", "https://169.254.169.254/c",
		"https://merchant.example.com:443/c", "https://merchant.example.com:8443/c",
		"https://user:pass@merchant.example.com/c", "https://merchant.example.com/c?x=1",
		"https://merchant.example.com/c#x", "https://merchant.example.com/../c", "https://merchant.example.com//c",
		"https://merchant.example.com/%2fpath", "https://merchant.example.com/%09path",
		"https://merchant.example.com", "https://merchant.example.com./c", "https://Merchant.example.com/c",
	} {
		if _, e := webhookURL(v); e == nil {
			t.Fatalf("unsafe URL accepted: %s", v)
		}
	}
	for _, a := range []string{
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.2", "192.168.0.1",
		"192.0.0.1", "192.0.2.1", "198.18.0.2", "224.0.0.1", "240.0.0.1",
		"::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "64:ff9b::a00:1", "2001:db8::1", "2002::1", "3fff::1",
	} {
		if webhookPublicIP(netip.MustParseAddr(a)) {
			t.Fatalf("nonpublic IP accepted: %s", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !webhookPublicIP(netip.MustParseAddr(a)) {
			t.Fatalf("public IP denied: %s", a)
		}
	}
	// No lookup or connection: deny a transport request not addressed to the approved host.
	c := webhookClient("merchant.example.com")
	if _, e := c.Transport.(*http.Transport).DialContext(context.Background(), "tcp", "127.0.0.1:443"); e == nil {
		t.Fatal("cross-host dial permitted")
	}
	calls := 0
	c.Transport = webhookMockTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"http://127.0.0.1/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	res, e := c.Get("https://merchant.example.com/hook")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 302 || calls != 1 {
		t.Fatal("redirect followed")
	}
}

func TestWebhookSigningAndRetryPolicy(t *testing.T) {
	ep := &webhookEndpoint{ID: "approved", Merchant: webhookTestAddress(1), URL: "https://merchant.example.com/msl", Fingerprint: "fp", secret: bytes.Repeat([]byte{0x24}, 32)}
	d := webhookDelivery{eventID: "i_abc:confirmed", endpointID: ep.ID, fingerprint: ep.Fingerprint, merchant: ep.Merchant, kind: "confirmed", invoiceID: "i_abc", observed: time.Unix(1000, 0), attempts: 1}
	req, e := webhookRequest(context.Background(), ep, "network", d, time.Unix(1111, 0))
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(req.Body)
	req.Body.Close()
	sig := req.Header.Get("MSL-Signature")
	want := hmac.New(sha256.New, ep.secret)
	want.Write(append([]byte("MSL-WEBHOOK/v1\n1111\ni_abc:confirmed\n"), body...))
	if sig != "v1="+hex.EncodeToString(want.Sum(nil)) || req.Header.Get("Idempotency-Key") != d.eventID || req.Header.Get("MSL-Event-ID") != d.eventID || req.Header.Get("MSL-Timestamp") != "1111" {
		t.Fatal("bad signature/header")
	}
	var event webhookEvent
	if json.Unmarshal(body, &event) != nil || event.ID != d.eventID || event.Kind != "confirmed" || !event.Observed.Equal(d.observed) || event.Network != "network" {
		t.Fatal("wrong event")
	}
	if webhookSign(ep.secret, "1112", d.eventID, body) == sig || webhookSign(ep.secret, "1111", "other", body) == sig {
		t.Fatal("signature not bound to timestamp and id")
	}
	d.fingerprint = "other"
	if _, e = webhookRequest(context.Background(), ep, "network", d, time.Now()); e == nil {
		t.Fatal("destination binding bypass")
	}
	for a := 1; a <= 6; a++ {
		st, delay := webhookOutcome(503, a)
		if a < 6 && (st != "pending" || delay <= 0) || a == 6 && st != "dead" {
			t.Fatal("retry policy", a, st)
		}
	}
	for _, code := range []int{302, 400, 401, 404} {
		if st, _ := webhookOutcome(code, 1); st != "dead" {
			t.Fatal("permanent failure retried", code)
		}
	}
	if st, _ := webhookOutcome(204, 1); st != "delivered" {
		t.Fatal("2xx not delivered")
	}
	if st, _ := webhookOutcome(0, 1); st != "pending" {
		t.Fatal("ambiguous delivery not retried")
	}
	if st, _ := webhookOutcome(429, 1); st != "pending" {
		t.Fatal("rate limit not retried")
	}
}

func TestWebhookDisabledAndPrivateAllowlist(t *testing.T) {
	if w, e := loadWebhookWorker(nil, "network", ""); e != nil || w != nil {
		t.Fatal("must default disabled")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "allowlist.json")
	t.Setenv("MSL_WEBHOOK_SECRET_QA", strings.Repeat("ab", 32))
	config := map[string]any{"Endpoints": []webhookApproved{{ID: "shop", Merchant: webhookTestAddress(1), URL: "https://merchant.example.com/msl", SecretEnv: "MSL_WEBHOOK_SECRET_QA"}}}
	b, _ := json.Marshal(config)
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
	w, e := loadWebhookWorker(nil, "network", path)
	if e != nil || w.endpoints["shop"] == nil {
		t.Fatal("valid allowlist rejected", e)
	}
	req := httptest.NewRequest("POST", "/v1/webhooks/configure", strings.NewReader(`{"EndpointID":"shop","Enabled":true}`))
	req.Header.Set("Content-Type", "application/json")
	// Wrong merchant is rejected before any DB call.
	res := httptest.NewRecorder()
	w.configure(res, req, webhookTestAddress(2))
	if res.Code != 403 {
		t.Fatal("ownership not enforced", res.Code)
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = loadWebhookWorker(nil, "network", path); e == nil {
		t.Fatal("nonprivate config accepted")
	}
}

func TestWebhookDurableDeliveryQA(t *testing.T) {
	dsn := os.Getenv("MSL_PAYMENT_WEBHOOK_QA_DSN")
	if dsn == "" {
		t.Skip("requires dedicated empty webhookqa PostgreSQL database")
	}
	if !regexp.MustCompile(`^host=127\.0\.0\.1 port=[0-9]{1,5} user=mslqa dbname=webhookqa[A-Za-z0-9_]* sslmode=disable$`).MatchString(dsn) {
		t.Fatal("require dedicated local webhookqa database")
	}
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		t.Fatal("database unavailable")
	}
	defer db.Close()
	db.SetMaxOpenConns(4)
	ctx := context.Background()
	var n int
	if db.QueryRow("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'").Scan(&n) != nil || n != 0 {
		t.Fatal("require empty database")
	}
	network := strings.Repeat("a", 64)
	if e = initialize(db, network, strings.Repeat("b", 64)); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(webhookSchema); e != nil {
		t.Fatal(e)
	}
	merchant, payer := webhookTestAddress(1), webhookTestAddress(2)
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, e = db.Exec(q, args...); e != nil {
			t.Fatal(e)
		}
	}
	mustExec("INSERT INTO merchants(wallet,id,name) VALUES($1,'m_qa','Test merchant')", merchant)
	mustExec("INSERT INTO invoices(id,merchant,payer,reference,amount,start_height,expiry_height) VALUES('i_qa',$1,$2,'ref',100,1,10)", merchant, payer)
	mustExec("INSERT INTO outbox(event_id,merchant,kind,invoice_id,created) VALUES('before',$1,'confirmed','i_qa',now()-interval '1 day')", merchant)
	ep := &webhookEndpoint{ID: "qa", Merchant: merchant, URL: "https://merchant.example.com/hook", Fingerprint: "fixture", secret: bytes.Repeat([]byte{1}, 32)}
	w := &webhookWorker{db: db, network: network, endpoints: map[string]*webhookEndpoint{ep.ID: ep}, order: []string{ep.ID}}
	configure := func(body string, wallet string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/webhooks/configure", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		w.configure(res, r, wallet)
		if res.Code != want {
			t.Fatal("configuration", res.Code, res.Body.String())
		}
	}
	configure(`{"EndpointID":"qa","Enabled":true}`, payer, 403)
	configure(`{"EndpointID":"qa","Enabled":true}`, merchant, 200)
	mustExec("INSERT INTO outbox(event_id,merchant,kind,invoice_id) VALUES('event:first',$1,'confirmed','i_qa')", merchant)
	if e = w.prepare(ctx); e != nil {
		t.Fatal(e)
	}
	if e = w.prepare(ctx); e != nil {
		t.Fatal(e)
	}
	if db.QueryRow("SELECT count(*) FROM webhook_deliveries").Scan(&n) != nil || n != 1 {
		t.Fatal("old/duplicate events queued")
	}
	d, e := w.claim(ctx, ep)
	if e != nil || d.attempts != 1 || d.eventID != "event:first" {
		t.Fatal("claim failed", e)
	}
	if _, e = w.claim(ctx, ep); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("concurrent lease duplicate", e)
	}
	code := 503
	calls := 0
	ep.client = &http.Client{Transport: webhookMockTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.URL.String() != ep.URL || r.Header.Get("MSL-Event-ID") != d.eventID || r.Header.Get("MSL-Signature") != webhookSign(ep.secret, r.Header.Get("MSL-Timestamp"), d.eventID, b) {
			t.Fatal("wrong signed delivery")
		}
		return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("response must not persist")), Request: r}, nil
	})}
	if e = w.deliver(ctx, ep, d); e != nil {
		t.Fatal(e)
	}
	var st string
	if db.QueryRow("SELECT status FROM webhook_deliveries WHERE event_id='event:first'").Scan(&st) != nil || st != "pending" {
		t.Fatal("retry not durable")
	}
	mustExec("UPDATE webhook_deliveries SET next_attempt=now()-interval '1 second' WHERE event_id='event:first'")
	d2, e := w.claim(ctx, ep)
	if e != nil || d2.attempts != 2 {
		t.Fatal("retry lease", e)
	}
	// Simulate worker death before completion, recover expired lease, ignore a stale result.
	mustExec("UPDATE webhook_deliveries SET lease_until=now()-interval '1 second' WHERE event_id='event:first'")
	d3, e := w.claim(ctx, ep)
	if e != nil || d3.attempts != 3 {
		t.Fatal("lease recovery", e)
	}
	if e = w.finish(ctx, d2, 204); e != nil {
		t.Fatal(e)
	}
	if db.QueryRow("SELECT status FROM webhook_deliveries WHERE event_id='event:first'").Scan(&st) != nil || st != "leased" {
		t.Fatal("stale lease overwrote current attempt")
	}
	code = 204
	if e = w.deliver(ctx, ep, d3); e != nil {
		t.Fatal(e)
	}
	if calls != 2 || db.QueryRow("SELECT status FROM webhook_deliveries WHERE event_id='event:first'").Scan(&st) != nil || st != "delivered" {
		t.Fatal("completion not durable")
	}
	// Last retry failure transitions to dead; event still retained.
	mustExec("INSERT INTO outbox(event_id,merchant,kind,invoice_id) VALUES('event:dead',$1,'review','i_qa')", merchant)
	if e = w.prepare(ctx); e != nil {
		t.Fatal(e)
	}
	mustExec("UPDATE webhook_deliveries SET attempts=5,next_attempt=now() WHERE event_id='event:dead'")
	d, e = w.claim(ctx, ep)
	if e != nil || d.attempts != 6 {
		t.Fatal(e)
	}
	code = 503
	if e = w.deliver(ctx, ep, d); e != nil {
		t.Fatal(e)
	}
	if db.QueryRow("SELECT status FROM webhook_deliveries WHERE event_id='event:dead'").Scan(&st) != nil || st != "dead" {
		t.Fatal("dead letter missing")
	}
	if _, e = w.claim(ctx, ep); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("bounded retry failed")
	}
	// Disabling cancels already queued work and excludes intervening events.
	mustExec("INSERT INTO outbox(event_id,merchant,kind,invoice_id) VALUES('event:cancel',$1,'refund_review','i_qa')", merchant)
	if e = w.prepare(ctx); e != nil {
		t.Fatal(e)
	}
	configure(`{"Enabled":false}`, merchant, 200)
	if e = w.prepare(ctx); e != nil {
		t.Fatal(e)
	}
	if db.QueryRow("SELECT status FROM webhook_deliveries WHERE event_id='event:cancel'").Scan(&st) != nil || st != "cancelled" {
		t.Fatal("disable did not cancel")
	}
	mustExec("INSERT INTO outbox(event_id,merchant,kind,invoice_id) VALUES('event:disabled',$1,'refund_recorded','i_qa')", merchant)
	configure(`{"EndpointID":"qa","Enabled":true}`, merchant, 200)
	if e = w.prepare(ctx); e != nil {
		t.Fatal(e)
	}
	if db.QueryRow("SELECT count(*) FROM webhook_deliveries WHERE event_id='event:disabled'").Scan(&n) != nil || n != 0 {
		t.Fatal("disabled-period event leaked")
	}
	if db.QueryRow("SELECT count(*) FROM outbox").Scan(&n) != nil || n != 5 {
		t.Fatal("outbox altered")
	}
	// The service tick discovers and sends a new eligible event without
	// an explicit merchant read, direct claim call, or HTTP submission.
	mustExec("INSERT INTO outbox(event_id,merchant,kind,invoice_id) VALUES('event:auto',$1,'confirmed','i_qa')", merchant)
	ep.client = &http.Client{Transport: webhookMockTransport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("MSL-Event-ID") != "event:auto" {
			t.Fatal("unexpected auto-delivery")
		}
		return &http.Response{StatusCode: 204, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
	if e = w.tick(ctx); e != nil {
		t.Fatal(e)
	}
	if db.QueryRow("SELECT status FROM webhook_deliveries WHERE event_id='event:auto'").Scan(&st) != nil || st != "delivered" {
		t.Fatal("automatic tick did not deliver")
	}
	if db.QueryRow("SELECT count(*) FROM outbox").Scan(&n) != nil || n != 6 {
		t.Fatal("outbox altered by automatic tick")
	}
}
