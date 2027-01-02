// Merchant webhooks: opt-in delivery of immutable existing outbox events.
// Operator approval belongs to a private deployment allowlist, not to request URLs.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed webhook.sql
var webhookSchema string

const webhookMaxAttempts = 6
const webhookLease = 45 * time.Second
const webhookTimeout = 10 * time.Second

var webhookID = regexp.MustCompile("^[A-Za-z0-9_-]{1,48}$")
var webhookSecretEnv = regexp.MustCompile("^MSL_WEBHOOK_SECRET_[A-Z0-9_]{1,64}$")
var webhookPath = regexp.MustCompile("^[A-Za-z0-9/._~-]+$")
var webhookDNSLabel = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

type webhookApproved struct {
	ID        string
	Merchant  string // wallet address, NOT merchant-facing UUID
	URL       string // exact fixed HTTPS endpoint, independently confirmed by operator
	SecretEnv string // 32 random bytes, hex; name only, never secret in config
}
type webhookEndpoint struct {
	ID, Merchant, URL, Fingerprint string
	secret                         []byte
	client                         *http.Client
}
type webhookWorker struct {
	db        *sql.DB
	network   string
	endpoints map[string]*webhookEndpoint
	order     []string
	cursor    int
}
type webhookDelivery struct {
	eventID, endpointID, fingerprint, merchant, kind, invoiceID string
	observed                                                    time.Time
	attempts                                                    int
}
type webhookEvent struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	InvoiceID string    `json:"invoice_id"`
	Merchant  string    `json:"merchant"`
	Network   string    `json:"network"`
	Observed  time.Time `json:"observed"`
}

// Strict public HTTPS origin: no raw IPs, metadata names, ports, credentials,
// query, fragment, ambiguous path, or mutable destination supplied by caller.
func webhookURL(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || strings.ContainsAny(raw, "\\\r\n\t") {
		return nil, errors.New("invalid webhook destination")
	}
	h := u.Hostname()
	if len(h) < 3 || len(h) > 253 || u.Host != h || h != strings.ToLower(h) || !strings.Contains(h, ".") || net.ParseIP(h) != nil || strings.HasSuffix(h, ".") {
		return nil, errors.New("invalid webhook destination")
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa", ".onion", ".test", ".invalid", ".example"} {
		if strings.HasSuffix(h, suffix) {
			return nil, errors.New("invalid webhook destination")
		}
	}
	for _, l := range strings.Split(h, ".") {
		if !webhookDNSLabel.MatchString(l) {
			return nil, errors.New("invalid webhook destination")
		}
	}
	if u.Path == "" || !webhookPath.MatchString(u.Path) || !strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "//") {
		return nil, errors.New("explicit webhook path required")
	}
	for _, p := range strings.Split(u.Path, "/") {
		if p == "." || p == ".." {
			return nil, errors.New("invalid webhook destination")
		}
	}
	if u.String() != raw {
		return nil, errors.New("noncanonical webhook destination")
	}
	return u, nil
}

var webhookNonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}
var webhookGlobalV6 = netip.MustParsePrefix("2000::/3")

func webhookPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.Is6() && !webhookGlobalV6.Contains(ip) {
		return false
	}
	for _, p := range webhookNonPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Resolve every new connection, reject mixed public/private answers, then dial
// only validated numeric addresses. The TLS hostname remains the approved DNS
// name. No ambient proxy, redirect, keepalive or alternate transport bypass.
func webhookClient(host string) *http.Client {
	dial := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
		TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxResponseHeaderBytes: 16384,
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, port, e := net.SplitHostPort(addr)
		if e != nil || h != host || port != "443" {
			return nil, errors.New("webhook dial denied")
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if e != nil || len(ips) == 0 || len(ips) > 32 {
			return nil, errors.New("webhook DNS unavailable")
		}
		for _, ip := range ips {
			if !webhookPublicIP(ip) {
				return nil, errors.New("webhook DNS denied")
			}
		}
		for _, ip := range ips {
			conn, e := dial.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
			if e == nil {
				return conn, nil
			}
		}
		return nil, errors.New("webhook connection unavailable")
	}
	return &http.Client{Transport: tr, Timeout: webhookTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func loadWebhookWorker(db *sql.DB, network, configPath string) (*webhookWorker, error) {
	// No config = worker disabled. A DB row cannot enable delivery by itself.
	if configPath == "" {
		return nil, nil
	}
	f, e := os.Open(configPath)
	if e != nil {
		return nil, errors.New("webhook allowlist unavailable")
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
		return nil, errors.New("webhook allowlist must be a private regular file")
	}
	var allowed struct{ Endpoints []webhookApproved }
	d := json.NewDecoder(io.LimitReader(f, 65537))
	d.DisallowUnknownFields()
	if d.Decode(&allowed) != nil || d.Decode(new(any)) != io.EOF || len(allowed.Endpoints) < 1 || len(allowed.Endpoints) > 64 {
		return nil, errors.New("invalid webhook allowlist")
	}
	w := &webhookWorker{db: db, network: network, endpoints: map[string]*webhookEndpoint{}}
	keyIDs := map[string]bool{}
	for _, a := range allowed.Endpoints {
		u, e := webhookURL(a.URL)
		if e != nil || !webhookID.MatchString(a.ID) || !address(a.Merchant) || !webhookSecretEnv.MatchString(a.SecretEnv) || w.endpoints[a.ID] != nil {
			return nil, errors.New("invalid approved webhook endpoint")
		}
		key, e := hex.DecodeString(os.Getenv(a.SecretEnv))
		if e != nil || len(key) != 32 || keyIDs[hex.EncodeToString(key)] {
			return nil, errors.New("webhook key unavailable or invalid")
		}
		keyIDs[hex.EncodeToString(key)] = true
		w.order = append(w.order, a.ID)
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte("MSL-WEBHOOK-ALLOWLIST-v1\n" + network + "\n" + a.ID + "\n" + a.Merchant + "\n" + a.URL))
		w.endpoints[a.ID] = &webhookEndpoint{ID: a.ID, Merchant: a.Merchant, URL: a.URL, Fingerprint: hex.EncodeToString(mac.Sum(nil)), secret: key, client: webhookClient(u.Hostname())}
	}
	sort.Strings(w.order)
	return w, nil
}

// configure is invoked ONLY after authenticating the merchant wallet. It never
// accepts a URL or key; the operator must separately approve that exact endpoint.
func (w *webhookWorker) configure(rw http.ResponseWriter, r *http.Request, wallet string) {
	if w == nil {
		fail(rw, 503, "webhook delivery disabled")
		return
	}
	var q struct {
		EndpointID string
		Enabled    *bool
	}
	if readJSON(r, &q) != nil || q.Enabled == nil {
		fail(rw, 400, "explicit webhook enable or disable required")
		return
	}
	if !*q.Enabled {
		// Disable even when deployment removed the previous endpoint.
		if q.EndpointID != "" {
			fail(rw, 400, "omit endpoint when disabling")
			return
		}
		if _, e := w.db.ExecContext(r.Context(), "UPDATE webhook_subscriptions SET enabled=false WHERE merchant=$1", wallet); e != nil {
			fail(rw, 503, "webhook configuration unavailable")
			return
		}
		reply(rw, 200, map[string]any{"enabled": false})
		return
	}
	ep := w.endpoints[q.EndpointID]
	if ep == nil || ep.Merchant != wallet {
		fail(rw, 403, "approved merchant webhook endpoint required")
		return
	}
	_, e := w.db.ExecContext(r.Context(), `INSERT INTO webhook_subscriptions(merchant,endpoint_id,fingerprint,enabled,enabled_at)
 VALUES($1,$2,$3,true,now()) ON CONFLICT(merchant) DO UPDATE SET
 endpoint_id=excluded.endpoint_id,fingerprint=excluded.fingerprint,enabled=true,
 enabled_at=CASE WHEN webhook_subscriptions.enabled AND webhook_subscriptions.endpoint_id=excluded.endpoint_id AND webhook_subscriptions.fingerprint=excluded.fingerprint THEN webhook_subscriptions.enabled_at ELSE now() END`, wallet, ep.ID, ep.Fingerprint)
	if e != nil {
		fail(rw, 503, "webhook configuration unavailable")
		return
	}
	reply(rw, 200, map[string]any{"enabled": true, "endpoint_id": ep.ID, "url": ep.URL, "semantics": "new outbox events only; deduplicate event ID"})
}

func (w *webhookWorker) status(rw http.ResponseWriter, r *http.Request, wallet string) {
	if w == nil {
		reply(rw, 200, map[string]any{"enabled": false, "approved": []any{}, "warning": "delivery disabled by operator"})
		return
	}
	approved := []map[string]string{}
	for _, ep := range w.endpoints {
		if ep.Merchant == wallet {
			approved = append(approved, map[string]string{"id": ep.ID, "url": ep.URL})
		}
	}
	var id, fp string
	var enabled bool
	e := w.db.QueryRowContext(r.Context(), "SELECT endpoint_id,fingerprint,enabled FROM webhook_subscriptions WHERE merchant=$1", wallet).Scan(&id, &fp, &enabled)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		fail(rw, 503, "webhook configuration unavailable")
		return
	}
	ep := w.endpoints[id]
	if ep == nil || ep.Merchant != wallet || ep.Fingerprint != fp {
		enabled = false
	}
	totals := map[string]int{}
	rows, e := w.db.QueryContext(r.Context(), `SELECT d.status,count(*) FROM webhook_deliveries d JOIN outbox o USING(event_id) WHERE o.merchant=$1 GROUP BY d.status`, wallet)
	if e != nil {
		fail(rw, 503, "webhook status unavailable")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if rows.Scan(&st, &n) != nil {
			fail(rw, 503, "webhook status unavailable")
			return
		}
		totals[st] = n
	}
	if rows.Err() != nil {
		fail(rw, 503, "webhook status unavailable")
		return
	}
	reply(rw, 200, map[string]any{"enabled": enabled, "endpoint_id": id, "approved": approved, "deliveries": totals})
}

func (w *webhookWorker) prepare(ctx context.Context) error {
	// Materialize delivery metadata only. Events remain immutable in outbox.
	// Enrollment starts at enabled_at; old events are never backfilled to a
	// newly enabled or changed destination. Event_id PK prevents repeat enqueue.
	for _, ep := range w.endpoints {
		_, e := w.db.ExecContext(ctx, `INSERT INTO webhook_deliveries(event_id,endpoint_id,fingerprint)
 SELECT o.event_id,s.endpoint_id,s.fingerprint FROM outbox o JOIN webhook_subscriptions s ON s.merchant=o.merchant
 WHERE s.merchant=$1 AND s.enabled AND s.endpoint_id=$2 AND s.fingerprint=$3 AND o.created>=s.enabled_at
 AND NOT EXISTS(SELECT 1 FROM webhook_deliveries d WHERE d.event_id=o.event_id)
 ORDER BY o.created,o.event_id LIMIT 100 ON CONFLICT(event_id) DO NOTHING`, ep.Merchant, ep.ID, ep.Fingerprint)
		if e != nil {
			return e
		}
	}
	// Disabled or rebound subscriptions cannot initiate new retries.
	_, e := w.db.ExecContext(ctx, `UPDATE webhook_deliveries d SET status='cancelled',finished_at=now(),lease_until=NULL
 FROM outbox o WHERE d.event_id=o.event_id AND d.status IN ('pending','leased')
 AND NOT EXISTS(SELECT 1 FROM webhook_subscriptions s WHERE s.merchant=o.merchant AND s.enabled AND
 s.endpoint_id=d.endpoint_id AND s.fingerprint=d.fingerprint AND o.created>=s.enabled_at)`)
	if e != nil {
		return e
	}
	_, e = w.db.ExecContext(ctx, `UPDATE webhook_deliveries SET status='dead',finished_at=now(),lease_until=NULL
 WHERE attempts >= 6 AND (status='pending' OR (status='leased' AND lease_until<=now()))`)
	return e
}
func (w *webhookWorker) claim(ctx context.Context, ep *webhookEndpoint) (webhookDelivery, error) {
	var d webhookDelivery
	// One atomic durable lease; SKIP LOCKED supports concurrent processes. Crash
	// after send but before completion can re-deliver the same event ID.
	e := w.db.QueryRowContext(ctx, `WITH candidate AS (
 SELECT d.event_id FROM webhook_deliveries d JOIN outbox o ON o.event_id=d.event_id
 JOIN webhook_subscriptions s ON s.merchant=o.merchant
 WHERE d.endpoint_id=$1 AND d.fingerprint=$2 AND o.merchant=$3 AND s.enabled
 AND s.endpoint_id=d.endpoint_id AND s.fingerprint=d.fingerprint AND o.created>=s.enabled_at
 AND d.attempts<6 AND ((d.status='pending' AND d.next_attempt<=now()) OR (d.status='leased' AND d.lease_until<=now()))
 ORDER BY d.next_attempt,d.event_id LIMIT 1 FOR UPDATE OF d SKIP LOCKED
 ), claimed AS (
 UPDATE webhook_deliveries d SET status='leased',attempts=d.attempts+1,lease_until=now()+($4::bigint*interval '1 second')
 FROM candidate c WHERE d.event_id=c.event_id RETURNING d.event_id,d.endpoint_id,d.fingerprint,d.attempts
 ) SELECT c.event_id,c.endpoint_id,c.fingerprint,o.merchant,o.kind,o.invoice_id,o.created,c.attempts
 FROM claimed c JOIN outbox o ON o.event_id=c.event_id`, ep.ID, ep.Fingerprint, ep.Merchant, int64(webhookLease/time.Second)).Scan(&d.eventID, &d.endpointID, &d.fingerprint, &d.merchant, &d.kind, &d.invoiceID, &d.observed, &d.attempts)
	return d, e
}

func webhookSign(key []byte, timestamp, eventID string, body []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("MSL-WEBHOOK/v1\n" + timestamp + "\n" + eventID + "\n"))
	_, _ = mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}
func webhookRequest(ctx context.Context, ep *webhookEndpoint, network string, d webhookDelivery, now time.Time) (*http.Request, error) {
	if ep.ID != d.endpointID || ep.Merchant != d.merchant || ep.Fingerprint != d.fingerprint {
		return nil, errors.New("webhook binding mismatch")
	}
	body, e := json.Marshal(webhookEvent{ID: d.eventID, Kind: d.kind, InvoiceID: d.invoiceID, Merchant: d.merchant, Network: network, Observed: d.observed.UTC()})
	if e != nil || len(body) > 4096 {
		return nil, errors.New("invalid webhook event")
	}
	req, e := http.NewRequestWithContext(ctx, "POST", ep.URL, bytes.NewReader(body))
	if e != nil {
		return nil, errors.New("invalid webhook request")
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MSL-Event-ID", d.eventID)
	req.Header.Set("MSL-Timestamp", ts)
	req.Header.Set("MSL-Signature", webhookSign(ep.secret, ts, d.eventID, body))
	req.Header.Set("Idempotency-Key", d.eventID)
	return req, nil
}

func webhookOutcome(code int, attempts int) (string, time.Duration) {
	if code >= 200 && code < 300 {
		return "delivered", 0
	}
	if attempts >= webhookMaxAttempts {
		return "dead", 0
	}
	if code != 0 && code < 500 && code != 408 && code != 425 && code != 429 {
		return "dead", 0
	}
	waits := []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute, time.Hour}
	if attempts < 1 || attempts > len(waits) {
		return "dead", 0
	}
	return "pending", waits[attempts-1]
}
func (w *webhookWorker) finish(ctx context.Context, d webhookDelivery, code int) error {
	state, delay := webhookOutcome(code, d.attempts)
	_, e := w.db.ExecContext(ctx, `UPDATE webhook_deliveries SET status=$2,last_code=NULLIF($3,0),
 next_attempt=now()+($4::bigint*interval '1 second'),lease_until=NULL,
 finished_at=CASE WHEN $2='pending' THEN NULL ELSE now() END
 WHERE event_id=$1 AND status='leased' AND attempts=$5 AND endpoint_id=$6 AND fingerprint=$7`,
		d.eventID, state, code, int64(delay/time.Second), d.attempts, d.endpointID, d.fingerprint)
	return e
}
func (w *webhookWorker) deliver(ctx context.Context, ep *webhookEndpoint, d webhookDelivery) error {
	// Re-read consent just before initiating I/O. Disable stops future sends
	// but cannot recall an HTTP request already in flight.
	var active bool
	e := w.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM webhook_deliveries d JOIN outbox o USING(event_id)
 JOIN webhook_subscriptions s ON s.merchant=o.merchant WHERE d.event_id=$1 AND d.attempts=$2
 AND d.status='leased' AND d.endpoint_id=$3 AND d.fingerprint=$4 AND d.lease_until>now()
 AND s.enabled AND s.endpoint_id=d.endpoint_id AND s.fingerprint=d.fingerprint AND o.created>=s.enabled_at)`, d.eventID, d.attempts, d.endpointID, d.fingerprint).Scan(&active)
	if e != nil || !active {
		return e
	}
	sendCtx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()
	req, e := webhookRequest(sendCtx, ep, w.network, d, time.Now())
	code := 0
	if e == nil {
		res, e := ep.client.Do(req)
		if e == nil {
			code = res.StatusCode
			// No response content is stored or logged.
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			res.Body.Close()
		}
	}
	finishCtx, cancelFinish := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelFinish()
	return w.finish(finishCtx, d, code)
}
func (w *webhookWorker) tick(ctx context.Context) error {
	if w == nil {
		return nil
	}
	if e := w.prepare(ctx); e != nil {
		return e
	}
	// Deterministic round robin: at most one delivery per endpoint per
	// tick and at most eight active endpoints per tick. No starvation.
	sent := 0
	n := len(w.order)
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		ep := w.endpoints[w.order[w.cursor%n]]
		w.cursor = (w.cursor + 1) % n
		d, e := w.claim(ctx, ep)
		if errors.Is(e, sql.ErrNoRows) {
			continue
		}
		if e != nil {
			return e
		}
		if e = w.deliver(ctx, ep, d); e != nil {
			return e
		}
		sent++
		if sent >= 8 {
			break
		}
	}
	return nil
}
func (w *webhookWorker) run(ctx context.Context) {
	if w == nil {
		return
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	lastLog := time.Time{}
	for {
		if e := w.tick(ctx); e != nil && ctx.Err() == nil && time.Since(lastLog) > time.Minute {
			log.Print("merchant webhook worker unavailable; durable queue retained")
			lastLog = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
