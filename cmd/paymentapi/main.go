// Separate, noncustodial MSL testnet payment API. Never run on a validator host.
package main

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"msl.local/executor/internal/admission"
	"msl.local/executor/internal/pinrotation"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	_ "github.com/lib/pq"
)

//go:embed schema.sql
var schema string

type config struct {
	Network, Pin, Listen, ProofOrigin, SubmitOrigin, IdentityOrigin string
	Rotation                                                        *rotationConfig
}
type rotationConfig struct {
	InitialPin string
	Generation int
	Height     int64
	Root       string
}

func checkRotationConfig(l *pinrotation.Lineage, r *rotationConfig) error {
	if l.Count == 0 {
		if r == nil {
			return nil
		}
		return errors.New("unexpected rotation configuration for unrotated database")
	}
	if r == nil || r.InitialPin != l.InitialPin || r.Generation != l.Count || r.Height != l.Height || r.Root != l.Root {
		return errors.New("independently reviewed rotation floor required; database restore may be stale")
	}
	return nil
}

type service struct {
	lineage      *pinrotation.Lineage
	archive      *receiptArchive
	webhooks     *webhookWorker
	db           *sql.DB
	chain        chain
	network, pin string
	mu           sync.Mutex
	limits       map[string]counter
}
type counter struct {
	minute int64
	n      int
}

func initialize(db *sql.DB, network, pin string, expected ...*rotationConfig) error {
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec(schema); e != nil {
		return e
	}
	if _, e = tx.Exec(automaticSchema); e != nil {
		return e
	}
	if _, e = tx.Exec(receiptArchiveSchema); e != nil {
		return e
	}

	if _, e = tx.Exec(webhookSchema); e != nil {
		return e
	}

	if _, e = tx.Exec(pinrotation.Schema); e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT INTO gateway_identity(singleton,network,pin) VALUES(true,$1,$2) ON CONFLICT DO NOTHING", network, pin); e != nil {
		return e
	}
	var n, p string
	if e = tx.QueryRow("SELECT network,pin FROM gateway_identity WHERE singleton").Scan(&n, &p); e != nil || n != network || p != pin {
		return errors.New("database belongs to another network or validator set")
	}
	if _, e = tx.Exec("UPDATE gateway_identity SET initial_pin=pin WHERE singleton AND initial_pin='' AND rotation_count=0"); e != nil {
		return e
	}
	l, e := pinrotation.Load(context.Background(), tx, network, pin)
	if e != nil {
		return e
	}
	var r *rotationConfig
	if len(expected) > 0 {
		r = expected[0]
	}
	if e = checkRotationConfig(l, r); e != nil {
		return e
	}
	return tx.Commit()
}
func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: paymentapi CONFIG_JSON")
	}
	b, e := os.ReadFile(os.Args[1])
	var cfg config
	if e != nil || json.Unmarshal(b, &cfg) != nil {
		log.Fatal("invalid configuration")
	}
	host, _, e := net.SplitHostPort(cfg.Listen)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("listen on explicit private loopback only")
	}
	c, e := gotChain(cfg.Network, cfg.Pin, cfg.ProofOrigin, cfg.SubmitOrigin, cfg.IdentityOrigin)
	if e != nil {
		log.Fatal(e)
	}
	dsn := os.Getenv("MSL_PAYMENT_DATABASE_URL")
	if dsn == "" {
		log.Fatal("database configuration missing")
	}
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		log.Fatal("invalid database configuration")
	}
	defer db.Close()
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	// Hold the same per-database lock as the offline migration on a dedicated
	// session; no second current-version writer can start during maintenance.
	fence, e := db.Conn(context.Background())
	if e != nil {
		log.Fatal("writer fence unavailable")
	}
	defer fence.Close()
	var locked bool
	if e = fence.QueryRowContext(context.Background(), "SELECT pg_try_advisory_lock($1)", pinrotation.WriterLockID).Scan(&locked); e != nil || !locked {
		log.Fatal("payment database writer or maintenance already active")
	}
	if e = initialize(db, cfg.Network, cfg.Pin, cfg.Rotation); e != nil {
		log.Fatal("database initialization or network binding failed")
	}
	archive, e := openReceiptArchive(cfg.Network, cfg.Pin, os.Getenv("MSL_PAYMENT_ARCHIVE_RPC"))
	if e != nil {
		log.Fatal("invalid pinned archive configuration")
	}
	lineage, e := pinrotation.Load(context.Background(), db, cfg.Network, cfg.Pin)
	if e != nil || checkRotationConfig(lineage, cfg.Rotation) != nil {
		log.Fatal("validator lineage or independently reviewed configuration floor failed")
	}
	s := &service{db: db, chain: c, network: cfg.Network, pin: cfg.Pin, lineage: lineage, limits: map[string]counter{}}
	s.archive = archive
	if archive != nil {
		archive.lineage = lineage
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				check, cancel := context.WithTimeout(ctx, 2*time.Second)
				var alive bool
				err := fence.QueryRowContext(check, "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid() AND granted AND classid=($1::bigint >> 32)::oid AND objid=($1::bigint & 4294967295)::oid AND objsubid=1)", pinrotation.WriterLockID).Scan(&alive)
				cancel()
				if err != nil || !alive {
					log.Fatal("payment database writer fence lost")
				}
			}
		}
	}()
	worker, e := loadWebhookWorker(db, cfg.Network, os.Getenv("MSL_PAYMENT_WEBHOOK_CONFIG"))
	if e != nil {
		log.Fatal("invalid private webhook configuration")
	}
	s.webhooks = worker
	go s.runReconciliation(ctx)
	if worker != nil {
		go worker.run(ctx)
	}
	// Reserve DB pool capacity for automatic reconciliation and webhook work.
	h := admission.Wrap(s, admission.Limits{Concurrent: 8, Burst: 32, PerSecond: 32}, "", admission.Limits{})
	httpServer := &http.Server{Addr: cfg.Listen, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 25 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	log.Print("MSL testnet payment service listening on private loopback")
	if e = admission.ListenAndServe(httpServer, 64); e != nil && !errors.Is(e, http.ErrServerClosed) {
		log.Fatal(e)
	}
}
func reply(w http.ResponseWriter, status int, obj any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(obj)
}
func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}
func (s *service) limited(key string, maxN int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limits == nil {
		s.limits = map[string]counter{}
	}
	minute := time.Now().Unix() / 60
	if len(s.limits) > 4096 {
		for k, v := range s.limits {
			if v.minute < minute {
				delete(s.limits, k)
			}
		}
		if len(s.limits) > 8192 {
			return true
		}
	}
	v := s.limits[key]
	if v.minute != minute {
		v = counter{minute, 0}
	}
	v.n++
	s.limits[key] = v
	return v.n > maxN
}
func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")

	// Only the packaged Android WebView's known origin is authorized for CORS.
	// No browser cookies or wildcard origins; bearer auth remains required.
	origin := r.Header.Get("Origin")
	if origin == "https://wallet.msl.invalid" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key")
		w.Header().Set("Access-Control-Max-Age", "300")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	} else if origin != "" {
		fail(w, 403, "origin not allowed")
		return
	}
	if r.Method == "OPTIONS" {
		fail(w, 403, "origin required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	if r.URL.RawQuery != "" && r.URL.Path != "/v1/identity/resolve" && r.URL.Path != "/v1/reports/sales" && !(strings.HasPrefix(r.URL.Path, "/v1/invoices/") && strings.HasSuffix(r.URL.Path, "/evidence")) {
		fail(w, 400, "unexpected query")
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if s.limited("ip:"+host, 180) {
		fail(w, 429, "rate limited")
		return
	}
	if r.Method == "POST" && r.URL.Path == "/v1/auth/challenge" {
		if s.limited("challenge:"+host, 20) {
			fail(w, 429, "rate limited")
			return
		}
		s.challenge(w, r)
		return
	}
	if r.Method == "POST" && r.URL.Path == "/v1/auth/verify" {
		s.verify(w, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v1/network/status" {
		// Configuration/DB health only. No claim of chain availability.
		reply(w, 200, map[string]any{"mode": "testnet", "network": s.network, "pin": s.pin, "chain_id": numericID, "status": "proof required"})
		return
	}
	wallet, e := s.authorize(r)
	if e != nil {
		fail(w, 401, "valid bearer session required")
		return
	}
	if s.limited("wallet:"+wallet, 90) {
		fail(w, 429, "rate limited")
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/v1/wallet/balance":
		s.balance(w, r, wallet)
	case r.Method == "GET" && r.URL.Path == "/v1/identity/resolve":
		s.resolve(w, r)
	case r.Method == "POST" && r.URL.Path == "/v1/merchants":
		s.merchant(w, r, wallet)
	case r.Method == "POST" && r.URL.Path == "/v1/invoices":
		s.createInvoice(w, r, wallet)
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/invoices/") && strings.HasSuffix(r.URL.Path, "/evidence"):
		s.receiptEvidence(w, r, wallet, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/invoices/"), "/evidence"))
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/invoices/") && strings.HasSuffix(r.URL.Path, "/status"):
		s.invoiceStatus(w, r, wallet, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/invoices/"), "/status"))
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/payments/") && strings.HasSuffix(r.URL.Path, "/status"):
		s.invoiceStatus(w, r, wallet, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/payments/"), "/status"))
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/invoices/"):
		s.invoice(w, r, wallet, strings.TrimPrefix(r.URL.Path, "/v1/invoices/"))
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/payments/"):
		s.invoice(w, r, wallet, strings.TrimPrefix(r.URL.Path, "/v1/payments/"))
	case r.Method == "POST" && r.URL.Path == "/v1/payments/estimate":
		s.estimate(w, r, wallet)
	case r.Method == "POST" && r.URL.Path == "/v1/payments/submit":
		s.submit(w, r, wallet)
	case r.Method == "POST" && r.URL.Path == "/v1/refunds/request":
		s.refund(w, r, wallet)
	case r.Method == "POST" && r.URL.Path == "/v1/refunds/submit":
		s.refundSubmit(w, r, wallet)
	case r.Method == "POST" && r.URL.Path == "/v1/refunds/record":
		s.recordRefund(w, r, wallet)
	case r.Method == "GET" && r.URL.Path == "/v1/reports/sales":
		s.report(w, r, wallet)
	case r.Method == "GET" && r.URL.Path == "/v1/events":
		s.events(w, r, wallet)
	case r.Method == "POST" && r.URL.Path == "/v1/webhooks/configure":
		s.webhooks.configure(w, r, wallet)
	case r.Method == "GET" && r.URL.Path == "/v1/webhooks/status":
		s.webhooks.status(w, r, wallet)

	default:
		fail(w, 404, "unsupported route")
	}
}
func (s *service) challenge(w http.ResponseWriter, r *http.Request) {
	var q struct{ Wallet string }
	if readJSON(r, &q) != nil || !address(q.Wallet) {
		fail(w, 400, "valid P-256 wallet required")
		return
	}
	id, e := randomID()
	if e != nil {
		fail(w, 503, "unavailable")
		return
	}
	expiry := time.Now().Unix() + 120
	if _, e = s.db.ExecContext(r.Context(), "INSERT INTO auth_challenges(id,wallet,expiry,pin_generation) VALUES($1,$2,$3,$4)", id, q.Wallet, expiry, s.generation()); e != nil {
		fail(w, 503, "unavailable")
		return
	}
	// Bounded retention; expired tokens cannot authorize requests.
	_, _ = s.db.ExecContext(r.Context(), "DELETE FROM auth_challenges WHERE expiry<$1", time.Now().Unix()-600)
	reply(w, 201, map[string]any{"challenge": id, "wallet": q.Wallet, "expiry": expiry, "message": string(challengeMessage(s.network, q.Wallet, id, expiry))})
}
func (s *service) verify(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Challenge string
		PublicKey []byte
		Signature string
	}
	if readJSON(r, &q) != nil || !digest.MatchString(q.Challenge) {
		fail(w, 400, "invalid challenge")
		return
	}
	tx, e := s.db.BeginTx(r.Context(), nil)
	if e != nil {
		fail(w, 503, "unavailable")
		return
	}
	defer tx.Rollback()
	var wallet string
	var expiry int64
	var used bool
	e = tx.QueryRowContext(r.Context(), "SELECT wallet,expiry,consumed FROM auth_challenges WHERE id=$1 AND pin_generation=$2 FOR UPDATE", q.Challenge, s.generation()).Scan(&wallet, &expiry, &used)
	if e != nil || used || expiry < time.Now().Unix() || !verifySig(wallet, q.PublicKey, q.Signature, challengeMessage(s.network, wallet, q.Challenge, expiry)) {
		fail(w, 401, "challenge rejected")
		return
	}
	token, e := randomID()
	if e != nil {
		fail(w, 503, "unavailable")
		return
	}
	expires := time.Now().Unix() + 900
	if _, e = tx.ExecContext(r.Context(), "UPDATE auth_challenges SET consumed=true WHERE id=$1", q.Challenge); e != nil {
		fail(w, 503, "unavailable")
		return
	}
	if _, e = tx.ExecContext(r.Context(), "INSERT INTO auth_sessions(token_hash,wallet,expiry,pin_generation) VALUES($1,$2,$3,$4)", hash([]byte(token)), wallet, expires, s.generation()); e != nil || tx.Commit() != nil {
		fail(w, 503, "unavailable")
		return
	}
	_, _ = s.db.ExecContext(r.Context(), "DELETE FROM auth_sessions WHERE expiry<$1", time.Now().Unix()-600)
	reply(w, 200, map[string]any{"token": token, "expiry": expires, "wallet": wallet})
}
func (s *service) authorize(r *http.Request) (string, error) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !digest.MatchString(token) {
		return "", errors.New("invalid token")
	}
	var a string
	e := s.db.QueryRowContext(r.Context(), "SELECT wallet FROM auth_sessions WHERE token_hash=$1 AND expiry>$2 AND pin_generation=$3", hash([]byte(token)), time.Now().Unix(), s.generation()).Scan(&a)
	return a, e
}
func (s *service) generation() int {
	if s.lineage == nil {
		return 0
	}
	return s.lineage.Count
}
func (s *service) verified(ctx context.Context, wallet string) (proofState, error) {
	var height int64
	var root string
	e := s.db.QueryRowContext(ctx, "SELECT height,root FROM checkpoints WHERE wallet=$1", wallet).Scan(&height, &root)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return proofState{}, unavailable
	}
	if s.lineage != nil && s.lineage.Height > height {
		height = s.lineage.Height
		root = s.lineage.Root
	}
	p, e := s.chain.Proof(ctx, wallet, max(1, height))
	if e != nil || p.Net != s.network || p.Height < max(1, height) || p.Height == height && root != p.Root || s.lineage != nil && p.Height == s.lineage.Height && p.Root != s.lineage.Root || !digest.MatchString(p.Root) {
		return proofState{}, unavailable
	}
	res, e := s.db.ExecContext(ctx, `INSERT INTO checkpoints(wallet,height,root) VALUES($1,$2,$3) ON CONFLICT(wallet) DO UPDATE SET height=excluded.height,root=excluded.root WHERE checkpoints.height<excluded.height OR (checkpoints.height=excluded.height AND checkpoints.root=excluded.root)`, wallet, p.Height, p.Root)
	if e != nil {
		return proofState{}, unavailable
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return proofState{}, unavailable
	}
	return p, nil
}
func (s *service) balance(w http.ResponseWriter, r *http.Request, wallet string) {
	p, e := s.verified(r.Context(), wallet)
	if e != nil {
		fail(w, 503, "verified state unavailable")
		return
	}
	reply(w, 200, map[string]any{"wallet": wallet, "network": p.Net, "height": p.Height, "root": p.Root, "balance": p.Balance, "nonce": p.Nonce, "fee": p.Fee, "asset": "MSL", "decimals": 8})
}
func (s *service) resolve(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if !namePattern.MatchString(id) {
		fail(w, 400, "invalid MSL ID")
		return
	}
	a, e := s.chain.Resolve(r.Context(), id)
	if e != nil {
		fail(w, 503, "verified MSL identity unavailable")
		return
	}
	reply(w, 200, map[string]string{"id": id, "address": a, "network": s.network})
}
func (s *service) merchant(w http.ResponseWriter, r *http.Request, wallet string) {
	var q struct{ Name string }
	if readJSON(r, &q) != nil {
		fail(w, 400, "invalid request")
		return
	}
	q.Name = strings.TrimSpace(q.Name)
	if len(q.Name) < 2 || len(q.Name) > 96 {
		fail(w, 400, "invalid name")
		return
	}
	id, e := randomID()
	if e != nil {
		fail(w, 503, "unavailable")
		return
	}
	if e = s.db.QueryRowContext(r.Context(), `INSERT INTO merchants(wallet,id,name) VALUES($1,$2,$3) ON CONFLICT(wallet) DO UPDATE SET name=excluded.name RETURNING id`, wallet, "m_"+id, q.Name).Scan(&id); e != nil {
		fail(w, 503, "database unavailable")
		return
	}
	reply(w, 200, map[string]string{"id": id, "wallet": wallet, "name": q.Name, "mode": "testnet", "review": "sandbox profile, not KYB"})
}

type invoice struct {
	ID, Merchant, Payer, Reference, Amount, Status, ReceiptID string
	Start, Expiry                                             int64
}

func getInvoice(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id string) (invoice, error) {
	var i invoice
	e := q.QueryRowContext(ctx, "SELECT id,merchant,payer,reference,amount::text,status,COALESCE(receipt_id,''),start_height,expiry_height FROM invoices WHERE id=$1", id).Scan(&i.ID, &i.Merchant, &i.Payer, &i.Reference, &i.Amount, &i.Status, &i.ReceiptID, &i.Start, &i.Expiry)
	return i, e
}
func invoiceJSON(i invoice, network string) map[string]any {
	// The existing scan format binds payer, amount, block range, network and merchant.
	qr := ""
	if i.Status == "pending" {
		qr = fmt.Sprintf("mslapi648:%s:%s:%s:%s:%s:%d:%d", network, i.ID, i.Merchant, i.Payer, i.Amount, i.Start, i.Expiry)
	}
	link := ""
	if qr != "" {
		link = "mslpay://request?code=" + url.QueryEscape(qr)
	}
	return map[string]any{"id": i.ID, "merchant": i.Merchant, "payer": i.Payer, "reference": i.Reference, "amount": i.Amount, "status": i.Status, "receipt_id": i.ReceiptID, "start_height": i.Start, "expiry_height": i.Expiry, "asset": "MSL", "network": network, "qr": qr, "checkout_qr": qr, "payment_link": link, "mode": "testnet"}
}
