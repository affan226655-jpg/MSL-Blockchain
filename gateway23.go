package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
)

func book23(dir string, save bool, fn func(*business23) error) error {
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	info, e := d.Stat()
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return denied
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		e = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if e == nil {
			break
		}
		if e != syscall.EWOULDBLOCK || time.Now().After(deadline) {
			return e
		}
		time.Sleep(10 * time.Millisecond)
	}
	file := filepath.Join(dir, "book.v23")
	var b business23
	if read(file, &b) != nil || b.Tokens == nil || b.Rails == nil || b.Orders == nil || b.Seen == nil {
		return denied
	}
	if e = fn(&b); e != nil {
		return e
	}
	if save {
		return replaceSync(file, &b)
	}
	return nil
}
func install23(dir string, b *business23) error {
	if e := os.Mkdir(dir, 0700); e != nil {
		return e
	}
	return persist(filepath.Join(dir, "book.v23"), b)
}
func refresh23(a *App5, b *business23) error {
	if a == nil || a.restricted14() || a.view11().Network != network15 {
		return denied
	}
	rec, e := a.record16()
	if e != nil {
		return denied
	}
	var header cm.SignedHeader
	if cjson.Unmarshal(rec.Header, &header) != nil || header.Header == nil || time.Since(header.Time) > 90*time.Second || time.Until(header.Time) > 10*time.Second {
		return denied
	}
	return b.native(rec.State)
}
func (a *App5) start23() func() {
	dir := os.Getenv("MSL23_DIR")
	if dir == "" || a.view11().Network != network15 {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		failed := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				evm := false
				err := book23(dir, true, func(b *business23) error { evm = b.Token != nil; return refresh23(a, b) })
				if err == nil && evm {
					err = book23(dir, true, func(b *business23) error { return b.syncToken() })
				}
				if err != nil && !failed {
					a.guard.log.record("MSL23 reconciliation paused; check proof, history and book", -1)
				}
				failed = err != nil
			}
		}
	}()
	return func() { cancel(); <-done }
}

var scopes23 = map[string]string{"create": "checkout", "order": "read", "report": "read", "proof": "read", "dispute": "cases", "approve": "refund"}

func (b *business23) rotate(scope string, revoke bool) (string, error) {
	switch scope {
	case "checkout", "read", "cases", "refund":
	default:
		return "", denied
	}
	delete(b.Tokens, scope)
	if revoke {
		b.note("revoke", scope, "")
		return "", nil
	}
	token := b64(random(32))
	b.Tokens[scope] = hash(token)
	b.note("rotate", scope, "")
	return token, nil
}
func (b *business23) check(path, auth string) bool {
	token, ok := strings.CutPrefix(auth, "Bearer ")
	return ok && len(token) == 43 && scopes23[path] != "" && hmac.Equal([]byte(hash(token)), []byte(b.Tokens[scopes23[path]]))
}
func (b *business23) act(path string, q request23) (any, error) {
	switch path {
	case "create":
		return b.create(q)
	case "order":
		if o := b.Orders[q.ID]; o != nil {
			return o, nil
		}
	case "dispute":
		return b.dispute(q)
	case "approve":
		return b.authorize(q)
	case "report":
		return b.report(q.Asset)
	}
	return nil, denied
}
func (a *App5) api23(w http.ResponseWriter, r *http.Request) {
	dir := os.Getenv("MSL23_DIR")
	path := strings.TrimPrefix(r.URL.Path, "/v23/")
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if dir == "" || ip != "127.0.0.1" || r.Header.Get("Origin") != "" || scopes23[path] == "" || r.Method != "POST" {
		w.WriteHeader(404)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var q request23
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
		w.WriteHeader(400)
		return
	}
	var out any
	code := 409
	e := book23(dir, true, func(b *business23) error {
		if !b.check(path, r.Header.Get("Authorization")) {
			code = 401
			return denied
		}
		if path == "proof" {
			if a.restricted14() {
				code = 503
				return denied
			}
			rec, e := a.record16()
			if e != nil || b.native(rec.State) != nil {
				code = 503
				return denied
			}
			out = b.evidence(rec)
			return nil
		}
		if refresh23(a, b) != nil {
			code = 503
			return denied
		}
		if q.Asset == erc23 || b.Orders[q.ID] != nil && b.Orders[q.ID].Asset == erc23 {
			if b.syncToken() != nil {
				code = 503
				return denied
			}
		}
		var e error
		out, e = b.act(path, q)
		return e
	})
	if e != nil {
		w.WriteHeader(code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(enc(out))
}
func cli23(args []string) error {
	if len(args) < 4 {
		return denied
	}
	dir, op, x := args[2], args[3], args[4:]
	f := func(name string) string { return filepath.Join(dir, name+".v23") }
	var m manifest23
	switch op {
	case "verify":
		if len(x) != 3 {
			return denied
		}
		floor, e := strconv.ParseInt(x[2], 10, 64)
		if e != nil {
			return e
		}
		report, e := verifyReport23(dir, x[0], x[1], floor)
		if e != nil {
			return e
		}
		fmt.Println(string(enc(report)))
		return nil
	case "setup":
		if len(x) != 2 {
			return denied
		}
		n, e := strconv.Atoi(x[1])
		if e != nil {
			return e
		}
		return setup23(dir, x[0], n)
	case "init":
		if len(x) != 1 || read(x[0], &m) != nil {
			return denied
		}
		b, e := newBusiness23(m)
		if e != nil {
			return e
		}
		return install23(dir, b)
	case "export":
		var seed []byte
		if len(x) != 2 || read(f("manifest"), &m) != nil || unlock23(f("master"), m.Merchant, os.Getenv("MSL23_MASTER"), &seed) != nil {
			return denied
		}
		i, e := strconv.Atoi(x[0])
		if e != nil {
			return e
		}
		return export23(seed, m, i, os.Getenv("MSL23_WALLET"), x[1])
	case "sign":
		var s signer23
		var r refund23
		if len(x) != 3 || len(x[0]) != 2 || x[0][0] != 'S' || x[0][1] < '0' || x[0][1] > '2' || read(x[1], &r) != nil || unlock23(f(x[0]), x[0], os.Getenv("MSL23_"+x[0]), &s) != nil {
			return denied
		}
		sig, e := partial23(s, r)
		if e != nil {
			return e
		}
		return persist(x[2], sig)
	case "sim-sign":
		var p block23
		var k ed25519.PrivateKey
		if len(x) != 2 || read(x[0], &p) != nil || unlock23(f("sim"), "sim", os.Getenv("MSL23_SIM"), &k) != nil || len(k) != 64 {
			return denied
		}
		p.Signature = ed25519.Sign(k, p.msg())
		return persist(x[1], p)
	case "restore":
		var b business23
		if len(x) != 2 || unlock23(x[0], "backup", os.Getenv("MSL23_BACKUP"), &b) != nil || hash(b.Manifest) != x[1] {
			return denied
		}
		if _, e := newBusiness23(b.Manifest); e != nil {
			return denied
		}
		b.Tokens = map[string]string{}
		b.KYB = ""
		b.Restored = true
		b.Active = false
		b.note("restore", "", "")
		return install23(dir, &b)
	}
	if len(x) != 1 {
		return denied
	}
	var out any
	err := book23(dir, op != "backup" && op != "audit" && op != "challenge", func(b *business23) error {
		switch op {
		case "rotate", "revoke":
			var e error
			out, e = b.rotate(x[0], op == "revoke")
			return e
		case "review":
			if x[0] == "hold" {
				b.KYB = ""
			} else if validReview7(x[0]) {
				b.KYB = x[0]
			} else {
				return denied
			}
			b.note("kyb", b.Manifest.Merchant, x[0])
			return nil
		case "tier":
			addr, tier, ok := strings.Cut(x[0], "=")
			if !ok || b.Tiers[addr] == "" || tier != "hot" && tier != "warm" && tier != "cold" {
				return denied
			}
			if b.Tiers[addr] == "cold" && tier != "cold" {
				return denied
			}
			for _, o := range b.Orders {
				if o.Address == addr && o.Status != "settled" && o.Status != "refunded" {
					return denied
				}
			}
			b.Tiers[addr] = tier
			b.note("tier", addr, tier)
			return nil
		case "evm-init":
			var t token23
			if read(x[0], &t) != nil {
				return denied
			}
			return b.enableToken(t)
		case "import":
			var p block23
			if read(x[0], &p) != nil {
				return denied
			}
			return b.simulate(p)
		case "challenge":
			if o := b.Orders[x[0]]; o != nil && o.Refund != nil {
				out = o.Refund
				return nil
			}
		case "backup":
			clone := *b
			clone.Tokens = map[string]string{}
			out = hash(b.Manifest)
			return lock23(x[0], "backup", os.Getenv("MSL23_BACKUP"), &clone)
		case "audit":
			report, e := b.report(x[0])
			if e != nil {
				return e
			}
			proof := b.evidence(Record111{})
			out = map[string]any{"nativeJournalHash": hash(proof.Journal), "manifest": hash(b.Manifest), "report": report, "journal": b.Journal, "orders": b.Orders, "audit": b.Audit, "rail": b.Rails[x[0]], "tiers": b.Tiers}
			return nil
		case "replay":
			var r Record111
			if readProof211(x[0], &r) != nil || r.verify(network15, pin15) != nil {
				return denied
			}
			return b.native(r.State)
		}
		return denied
	})
	if err == nil && out != nil {
		if s, ok := out.(string); ok {
			fmt.Println(s)
		} else {
			fmt.Println(string(enc(out)))
		}
	}
	return err
}
