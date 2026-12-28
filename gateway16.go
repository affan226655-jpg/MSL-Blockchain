package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	qr "github.com/skip2/go-qrcode"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const pin15 = "721e14a06c5a9ab3524e26be974b87a3b0c3c990e1a933f209baacf48ffa9c5d"

var paths16 = map[string]string{
	"register": "merchants", "verify": "merchants", "freeze": "merchants", "unfreeze": "merchants",
	"create": "orders", "pay": "payments", "release": "payments", "charge": "payments",
	"refund": "refunds", "expire": "orders", "mandate": "mandates", "revoke": "mandates",
}

func (a *App5) record16() (Record111, error) {
	a.mu.RLock()
	s := a.previous
	a.mu.RUnlock()
	var header struct {
		Result struct {
			Header json.RawMessage `json:"signed_header"`
		}
	}
	r := Record111{State: s}
	if s.Height < 1 || read(filepath.Join(filepath.Dir(a.file), "founding.json"), &r.Founding) != nil || getLocal(fmt.Sprintf("%s/commit?height=%d", a.rpc, s.Height+1), &header) != nil {
		return r, denied
	}
	r.Header = header.Result.Header
	return r, r.verify(network15, pin15)
}
func deliver21(o Order15) error {
	dest, key := os.Getenv("MSL21_HOOK"), os.Getenv("MSL21_SECRET")
	u, e := url.Parse(dest)
	if e != nil || u.User != nil || u.Fragment != "" || u.Hostname() == "" || len(key) < 32 || key == os.Getenv("MSL16_TOKEN") || !(u.Scheme == "https" || u.Scheme == "http" && u.Hostname() == "127.0.0.1") {
		return denied
	}
	data := enc(map[string]any{"network": network15, "event": o.Receipt, "order": o})
	req, e := http.NewRequest("POST", dest, bytes.NewReader(data))
	if e != nil {
		return denied
	}
	ts := fmt.Sprint(time.Now().Unix())
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(ts + "."))
	mac.Write(data)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MSL-Time", ts)
	req.Header.Set("MSL-Signature", hex.EncodeToString(mac.Sum(nil)))
	client := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}
	res, e := client.Do(req)
	if e != nil {
		return denied
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return denied
	}
	return nil
}
func (s Snapshot5) risk21(merchant string) map[string]any {
	n, top, refunds := 0, 0, 0
	senders := map[string]int{}
	if s.Pay != nil {
		for _, o := range s.Pay.Orders {
			if o.Terms.Merchant != merchant || o.Status != "settled" && o.Status != "refunded" {
				continue
			}
			n++
			senders[o.Terms.Payer]++
			top = max(top, senders[o.Terms.Payer])
			if o.Status == "refunded" {
				refunds++
			}
		}
	}
	score := modelScore81(refunds, top, n+refunds)
	return map[string]any{"sample": n, "refunds": refunds, "largestPayerCount": top, "syntheticModelScore": score, "review": score >= 65 || n >= 5 && refunds*3 >= n, "emergency": s.Eco.Emergency}
}
func (a *App5) gateway16(w http.ResponseWriter, r *http.Request) bool {
	path, found := strings.CutPrefix(r.URL.Path, "/v1/")
	if !found {
		return false
	}
	token, merchant := os.Getenv("MSL16_TOKEN"), os.Getenv("MSL16_MERCHANT")
	s := a.view11()
	if len(token) < 32 || merchant == "" || s.Network != network15 {
		w.WriteHeader(404)
		return true
	}
	if !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) {
		w.WriteHeader(401)
		return true
	}
	if r.Method == "GET" && path == "ready" {
		ready := a.ready211(r.Context())
		if !ready {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(503)
		}
		w.Write(enc(map[string]any{"ready": ready, "height": s.Height}))
		return true
	}
	if r.Method == "POST" && path != "webhooks" {
		var m Item5
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128000))
		d.DisallowUnknownFields()
		if r.Header.Get("Content-Type") != "application/json" || d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || m.Pay == nil || m.Transfer == nil || m.Certificate != nil || path == "" || paths16[m.Pay.Kind] != path || m.Pay.Terms.Merchant != merchant || r.Header.Get("Idempotency-Key") != m.Pay.Terms.ID {
			w.WriteHeader(400)
			return true
		}
		if !a.wait211(r.Context()) {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(503)
			w.Write(enc(map[string]string{"error": "node_not_ready"}))
			return true
		}
		s = a.view11()
		if _, e := s.pay15(m, s.Height+1); e != nil {
			w.WriteHeader(409)
			return true
		}
		sub := r.Clone(r.Context())
		sub.URL.Path = "/v5/submit"
		sub.Body = io.NopCloser(bytes.NewReader(enc(m)))
		a.ServeHTTP(w, sub)
		return true
	}
	if r.Method == "GET" && path == "risk" {
		w.Write(enc(s.risk21(merchant)))
		return true
	}
	if r.Method == "GET" && path == "merchants" {
		var sequence uint64
		status := "unregistered"
		if s.Pay != nil && s.Pay.Merchants[merchant] != "" {
			status = s.Pay.Merchants[merchant]
			sequence = s.Pay.Sequence[merchant]
		}
		w.Write(enc(map[string]any{"nextOrderId": fmt.Sprintf("s21.%d", sequence+1), "merchant": merchant, "status": status, "network": s.Network, "height": s.Height, "fee": s.Ledger.Fee}))
		return true
	}
	id := r.URL.Query().Get("id")
	if !id15.MatchString(id) || s.Pay == nil {
		w.WriteHeader(404)
		return true
	}
	k := merchant + "/" + id
	if path == "mandates" && r.Method == "GET" {
		d, ok := s.Pay.Mandates[k]
		if !ok {
			w.WriteHeader(404)
		} else {
			w.Write(enc(d))
		}
		return true
	}
	o, ok := s.Pay.Orders[k]
	archived := false
	if !ok && strings.HasPrefix(id, "s21.") {
		o, ok = a.archived211(k)
		archived = ok
	}
	if !ok {
		w.WriteHeader(404)
		return true
	}
	if path == "webhooks" && r.Method == "POST" {
		if o.Status == "open" || o.Status == "held" || r.Header.Get("Idempotency-Key") != o.Receipt {
			w.WriteHeader(409)
			return true
		}
		if deliver21(o) != nil {
			w.WriteHeader(502)
		} else {
			w.WriteHeader(204)
		}
		return true
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return true
	}
	switch path {
	case "orders", "payments", "settlements", "refunds":
		w.Write(enc(map[string]any{"archived": archived, "order": o, "settled": o.Status == "settled", "expired": o.Status == "open" && s.Height >= o.Terms.Expiry, "height": s.Height, "network": s.Network}))
	case "payment-links", "qr":
		if o.Status != "open" || s.Height >= o.Terms.Expiry || s.Pay.Merchants[merchant] != "verified" {
			w.WriteHeader(409)
			return true
		}
		link := "msl://pay/" + merchant + "/" + id + "?network=" + s.Network + "&terms=" + hash(o.Terms)
		if path == "payment-links" {
			w.Write(enc(map[string]string{"uri": link}))
			return true
		}
		png, e := qr.Encode(link, qr.Medium, 384)
		if e != nil {
			w.WriteHeader(500)
			return true
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write(png)
	case "payments/verify":
		if archived {
			w.WriteHeader(410)
			return true
		}
		if o.Status != "settled" || r.URL.Query().Get("receipt") != o.Receipt || r.URL.Query().Get("amount") != fmt.Sprint(o.Terms.Amount) {
			w.WriteHeader(409)
			return true
		}
		rec, e := a.record16()
		if e != nil || rec.State.Pay == nil || rec.State.Pay.Orders[k].Receipt != o.Receipt || a.view11().Pay.Orders[k].Receipt != o.Receipt {
			w.WriteHeader(503)
			return true
		}
		if r.URL.Query().Get("format") == "raw" {
			w.Write(enc(rec))
		} else {
			w.Write(enc(envelope211(rec)))
		}
	default:
		w.WriteHeader(404)
	}
	return true
}
