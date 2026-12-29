package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSimulation(t *testing.T) {
	pk, key, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	from, to := base64.RawURLEncoding.EncodeToString(pk), base64.RawURLEncoding.EncodeToString(other)
	n, one := uint64(0), uint64(1)
	network := strings.Repeat("a", 64)
	body, _ := json.Marshal([]any{network, from, to, "500", 0, "100"})
	tx := Transfer{nil, nil, nil, from, to, "500", "100", &n, hex.EncodeToString(ed25519.Sign(key, body)), nil}
	check := func(req Request, status int) {
		data, _ := json.Marshal(req)
		r := httptest.NewRequest("POST", "/v1/simulate", bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler(w, r)
		var out Output
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != status {
			t.Fatal(w.Code, w.Body.String())
		}
		if status == 400 {
			if out.Writes != nil || out.Error == "" {
				t.Fatal(out)
			}
		} else if out.Burn != "100" || out.Writes[from].Balance != "400" || *out.Writes[from].Nonce != 1 || out.Writes[to].Balance != "500" {
			t.Fatal(out)
		}
	}
	req := Request{network, "100", map[string]Account{from: {"1000", &n}, to: {"0", &n}}, []Transfer{tx}}
	check(req, 200)
	req.Transfers = append(req.Transfers, tx)
	check(req, 400)
	req.Transfers = []Transfer{tx}
	req.Transfers[0].Value = "501"
	check(req, 400)
	req.Transfers[0] = tx
	for _, a := range []Account{{"1000", &one}, {"599", &n}, {"01000", &n}} {
		req.Accounts[from] = a
		check(req, 400)
	}
	req.Transfers[0].From = "q1" + from
	req.Accounts["q1"+from] = Account{"1000", &n}
	req.Transfers[0].Signature = "node-verified"
	check(req, 400)
}
