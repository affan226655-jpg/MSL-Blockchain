package main

/*
#cgo LDFLAGS: ${SRCDIR}/libengine.a -ldl -lpthread -lm
#include <stdint.h>
extern uint32_t msl_budget(uint32_t,uint32_t,uint32_t);
extern uint32_t msl_layout(uint32_t,uint32_t,uint32_t);
extern uint32_t msl_shard(uint32_t,uint32_t);
extern uint32_t msl_risk(uint32_t,uint32_t,uint32_t);
extern uint32_t msl_seats(uint32_t,uint32_t);
typedef struct { uint64_t debit,credit,nonce; } Change;
extern int32_t msl_transition(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, Change*);
*/
import "C"

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

const maxBytes = 1 << 20
const maxNonce = 9007199254740991

type Account struct {
	Balance string  `json:"balance"`
	Nonce   *uint64 `json:"nonce"`
}
type Transfer struct {
	Ed, PQ, Proof []byte    `json:",omitempty"`
	From          string    `json:"from"`
	To            string    `json:"to"`
	Value         string    `json:"value"`
	Fee           string    `json:"fee"`
	Nonce         *uint64   `json:"nonce"`
	Signature     string    `json:"signature"`
	Window        *Window39 `json:"window,omitempty"`
}
type Request struct {
	Network   string             `json:"network"`
	Minimum   string             `json:"minimum"`
	Accounts  map[string]Account `json:"accounts"`
	Transfers []Transfer         `json:"transfers"`
}
type Output struct {
	Writes map[string]Account `json:"writes,omitempty"`
	Burn   string             `json:"burn,omitempty"`
	Error  string             `json:"error,omitempty"`
}

func money(s string) (uint64, bool) {
	if len(s) == 0 || len(s) > 18 {
		return 0, false
	}
	n, e := strconv.ParseUint(s, 10, 64)
	return n, e == nil && strconv.FormatUint(n, 10) == s
}
func public(s string) ([]byte, bool) {
	if len(s) == 45 && (s[:2] == "q1" || s[:2] == "q2" || s[:2] == "p5") {
		s = s[2:]
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, len(s) == 43 && e == nil && len(b) == ed25519.PublicKeySize
}
func fail(msg string) Output { return Output{Error: msg} }

// Partition independent transfers by sender. Cross-partition writes are
// merged only after every worker succeeds and account sets are disjoint.
func layout(lanes, quiet, load int) (int, int) {
	v := int(C.msl_layout(C.uint32_t(lanes), C.uint32_t(quiet), C.uint32_t(load)))
	return v & 255, v >> 8
}
func shard(prefix byte, lanes int) int {
	return int(C.msl_shard(C.uint32_t(prefix), C.uint32_t(lanes)))
}
func run(req Request) Output                  { return runShards(req, 4) }
func runShards(req Request, lanes int) Output { return staged(req, lanes) }

// Single-threaded reference for differential tests.
func serial(req Request) Output {
	net, err := hex.DecodeString(req.Network)
	min, ok := money(req.Minimum)
	if err != nil || len(net) != 32 || !ok || len(req.Transfers) == 0 || len(req.Transfers) > 32 || len(req.Accounts) > 64 {
		return fail("invalid batch")
	}
	changes := make(map[string]Account)
	var burn uint64
	for _, t := range req.Transfers {
		pk, valid := public(t.From)
		_, validTo := public(t.To)
		_, usedFrom := changes[t.From]
		_, usedTo := changes[t.To]
		if !valid || !validTo || t.From == t.To || usedFrom || usedTo {
			return fail("invalid or overlapping accounts")
		}
		a, b := req.Accounts[t.From], req.Accounts[t.To]
		x, xok := money(a.Balance)
		y, yok := money(b.Balance)
		v, vok := money(t.Value)
		fee, fok := money(t.Fee)
		if !xok || !yok || !vok || !fok || a.Nonce == nil || b.Nonce == nil || t.Nonce == nil || *b.Nonce > maxNonce {
			return fail("invalid amount or nonce")
		}
		if len(t.From) == 43 {
			if len(t.Ed)+len(t.PQ)+len(t.Proof) != 0 {
				return fail("unexpected proof")
			}
			sig, e := hex.DecodeString(t.Signature)
			body := body(req.Network, t)
			if e != nil || !ed25519.Verify(pk, body, sig) {
				return fail("bad signature")
			}
		} else if !hybridOK(req.Network, t) {
			return fail("invalid hybrid signature")
		}
		var result C.Change
		code := C.msl_transition(C.uint64_t(x), C.uint64_t(y), C.uint64_t(*a.Nonce), C.uint64_t(*t.Nonce), C.uint64_t(v), C.uint64_t(fee), C.uint64_t(min), &result)
		if code != 0 {
			return fail(fmt.Sprintf("Rust rejected transition (%d)", code))
		}
		n := uint64(result.nonce)
		changes[t.From] = Account{strconv.FormatUint(uint64(result.debit), 10), &n}
		changes[t.To] = Account{strconv.FormatUint(uint64(result.credit), 10), b.Nonce}
		burn += fee
	}
	return Output{Writes: changes, Burn: strconv.FormatUint(burn, 10)}
}
func parse(data []byte) Output {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var req Request
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
		return fail("invalid JSON")
	}
	return run(req)
}
func handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.Path != "/v1/simulate" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "" {
		w.WriteHeader(403)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	out := parse(data)
	if out.Error != "" {
		w.WriteHeader(400)
	}
	json.NewEncoder(w).Encode(out)
}

func seats(draw, round int) (out [6]int) {
	x := uint32(C.msl_seats(C.uint32_t(draw), C.uint32_t(round)))
	for i := range out {
		out[i] = int(x & 15)
		x >>= 4
	}
	return
}
func risk(a, b, c int) int { return int(C.msl_risk(C.uint32_t(a), C.uint32_t(b), C.uint32_t(c))) }
func workBudget(score, cooling, active int) int {
	return int(C.msl_budget(C.uint32_t(score), C.uint32_t(cooling), C.uint32_t(active)))
}
