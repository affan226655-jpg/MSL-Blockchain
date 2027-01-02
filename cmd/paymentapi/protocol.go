package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"msl.local/executor/light6"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"
)

const mainNetwork = "891403c3ba9438ab0b930019b60e2cc6fe152c1a2bba8d6839348611801d2ad5"
const numericID = 91938236

var digest = regexp.MustCompile("^[a-f0-9]{64}$")
var refPattern = regexp.MustCompile("^[A-Za-z0-9_-]{1,48}$")
var namePattern = regexp.MustCompile("^([a-z][a-z0-9_]{3,23}@msl|[0-9]{9})$")
var unavailable = errors.New("fresh verified chain proof unavailable")

func randomID() (string, error) {
	var b [32]byte
	_, e := rand.Read(b[:])
	return hex.EncodeToString(b[:]), e
}
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func enc(v any) []byte {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func address(v string) bool {
	if len(v) != 45 || v[:2] != "p5" {
		return false
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(v[2:])
	return e == nil && len(b) == 32
}
func amount(v string) (uint64, bool) {
	if len(v) < 1 || len(v) > 18 {
		return 0, false
	}
	n, e := strconv.ParseUint(v, 10, 64)
	return n, e == nil && strconv.FormatUint(n, 10) == v
}
func publicFor(wallet string, key []byte) (*ecdsa.PublicKey, bool) {
	if !address(wallet) || len(key) != 65 || key[0] != 4 {
		return nil, false
	}
	p, e := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key)
	h := sha256.Sum256(key)
	return p, e == nil && wallet == "p5"+base64.RawURLEncoding.EncodeToString(h[:])
}
func verifySig(wallet string, key []byte, sig string, message []byte) bool {
	p, ok := publicFor(wallet, key)
	raw, e := hex.DecodeString(sig)
	if !ok || e != nil || len(raw) != 64 {
		return false
	}
	h := sha256.Sum256(message)
	return ecdsa.Verify(p, h[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:]))
}
func challengeMessage(network, wallet, nonce string, expiry int64) []byte {
	return enc([]any{"MSL-PAY-API/1/auth", network, wallet, nonce, expiry})
}

// This is a bounded copy of the chain's plain P-256 Transfer wire structure.
// Keep JSON member order and tags identical to main.go Transfer/Window39.
// Hybrid, P2P, VM, governance, enrollment and co-sign packets are not supported
// by this first API; the legacy checked wallet routes remain available.
type window struct {
	Chain       uint64
	From, Until int64
	MaxFee      string
}
type transfer struct {
	Ed, PQ, Proof []byte  `json:",omitempty"`
	From          string  `json:"from"`
	To            string  `json:"to"`
	Value         string  `json:"value"`
	Fee           string  `json:"fee"`
	Nonce         *uint64 `json:"nonce"`
	Signature     string  `json:"signature"`
	Window        *window `json:"window,omitempty"`
}
type packet struct{ Transfer transfer }

func (t transfer) message(network string) []byte {
	if t.Window != nil {
		w := t.Window
		return enc([]any{"MSL39", w.Chain, network, t.From, t.To, t.Value, *t.Nonce, t.Fee, w.From, w.Until, w.MaxFee})
	}
	return enc([]any{network, t.From, t.To, t.Value, *t.Nonce, t.Fee})
}

type proofState struct {
	Epoch                   int
	Net, Root, Balance, Fee string
	Height                  int64
	Nonce                   uint64
	Adaptive                bool
	Person                  json.RawMessage
	History                 []light6.Payment
}

func validTransfer(t transfer, s proofState, network, wallet, to, value string) bool {
	v, vok := amount(t.Value)
	f, fok := amount(t.Fee)
	b, bok := amount(s.Balance)
	if t.From != wallet || t.To != to || t.Value != value || !address(t.To) || t.From == t.To || s.Net != network || t.Nonce == nil || *t.Nonce != s.Nonce || !vok || !fok || !bok || v == 0 || v >= 2500000000 || f < 100 || f > 1000000 || t.Fee != s.Fee || v > b || f > b-v || len(t.PQ) > 0 || len(t.Proof) > 0 {
		return false
	}
	if t.Window != nil {
		w := t.Window
		cap, ok := amount(w.MaxFee)
		if !s.Adaptive || !ok || w.Chain != numericID || w.From > s.Height+1 || w.Until < s.Height+1 || w.From < 1 || w.Until-w.From >= 100 || cap < f || cap > 1000000 {
			return false
		}
	} else if s.Adaptive {
		return false
	}
	return verifySig(t.From, t.Ed, t.Signature, t.message(network))
}

// API invoices must be bound to a signed chain-enforced deadline. The
// legacy plain transfer format cannot guarantee this, so fail closed.
func invoiceDeadlineOK(t transfer, s proofState, start, end int64) bool {
	w := t.Window
	return s.Adaptive && w != nil && start > 0 && end > start && s.Height >= start && s.Height < end &&
		w.From > start && w.From <= s.Height+1 && w.Until >= s.Height+1 && w.Until <= end &&
		w.Until-w.From >= 0 && w.Until-w.From < 100
}

type chain interface {
	Proof(context.Context, string, int64) (proofState, error)
	Resolve(context.Context, string) (string, error)
	Submit(context.Context, packet) (int, error)
}
type pinnedChain struct {
	network, pin, proof, submit, identity string
	client                                *http.Client
}

func localOrigin(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.Scheme != "http" || raw != u.Scheme+"://"+u.Host || u.Port() == "" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}
func gotChain(network, pin, proof, submit, identity string) (*pinnedChain, error) {
	if !digest.MatchString(network) || network == mainNetwork || !digest.MatchString(pin) || !localOrigin(proof) || !localOrigin(submit) || !localOrigin(identity) {
		return nil, errors.New("separate pinned testnet loopback origins required")
	}
	return &pinnedChain{network, pin, proof, submit, identity, &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}
func (c *pinnedChain) get(ctx context.Context, uri string, out any, max int64) error {
	req, e := http.NewRequestWithContext(ctx, "GET", uri, nil)
	if e != nil {
		return unavailable
	}
	r, e := c.client.Do(req)
	if e != nil {
		return unavailable
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return unavailable
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, max+1))
	if e != nil || int64(len(b)) > max || json.Unmarshal(b, out) != nil {
		return unavailable
	}
	return nil
}
func (c *pinnedChain) Proof(ctx context.Context, wallet string, floor int64) (proofState, error) {
	var p light6.Proof
	var out proofState
	if !address(wallet) || c.get(ctx, c.proof+"/v6/proof?id="+url.QueryEscape(wallet), &p, 4<<20) != nil {
		return out, unavailable
	}
	b, e := p.Verify(c.network, c.pin, wallet, max(1, floor), time.Now())
	if e != nil || json.Unmarshal(b, &out) != nil || out.Net != c.network || !digest.MatchString(out.Root) {
		return proofState{}, unavailable
	}
	return out, nil
}
func (c *pinnedChain) Resolve(ctx context.Context, id string) (string, error) {
	if !namePattern.MatchString(id) {
		return "", errors.New("invalid MSL ID")
	}
	var r struct{ Address, Network string }
	if e := c.get(ctx, c.identity+"/v22/resolve?id="+url.QueryEscape(id), &r, 4096); e != nil || r.Network != c.network || !address(r.Address) {
		return "", unavailable
	}
	s, e := c.Proof(ctx, r.Address, 1)
	var person struct{ Name, Number string }
	if e != nil || json.Unmarshal(s.Person, &person) != nil || (person.Name != id && person.Number != id) {
		return "", unavailable
	}
	return r.Address, nil
}
func (c *pinnedChain) Submit(ctx context.Context, p packet) (int, error) {
	req, e := http.NewRequestWithContext(ctx, "POST", c.submit+"/v5/submit", bytes.NewReader(enc(p)))
	if e != nil {
		return 0, e
	}
	req.Header.Set("Content-Type", "application/json")
	r, e := c.client.Do(req)
	if e != nil {
		return 0, e
	}
	defer r.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
	return r.StatusCode, nil
}
func readJSON(r *http.Request, v any) error {
	if r.Header.Get("Content-Type") != "application/json" {
		return fmt.Errorf("content type must be application/json")
	}
	d := json.NewDecoder(io.LimitReader(r.Body, 65537))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return fmt.Errorf("invalid JSON")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("invalid JSON")
	}
	return nil
}
