package main

import (
	"bytes"
	"crypto/ed25519"
	"github.com/google/go-tpm-tools/simulator"
	t "github.com/google/go-tpm/legacy/tpm2"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestHardwareGate(tst *testing.T) {
	dev, e := simulator.Get()
	if e != nil {
		tst.Fatal(e)
	}
	defer dev.Close()
	b, _, e := makeQuote(dev, random(32))
	if e != nil {
		tst.Fatal(e)
	}
	g := hardwareGate{dir: tst.TempDir(), policy: TrustPolicy{Baseline: b}, pending: map[string]ticket{}}
	req := SigningRequest{Phase: "prepare"}
	quote := func() QuoteProof {
		n := g.issue(hash(req))
		_, q, e := makeQuote(dev, n)
		if e != nil {
			tst.Fatal(e)
		}
		return q
	}
	q := quote()
	if !g.check(req, q) || g.check(req, q) {
		tst.Fatal("fresh/replay")
	}
	q = quote()
	if g.check(SigningRequest{}, q) {
		tst.Fatal("request substitution")
	}
	q = quote()
	g.pending[string(q.Nonce)] = ticket{time.Now().Add(-time.Second), hash(req)}
	if g.check(req, q) {
		tst.Fatal("expiry")
	}
	if e = t.PCRExtend(dev, 7, t.AlgSHA256, random(32), ""); e != nil {
		tst.Fatal(e)
	}
	if g.check(req, quote()) || !paused(g.dir) || g.issue(hash(req)) != nil {
		tst.Fatal("quarantine")
	}
}
func TestTwoAdmins(t *testing.T) {
	var p TrustPolicy
	var s [][]byte
	m := random(32)
	for range 3 {
		k, priv, _ := ed25519.GenerateKey(nil)
		p.Admins = append(p.Admins, k)
		s = append(s, ed25519.Sign(priv, m))
	}
	if approved(p, m, [][]byte{s[0], s[0]}) || approved(p, random(32), s) || !approved(p, m, s[:2]) {
		t.Fatal("admin quorum")
	}
}

func TestProtectedSignerHTTP(tst *testing.T) {
	dev, e := simulator.Get()
	if e != nil {
		tst.Fatal(e)
	}
	defer dev.Close()
	b, _, e := makeQuote(dev, random(32))
	if e != nil {
		tst.Fatal(e)
	}
	g := Genesis{Protocol: protocol}
	var keys []VotingKey
	for range 6 {
		g.Transport = append(g.Transport, random(32))
		keys = append(keys, addKey(&g, false))
	}
	dir := tst.TempDir()
	must(persist(filepath.Join(dir, "sign.state"), SignState{}))
	gate := &hardwareGate{dir: dir, policy: TrustPolicy{Baseline: b}, pending: map[string]ticket{}}
	s := &Signer{dir: dir, key: keys[1], g: g, gate: gate}
	v := View{hash(g), hash(g), 1, 0}
	req := SigningRequest{View: v, Phase: "prepare", Header: Header{Network: v.Network, Parent: v.Parent, Height: 1, Root: hash("a"), Transactions: hash("b")}, Reports: map[int]Report{}}
	for i := range 4 {
		req.Reports[i] = Report{nil, keys[i].sign(reportMsg(v, nil))}
	}
	call := func(proof string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/sign", bytes.NewReader(enc(req)))
		r.Header.Set("X-MSL-Quote", proof)
		res := httptest.NewRecorder()
		s.ServeHTTP(res, r)
		return res
	}
	if call("").Code != 403 {
		tst.Fatal("missing quote")
	}
	res := httptest.NewRecorder()
	s.ServeHTTP(res, httptest.NewRequest("GET", "/challenge?request="+hash(req), nil))
	_, proof, e := makeQuote(dev, res.Body.Bytes())
	if e != nil {
		tst.Fatal(e)
	}
	header := b64(enc(proof))
	sig := call(header)
	if sig.Code != 200 || !validSig(g, 1, req.message(), sig.Body.Bytes()) || call(header).Code != 403 {
		tst.Fatal("quote gate")
	}
}
