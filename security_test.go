package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestHybridValidator(t *testing.T) {
	g := Genesis{Protocol: protocol}
	var k VotingKey
	for range 6 {
		g.Transport = append(g.Transport, random(32))
		k = addKey(&g, false)
	}
	if !uniqueRoster(g) {
		t.Fatal("good roster denied")
	}
	m := random(32)
	sig := k.sign(m)
	if !validSig(g, 5, m, sig) || validSig(g, 5, m, sig[:64]) {
		t.Fatal("signature downgrade")
	}
	for _, i := range []int{0, 64} {
		sig[i] ^= 1
		if validSig(g, 5, m, sig) {
			t.Fatal("invalid signature accepted")
		}
		sig[i] ^= 1
	}
	g.PQ[1] = g.PQ[0]
	if uniqueRoster(g) {
		t.Fatal("duplicate signing identity")
	}
}
func TestTrafficControls(t *testing.T) {
	var guard Guard
	key := random(32)
	h := guard.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(400) }), [][]byte{key})
	request := func(pub []byte) int {
		r := httptest.NewRequest("POST", "https://example.test/round", nil)
		cert := &x509.Certificate{PublicKey: ed25519.PublicKey(pub)}
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if request(random(32)) != 403 || request(key) != 400 {
		t.Fatal("bad admission")
	}
	for range 40 {
		request(key)
	}
	if request(key) != 429 || guard.alerts == 0 || guard.limited == 0 {
		t.Fatal("guard failed")
	}
}
func TestSignerRestartAndPause(t *testing.T) {
	g := Genesis{Protocol: protocol}
	var keys []VotingKey
	for range 6 {
		g.Transport = append(g.Transport, random(32))
		keys = append(keys, addKey(&g, false))
	}
	dir := t.TempDir()
	if e := persist(filepath.Join(dir, "sign.state"), SignState{}); e != nil {
		t.Fatal(e)
	}
	v := View{hash(g), hash(g), 1, 0}
	req := SigningRequest{View: v, Phase: "prepare", Header: Header{Network: v.Network, Parent: v.Parent, Height: 1, Root: hash("a"), Transactions: hash("b")}, Reports: map[int]Report{}}
	for i := range 4 {
		req.Reports[i] = Report{nil, keys[i].sign(reportMsg(v, nil))}
	}
	fresh := func() *Signer { return &Signer{dir: dir, key: keys[1], g: g} }
	if !validSig(g, 1, req.message(), fresh().authorize(req)) {
		t.Fatal("valid request failed")
	}
	if changeSafe(dir, true) != nil || fresh().authorize(req) != nil {
		t.Fatal("pause")
	}
	if changeSafe(dir, false) != nil || fresh().authorize(req) == nil {
		t.Fatal("resume")
	}
	req.Header.Root = hash("different")
	if fresh().authorize(req) != nil {
		t.Fatal("conflicting signature issued")
	}
}
