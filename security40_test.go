package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEKChain(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	must(e)
	ca, e = x509.ParseCertificate(der)
	must(e)
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, UnknownExtKeyUsage: []asn1.ObjectIdentifier{{2, 23, 133, 8, 1}}}
	pk, _, _ := ed25519.GenerateKey(rand.Reader)
	spki, e := x509.MarshalPKIXPublicKey(pk)
	must(e)
	cert, e := x509.CreateCertificate(rand.Reader, leaf, ca, pk, priv)
	must(e)
	if verifyEK(cert, root, nil, spki) != nil || verifyEK(cert, root, nil, random(32)) == nil || verifyEK(cert, nil, nil, spki) == nil {
		t.Fatal("EK chain")
	}
}
func TestConsolePause(t *testing.T) {
	n := &Node{dir: t.TempDir(), S: State{Tip: hash(1)}}
	addr := "127.0.0.1:22000"
	call := func(method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+addr+"/security", strings.NewReader(body))
		r.Header.Set("Origin", "http://"+addr)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		n.command(w, r, "abc", addr)
		return w
	}
	w := call("GET", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "</html>") {
		t.Fatal(w.Body.String())
	}
	if call("POST", "confirm=PAUSE").Code != 403 || paused(n.dir) || call("POST", "token=abc&confirm=PAUSE").Code != 303 || !paused(n.dir) {
		t.Fatal("unsafe pause")
	}
}
func TestAuditAndRisk(t *testing.T) {
	var g Guard
	dir := t.TempDir()
	must(g.log.open(dir))
	for i := range 2 {
		g.inspect(i, &Window{Invalid: 16, Score: 100})
	}
	for _, sender := range []string{"a", "b", "c", "d"} {
		g.transfer(Transfer{From: sender, To: "x"})
	}
	var log AuditLog
	must(log.open(dir))
	if len(log.events()) != 4 {
		t.Fatal("alerts")
	}
	f := filepath.Join(dir, "audit.ndjson")
	b, e := os.ReadFile(f)
	must(e)
	before, e := fingerprint([]string{f})
	must(e)
	must(os.WriteFile(f, bytes.Replace(b, []byte("Invalid"), []byte("Omitted"), 1), 0600))
	after, e := fingerprint([]string{f})
	must(e)
	if before == after || new(AuditLog).open(dir) == nil {
		t.Fatal("audit tamper undetected")
	}
}
func TestReleaseQuorum(t *testing.T) {
	var g Genesis
	var keys []ed25519.PrivateKey
	for range 6 {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		g.Transport = append(g.Transport, pub)
		keys = append(keys, priv)
		addKey(&g, false)
	}
	d := hash("binary")
	var votes []Endorsement
	for i := range 4 {
		votes = append(votes, Endorsement{i, ed25519.Sign(keys[i], releaseMessage(g, 1, d))})
	}
	if !quorumRelease(g, 1, d, votes) || quorumRelease(g, 2, d, votes) || quorumRelease(g, 1, hash("changed"), votes) {
		t.Fatal("release verification")
	}
	votes[3] = votes[0]
	if quorumRelease(g, 1, d, votes) {
		t.Fatal("duplicate endorsement")
	}
}
func TestApplicantOwnership(t *testing.T) {
	pk, sk, _ := ed25519.GenerateKey(rand.Reader)
	c := Candidate{Seat: 3, Network: hash(1)}
	c.Ownership = c.proveTLS(sk)
	if !c.verifyTLS(pk) {
		t.Fatal("proof")
	}
	c.Seat = 2
	if c.verifyTLS(pk) {
		t.Fatal("proof transferred")
	}
}
