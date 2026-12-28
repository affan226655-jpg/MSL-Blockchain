package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type VotingKey struct {
	Ed            ed25519.PrivateKey
	Seed, TokenID []byte
	device        *token
}
type SignerFiles struct {
	ID  Identity
	Key VotingKey
}

func addKey(g *Genesis, hsm bool) VotingKey {
	s := scheme("q1")
	k := VotingKey{Seed: random(s.SeedSize())}
	pub, _ := s.DeriveKey(k.Seed)
	pq, e := pub.MarshalBinary()
	must(e)
	var ed []byte
	if hsm {
		t, e := openToken()
		must(e)
		defer t.close()
		k.TokenID = random(16)
		ed, e = t.create(k.TokenID)
		must(e)
		if !t.check(ed) {
			panic("HSM verification failed")
		}
	} else {
		k.Ed = ed25519.NewKeyFromSeed(random(32))
		ed = k.Ed[32:]
	}
	g.Keys = append(g.Keys, ed)
	g.PQ = append(g.PQ, pq)
	return k
}
func (k VotingKey) sign(m []byte) []byte {
	var sig []byte
	if len(k.TokenID) > 0 {
		if k.device == nil {
			return nil
		}
		var e error
		sig, e = k.device.sign(m)
		if e != nil {
			return nil
		}
	} else {
		if len(k.Ed) != 64 {
			return nil
		}
		sig = ed25519.Sign(k.Ed, m)
	}
	s := scheme("q1")
	if len(k.Seed) != s.SeedSize() {
		return nil
	}
	_, priv := s.DeriveKey(k.Seed)
	return append(sig, s.Sign(priv, m, nil)...)
}
func validSig(g Genesis, id int, m, sig []byte) bool {
	s := scheme("q1")
	if id < 0 || id >= 6 || id >= len(g.Keys) || id >= len(g.PQ) || len(g.Keys[id]) != 32 || len(sig) != 64+s.SignatureSize() || !ed25519.Verify(g.Keys[id], m, sig[:64]) {
		return false
	}
	pk, e := s.UnmarshalBinaryPublicKey(g.PQ[id])
	return e == nil && s.Verify(pk, m, sig[64:], nil)
}
func uniqueRoster(g Genesis) bool {
	seen := map[string]bool{}
	for _, keys := range [][][]byte{g.Keys, g.PQ, g.Transport} {
		if len(keys) != 6 {
			return false
		}
		for _, k := range keys {
			if seen[string(k)] {
				return false
			}
			seen[string(k)] = true
		}
	}
	for i := range 6 {
		if len(g.Keys[i]) != 32 || len(g.Transport[i]) != 32 || len(g.PQ[i]) != scheme("q1").PublicKeySize() {
			return false
		}
	}
	return true
}
func signerName(i int) string { return fmt.Sprintf("msl-signer-%d", i) }
func provision(dir string, g *Genesis, i int, ca *x509.Certificate, caKey ed25519.PrivateKey, tmpl x509.Certificate) {
	addr := os.Getenv("MSL_REMOTE_" + strconv.Itoa(i))
	useToken := os.Getenv("MSL_HSM_INDEX") == strconv.Itoa(i)
	if useToken && addr == "" {
		panic("HSM requires dedicated signer address")
	}
	g.Remote = append(g.Remote, addr)
	if addr != "" {
		if _, _, e := net.SplitHostPort(addr); e != nil {
			panic("expected signer host:port")
		}
	}
	k := addKey(g, useToken)
	if addr == "" {
		must(persist(filepath.Join(dir, name(i), "vote.key"), k))
		return
	}
	d := filepath.Join(dir, signerName(i))
	must(os.Mkdir(d, 0700))
	pub, priv, e := ed25519.GenerateKey(nil)
	must(e)
	tmpl.SerialNumber.SetInt64(int64(i + 100))
	tmpl.DNSNames = []string{signerName(i)}
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	cert, e := x509.CreateCertificate(rand.Reader, &tmpl, ca, pub, caKey)
	must(e)
	must(persist(filepath.Join(d, "sign.state"), SignState{}))
	must(persist(filepath.Join(d, "signer.key"), SignerFiles{Identity{i, priv, cert}, k}))
}
func (n *Node) configureSigner(config *tls.Config) {
	if n.G.Remote[n.id] == "" {
		if os.Getenv("MSL_TPM") == "1" {
			panic("TPM requires remote signer")
		}
		must(read(filepath.Join(n.dir, "vote.key"), &n.key))
		m := random(32)
		if !validSig(n.G, n.id, m, n.key.sign(m)) {
			panic("incorrect validator key")
		}
		return
	}
	c := config.Clone()
	c.ServerName = signerName(n.id)
	n.remote = &http.Client{Transport: &http.Transport{TLSClientConfig: c}, Timeout: 900 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("signer redirect denied") }}
}
