package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func register(g Genesis, previous string, id int, endpoint, dir string) Candidate {
	if !uniqueRoster(g) || g.Protocol != protocol || id < 0 || id >= 6 {
		panic("invalid genesis or seat")
	}
	var tmp Genesis
	k := addKey(&tmp, false)
	pub, priv, e := ed25519.GenerateKey(nil)
	must(e)
	tmpl := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(random(16)), Subject: pkix.Name{CommonName: signerName(id)}, DNSNames: []string{signerName(id)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	must(e)
	c := Candidate{nil, hash(g), previous, endpoint, id, tmp.Keys[0], tmp.PQ[0], der, nil}
	c.Ownership = c.proveTLS(priv)
	c.Proof = k.sign(c.claim())
	must(c.check(g, hash(g), previous))
	must(os.Mkdir(dir, 0700))
	must(persist(filepath.Join(dir, "network.json"), g))
	must(persist(filepath.Join(dir, "signer.key"), SignerFiles{Identity{id, priv, der}, k}))
	must(persist(filepath.Join(dir, "sign.state"), SignState{}))
	must(persist(filepath.Join(dir, "application.json"), c))
	return c
}
func localEndpoint(g Genesis, i int) string {
	_, p, e := net.SplitHostPort(g.Peers[i])
	must(e)
	port, e := strconv.Atoi(p)
	must(e)
	return fmt.Sprintf("http://127.0.0.1:%d", port+1000)
}
func governCLI(dir string) {
	var g Genesis
	must(read(filepath.Join(dir, "network.json"), &g))
	args := os.Args
	if len(args) < 6 {
		panic("see GOVERNANCE.md for command syntax")
	}
	id, e := strconv.Atoi(args[3])
	must(e)
	if id < 0 || id >= 6 {
		panic("invalid seat")
	}
	if args[1] == "register" {
		previous := ""
		if len(args) > 6 {
			previous = args[6]
		}
		c := register(g, previous, id, args[4], args[5])
		fmt.Println("application digest", hash(c))
		return
	}
	var c Candidate
	must(read(args[4], &c))
	if args[1] == "approve" {
		if len(args) != 7 || args[5] != hash(c) {
			panic("review application and supply its exact digest")
		}
		// Read finalized history from the local node, never accept approvals from HTTP.
		n := Node{G: g, id: id, dir: filepath.Join(dir, name(id))}
		must(n.recover())
		var key VotingKey
		if n.S.candidate(id) != nil || g.Remote[id] != "" {
			if protected(os.Getenv("MSL_VOTER_DIR")) {
				panic("offline voting disabled on protected signer")
			}
			var f SignerFiles
			must(read(filepath.Join(os.Getenv("MSL_VOTER_DIR"), "signer.key"), &f))
			key = f.Key
			if len(key.TokenID) > 0 {
				tok, e := openToken()
				must(e)
				defer tok.close()
				must(tok.selectID(key.TokenID))
				key.device = tok
			}
		} else {
			must(read(filepath.Join(n.dir, "vote.key"), &key))
		}
		b, e := n.persistBallot(id, c, key, n.dir)
		must(e)
		must(persist(args[6], b))
		return
	}
	if len(args) < 9 {
		panic("four distinct ballot files required")
	}
	motion := Motion{Candidate: c, Approvals: map[int][]byte{}}
	for _, f := range args[5:] {
		var b Ballot
		must(read(f, &b))
		if b.Motion != hash(c) || motion.Approvals[b.Voter] != nil {
			panic("duplicate or mismatched ballot")
		}
		motion.Approvals[b.Voter] = b.Signature
	}
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Post(localEndpoint(g, id)+"/submit", "application/json", bytes.NewReader(enc(motion.transfer())))
	must(e)
	defer res.Body.Close()
	if res.StatusCode != 202 {
		panic(res.Status)
	}
	var txid string
	must(json.NewDecoder(io.LimitReader(res.Body, 512)).Decode(&txid))
	fmt.Println("queued", txid)
}
