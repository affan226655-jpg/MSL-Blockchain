package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Registered candidates run their own signing service. A change replaces
// voting authority, not the host's network identity or beacon share.
const governanceAddress = "MSL3/registry"
const maxChanges = 12

type Candidate struct {
	Ownership                   []byte
	Network, Previous, Endpoint string
	Seat                        int
	Ed, PQ, Certificate, Proof  []byte
}
type Motion struct {
	Candidate Candidate
	Approvals map[int][]byte
}
type Change struct {
	Candidate       Candidate
	Header          Header
	Round           int
	Prepared, Votes map[int][]byte
}
type Ballot struct {
	Voter     int
	Motion    string
	Signature []byte
}

func (c Candidate) claim() []byte    { c.Proof = nil; return enc([]any{protocol, "apply", c}) }
func (c Candidate) proposal() []byte { return enc([]any{protocol, "approve", hash(c)}) }
func (c Candidate) check(g Genesis, network, previous string) error {
	bad := errors.New("invalid application")
	if c.Network != network || c.Previous != previous || c.Seat < 0 || c.Seat >= 6 || len(c.Ed) != 32 || len(c.PQ) != scheme("q1").PublicKeySize() {
		return bad
	}
	host, p, e := net.SplitHostPort(c.Endpoint)
	port, err := strconv.Atoi(p)
	ip, parse := netip.ParseAddr(host)
	if e != nil || err != nil || port < 1024 || port > 65535 || parse != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return bad
	}
	cert, e := x509.ParseCertificate(c.Certificate)
	if e != nil || cert.VerifyHostname(signerName(c.Seat)) != nil {
		return bad
	}
	pk, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !c.verifyTLS(pk) || bytes.Equal(pk, c.Ed) {
		return bad
	}
	for i := range 6 {
		if bytes.Equal(g.Keys[i], c.Ed) || bytes.Equal(g.PQ[i], c.PQ) || bytes.Equal(g.Transport[i], c.Ed) || bytes.Equal(g.Transport[i], pk) || bytes.Equal(g.Keys[i], pk) {
			return bad
		}
	}
	if !validSig(Genesis{Keys: [][]byte{c.Ed}, PQ: [][]byte{c.PQ}}, 0, c.claim(), c.Proof) {
		return bad
	}
	return nil
}
func (c Candidate) apply(g Genesis) Genesis {
	g.Keys = append([][]byte{}, g.Keys...)
	g.PQ = append([][]byte{}, g.PQ...)
	g.Remote = append([]string{}, g.Remote...)
	g.Keys[c.Seat] = c.Ed
	g.PQ[c.Seat] = c.PQ
	g.Remote[c.Seat] = c.Endpoint
	return g
}
func roster(g Genesis, history []Change, before int) (Genesis, string, error) {
	bad := errors.New("unverified registry history")
	if len(history) > maxChanges {
		return g, "", bad
	}
	netID := hash(g)
	previous := ""
	last := 0
	for _, entry := range history {
		h, c := entry.Header, entry.Candidate
		if h.Height <= last || h.Height >= before || h.Network != netID || h.Admission != hash(c) || c.check(g, netID, previous) != nil ||
			!cert(g, h, entry.Round, entry.Prepared, "prepare") || !cert(g, h, entry.Round, entry.Votes, "commit") {
			return g, "", bad
		}
		g = c.apply(g)
		previous = h.Admission
		last = h.Height
	}
	return g, previous, nil
}
func (n *Node) active() Genesis {
	if n.S.active != nil {
		return *n.S.active
	}
	return n.G
}
func (m Motion) transfer() Transfer {
	z := uint64(0)
	return Transfer{From: governanceAddress, To: hash(m.Candidate), Value: "0", Fee: "0", Nonce: &z, Proof: enc(m)}
}
func admission(netID string, s State, ts []Transfer) (State, Header, error) {
	bad := errors.New("unapproved or stale admission")
	if s.active == nil || len(ts) != 1 || len(s.Changes) >= maxChanges || len(ts[0].Proof) > 48000 {
		return s, Header{}, bad
	}
	var m Motion
	if json.Unmarshal(ts[0].Proof, &m) != nil || !bytes.Equal(enc(m.transfer()), enc(ts[0])) || len(m.Approvals) < 4 || len(m.Approvals) > 6 {
		return s, Header{}, bad
	}
	c := m.Candidate
	if c.check(*s.active, netID, s.Registry) != nil {
		return s, Header{}, bad
	}
	for i, sig := range m.Approvals {
		if !validSig(*s.active, i, c.proposal(), sig) {
			return s, Header{}, bad
		}
	}
	next := s
	next.Height++
	next.Registry = hash(c)
	h := Header{Network: netID, Parent: s.Tip, Root: root(next), Transactions: hash(ts[0]), Height: next.Height, Admission: next.Registry}
	next.Tip = hash(h)
	return next, h, nil
}
func (n *Node) activate(s *State, b Block) {
	if b.Header.Admission == "" {
		return
	}
	var m Motion
	must(json.Unmarshal(b.Txs[0].Proof, &m))
	c := m.Candidate
	updated := c.apply(n.active())
	s.active = &updated
	s.Changes = append(append([]Change{}, s.Changes...), Change{c, b.Header, b.Round, b.Prepared, b.Votes})
}
func (s State) candidate(id int) *Candidate {
	for i := len(s.Changes) - 1; i >= 0; i-- {
		if s.Changes[i].Candidate.Seat == id {
			return &s.Changes[i].Candidate
		}
	}
	return nil
}
func (n *Node) refreshSigner() {
	if n.transport == nil {
		return
	}
	c := n.S.candidate(n.id)
	if c == nil {
		return
	}
	config := n.transport.Clone()
	config.ServerName = signerName(n.id)
	cert, e := x509.ParseCertificate(c.Certificate)
	must(e)
	config.RootCAs = x509.NewCertPool()
	config.RootCAs.AddCert(cert)
	config.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || !bytes.Equal(cs.PeerCertificates[0].Raw, c.Certificate) {
			return fmt.Errorf("unregistered signer")
		}
		return nil
	}
	if n.remote != nil {
		n.remote.CloseIdleConnections()
	}
	n.remote = &http.Client{Transport: &http.Transport{TLSClientConfig: config}, Timeout: 900 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func (n *Node) historyAt(height int) []Change {
	h := n.S.Changes
	for len(h) > 0 && h[len(h)-1].Header.Height >= height {
		h = h[:len(h)-1]
	}
	return h
}
func (n *Node) persistBallot(id int, c Candidate, k VotingKey, dir string) (Ballot, error) {
	if e := c.check(n.active(), n.net, n.S.Registry); e != nil {
		return Ballot{}, e
	}
	b := Ballot{id, hash(c), k.sign(c.proposal())}
	if !validSig(n.active(), id, c.proposal(), b.Signature) {
		return Ballot{}, errors.New("not active voter")
	}
	f := filepath.Join(dir, "approval-"+hash([]string{n.net, n.S.Registry})+".json")
	if e := persist(f, b); e != nil {
		var old Ballot
		if !os.IsExist(e) || read(f, &old) != nil || old.Motion != b.Motion || old.Voter != id {
			return Ballot{}, errors.New("conflicting approval or disk error")
		}
	}
	return b, nil
}
