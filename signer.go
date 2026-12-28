package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

type SigningRequest struct {
	History  []Change
	View     View
	Phase    string
	Header   Header
	Prepared map[int][]byte
	Reports  map[int]Report
	Lock     *Lock
}

func (r SigningRequest) message() []byte {
	if r.Phase == "promise" {
		return reportMsg(r.View, r.Lock)
	}
	return msg(r.Phase, r.Header, r.View.Round)
}
func (n *Node) sign(q RequestRound, l *Lock) []byte {
	if paused(n.dir) {
		return nil
	}
	r := SigningRequest{n.S.Changes, q.View, q.Phase, q.Block.Header, q.Block.Prepared, q.Reports, l}
	m := r.message()
	if n.remote == nil {
		return n.key.sign(m)
	}
	url := "https://" + n.active().Remote[n.id]
	out, e := http.NewRequest("POST", url+"/sign", bytes.NewReader(enc(r)))
	if e != nil {
		return nil
	}
	out.Header.Set("Content-Type", "application/json")
	if os.Getenv("MSL_TPM") == "1" && n.attest(url, r, out) != nil {
		return nil
	}
	res, e := n.remote.Do(out)
	if e != nil {
		return nil
	}
	defer res.Body.Close()
	sig, e := io.ReadAll(io.LimitReader(res.Body, 8192))
	if e != nil || res.StatusCode != 200 || !validSig(n.active(), n.id, m, sig) {
		return nil
	}
	return sig
}

type SignState struct {
	View   View
	Choice *Header
	Lock   *Lock
}
type Signer struct {
	gate *hardwareGate
	app  *Candidate
	mu   sync.Mutex
	dir  string
	key  VotingKey
	g    Genesis
}

func (s *Signer) authorize(r SigningRequest) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := r.View
	if paused(s.dir) || !v.valid() || v.Network != hash(s.g) {
		return nil
	}
	active, _, e := roster(s.g, r.History, v.Height)
	if e != nil {
		return nil
	}
	if s.app != nil && !bytes.Equal(active.Keys[s.app.Seat], s.app.Ed) {
		return nil
	}
	file := filepath.Join(s.dir, "sign.state")
	var j SignState
	if read(file, &j) != nil {
		return nil
	}
	if v.Height < j.View.Height {
		return nil
	}
	if v.Height > j.View.Height {
		j = SignState{View: v}
	}
	if v.Parent != j.View.Parent || v.Round < j.View.Round {
		return nil
	}
	if v.Round > j.View.Round {
		j.Choice = nil
		j.View = v
	}
	h := r.Header
	if r.Phase != "promise" && (!v.matches(h) || j.Choice != nil && *j.Choice != h) {
		return nil
	}
	switch r.Phase {
	case "promise":
		if j.Lock != nil && (r.Lock == nil || r.Lock.Round < j.Lock.Round || r.Lock.Round == j.Lock.Round && r.Lock.Header != j.Lock.Header) {
			return nil
		}
		if l := r.Lock; l != nil {
			if !v.matches(l.Header) || l.Round >= v.Round || !cert(active, l.Header, l.Round, l.Prepared, "prepare") {
				return nil
			}
			j.Lock = l
		}
	case "prepare":
		best, ok := highest(active, v, r.Reports)
		if !ok || best != nil && best.Header != h {
			return nil
		}
		j.Choice = &h
	case "commit":
		if !cert(active, h, v.Round, r.Prepared, "prepare") {
			return nil
		}
		j.Choice = &h
		j.Lock = &Lock{h, v.Round, r.Prepared}
	default:
		return nil
	}
	if replaceSync(file, j) != nil || paused(s.dir) {
		return nil
	}
	return s.key.sign(r.message())
}
func (s *Signer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.gate != nil && r.URL.Path == "/challenge" && r.Method == "GET" {
		nonce := s.gate.issue(r.URL.Query().Get("request"))
		if nonce == nil {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Write(nonce)
		return
	}
	if r.URL.Path != "/sign" || r.Method != "POST" {
		w.WriteHeader(404)
		return
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2*maxBytes))
	var req SigningRequest
	if e != nil || json.Unmarshal(b, &req) != nil {
		w.WriteHeader(400)
		return
	}
	if s.gate != nil && !s.gate.allow(r, req) {
		w.WriteHeader(403)
		return
	}
	sig := s.authorize(req)
	if sig == nil {
		w.WriteHeader(409)
		return
	}
	w.Write(sig)
}
func serveSigner(dir string) {
	var f SignerFiles
	var g Genesis
	must(read(filepath.Join(dir, "signer.key"), &f))
	must(read(filepath.Join(dir, "network.json"), &g))
	i := f.ID.Index
	active := g
	var candidate *Candidate
	var c Candidate
	if e := read(filepath.Join(dir, "application.json"), &c); e == nil {
		if c.Seat != i || c.check(g, hash(g), c.Previous) != nil {
			panic("invalid application")
		}
		candidate = &c
		active = c.apply(g)
	} else if !os.IsNotExist(e) {
		must(e)
	}
	if !uniqueRoster(g) || g.Protocol != protocol || len(g.Remote) != 6 || i < 0 || i >= 6 || active.Remote[i] == "" {
		panic("invalid signer config")
	}
	fd, e := syscall.Open(dir, syscall.O_RDONLY, 0)
	must(e)
	must(syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB))
	if len(f.Key.TokenID) > 0 {
		tok, e := openToken()
		must(e)
		defer tok.close()
		must(tok.selectID(f.Key.TokenID))
		f.Key.device = tok
	}
	data := random(32)
	if !validSig(active, i, data, f.Key.sign(data)) {
		must(errors.New("wrong signing key"))
	}
	ca, e := x509.ParseCertificate(g.CA)
	must(e)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	config := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{{Certificate: [][]byte{f.ID.Cert}, PrivateKey: f.ID.Key}}}
	s := &Signer{app: candidate, dir: dir, g: g, key: f.Key}
	if protected(dir) || os.Args[1] == "trusted-signer" {
		p := loadPolicy(dir)
		if p.RequireToken && f.Key.device == nil {
			panic("PKCS11 token required")
		}
		s.gate = &hardwareGate{dir: dir, policy: p, pending: map[string]ticket{}}
	}
	var guard Guard
	files := []string{filepath.Join(dir, "network.json"), filepath.Join(dir, "signer.key")}
	if s.gate != nil {
		files = append(files, trustFile(dir))
	}
	guard.watch(dir, files...)
	srv := server(active.Remote[i], guard.wrap(s, [][]byte{g.Transport[i]}))
	srv.TLSConfig = config
	must(listen(srv))
}
