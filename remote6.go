package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	cc "github.com/cometbft/cometbft/crypto"
	ed "github.com/cometbft/cometbft/crypto/ed25519"
	cjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/privval"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type HSM6 struct{ ID, Public []byte }
type tokenKey6 struct {
	t *token
	k ed.PubKey
}

func (k tokenKey6) Type() string                  { return "ed25519" }
func (k tokenKey6) Bytes() []byte                 { return nil }
func (k tokenKey6) Sign(m []byte) ([]byte, error) { return k.t.sign(m) }
func (k tokenKey6) PubKey() cc.PubKey             { return k.k }
func (k tokenKey6) Equals(o cc.PrivKey) bool      { return k.k.Equals(o.PubKey()) }

type locked6 struct {
	types.PrivValidator
	dir, chain string
	baseline   *Baseline
}

func (l locked6) ready(chain string) bool {
	if chain != l.chain || paused(l.dir) || paused(filepath.Join(l.dir, "data")) {
		return false
	}
	if l.baseline != nil {
		n := random(32)
		_, proof, e := machineQuote(n)
		if e != nil || !l.baseline.verify(proof, n) {
			must(changeSafe(l.dir, true))
			return false
		}
	}
	return true
}
func (l locked6) SignVote(c string, v *pb.Vote) error {
	if !l.ready(c) {
		return denied
	}
	return l.PrivValidator.SignVote(c, v)
}
func (l locked6) SignProposal(c string, v *pb.Proposal) error {
	if !l.ready(c) {
		return denied
	}
	return l.PrivValidator.SignProposal(c, v)
}
func remoteCLI(dir string) {
	op := os.Args[1]
	file := filepath.Join(dir, "hsm6.json")
	if op == "hsm-init" {
		if _, e := os.Stat(filepath.Join(dir, "public.json")); !os.IsNotExist(e) {
			panic("enroll a fresh node")
		}
		t, e := openToken()
		must(e)
		defer t.close()
		id := random(16)
		pub, e := t.create(id)
		must(e)
		if !t.check(pub) {
			panic("HSM mismatch")
		}
		must(persist(file, HSM6{id, pub}))
		return
	}
	if op == "tunnel6" {
		tunnel6(dir, os.Args[3], os.Args[4])
		return
	}
	f := load5(dir)
	fd, e := os.OpenFile(filepath.Join(dir, "remote.lock"), os.O_CREATE|os.O_RDWR, 0600)
	must(e)
	defer fd.Close()
	must(syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	state := filepath.Join(dir, "data/priv_validator_state.json")
	key := filepath.Join(dir, "config/priv_validator_key.json")
	var device HSM6
	var pv *privval.FilePV
	if e = read(file, &device); e == nil {
		t, e := openToken()
		must(e)
		defer t.close()
		must(t.selectID(device.ID))
		if !t.check(device.Public) {
			panic("HSM mismatch")
		}
		pv = privval.NewFilePV(tokenKey6{t, ed.PubKey(device.Public)}, file, state)
		b, e := os.ReadFile(state)
		must(e)
		must(cjson.Unmarshal(b, &pv.LastSignState))
		key = file
	} else if os.IsNotExist(e) && op == "remote6" {
		pv = privval.LoadFilePV(key, state)
	} else {
		panic("HSM required or unreadable token record")
	}
	pub, e := pv.GetPubKey()
	must(e)
	var registration Founder
	must(read(filepath.Join(dir, "public.json"), &registration))
	if !registration.valid() || !bytes.Equal(registration.Validator, pub.Bytes()) {
		panic("unregistered key")
	}
	var guard Guard
	files := []string{key, filepath.Join(dir, "founding.json"), filepath.Join(dir, "public.json")}
	l := locked6{pv, dir, "msl6-" + f.net()[:32], nil}
	if op == "hardware6" {
		var b Baseline
		path := filepath.Join(dir, "baseline.json")
		must(read(path, &b))
		l.baseline = &b
		files = append(files, path)
	}
	guard.watch(filepath.Join(dir, "data"), files...)
	pinLoopback(os.Args[3])
	ep := privval.NewSignerDialerEndpoint(log.NewNopLogger(), privval.DialTCPFn(os.Args[3], 8*time.Second, ed.GenPrivKey()), privval.SignerDialerEndpointConnRetries(120))
	server := privval.NewSignerServer(ep, l.chain, l)
	must(server.Start())
	defer server.Stop()
	<-server.Quit()
}
func pinLoopback(addr string) {
	h, _, e := net.SplitHostPort(addr)
	if e != nil || !net.ParseIP(h).IsLoopback() {
		panic("use local end of mTLS tunnel")
	}
}
func tls6(dir string, server bool) (*tls.Config, error) {
	ca, e := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if e != nil {
		return nil, e
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(ca) {
		return nil, denied
	}
	c, e := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if e != nil {
		return nil, e
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{c}, RootCAs: p, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, ServerName: "validator.msl"}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = p
		cfg.VerifyConnection = func(s tls.ConnectionState) error { return s.PeerCertificates[0].VerifyHostname("signer.msl") }
	}
	return cfg, nil
}
func tunnel6(dir, listenAddr, target string) {
	server := os.Args[5] == "validator"
	if server {
		pinLoopback(target)
	} else {
		if os.Args[5] != "signer" {
			panic("invalid tunnel role")
		}
		pinLoopback(listenAddr)
	}
	_, e := tls6(dir, server)
	must(e)
	listener, e := net.Listen("tcp", listenAddr)
	must(e)
	sem := make(chan struct{}, 8)
	for {
		a, e := listener.Accept()
		must(e)
		select {
		case sem <- struct{}{}:
		default:
			a.Close()
			continue
		}
		go func(a net.Conn) {
			defer func() { <-sem }()
			defer a.Close()
			cfg, e := tls6(dir, server)
			if e != nil {
				return
			}
			a.SetDeadline(time.Now().Add(8 * time.Second))
			if server {
				s := tls.Server(a, cfg)
				if s.Handshake() != nil {
					return
				}
				a = s
			}
			b, e := net.DialTimeout("tcp", target, 5*time.Second)
			if e != nil {
				return
			}
			defer b.Close()
			b.SetDeadline(time.Now().Add(8 * time.Second))
			if !server {
				c := tls.Client(b, cfg)
				if c.Handshake() != nil {
					return
				}
				b = c
			}
			end := time.Now().Add(6 * time.Hour)
			a.SetDeadline(end)
			b.SetDeadline(end)
			go func() { io.Copy(a, b); a.Close() }()
			io.Copy(b, a)
		}(a)
	}
}
