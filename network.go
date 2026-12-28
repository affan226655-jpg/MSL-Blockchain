package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"
	"time"
)

func must(e error) {
	if e != nil {
		log.Fatal(e)
	}
}

type Identity struct {
	Index int
	Key   ed25519.PrivateKey
	Cert  []byte
}

func name(i int) string { return fmt.Sprintf("node-%d", i) }
func setup(dir, password string, base int) {
	if len(password) < 12 || base < 1024 || base > 64000 {
		log.Fatal("Passphrase must be at least 12 bytes. Port must be 1024–64000.")
	}
	if index := os.Getenv("MSL_HSM_INDEX"); index != "" {
		if len(index) != 1 || index[0] < '0' || index[0] > '5' || os.Getenv("MSL_REMOTE_"+index) == "" {
			log.Fatal("HSM index requires a matching remote endpoint for node 0 to 5")
		}
	}
	must(os.Mkdir(dir, 0700))
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "MSL private lab"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	must(e)
	g := Genesis{Protocol: protocol, CA: der}
	for i := 0; i < 6; i++ {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), DNSNames: []string{name(i)}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		cert, e := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, key)
		must(e)
		g.Transport = append(g.Transport, pub)
		g.Peers = append(g.Peers, fmt.Sprintf("127.0.0.1:%d", base+i))
		d := filepath.Join(dir, name(i))
		must(os.Mkdir(d, 0700))
		must(persist(filepath.Join(d, "identity"), Identity{i, priv, cert}))
		provision(dir, &g, i, ca, key, *tmpl)
	}
	for _, kind := range []string{"classic", "q1", "q2", "classic", "classic", "classic"} {
		w := newWallet(kind)
		v, e := seal(w, password)
		must(e)
		must(persist(filepath.Join(dir, w.ID+".wallet"), v))
		g.Wallets = append(g.Wallets, w.ID)
	}
	drawFiles(dir, &g)
	must(persist(filepath.Join(dir, "network.json"), g))
	for i, a := range g.Remote {
		if a != "" {
			must(persist(filepath.Join(dir, signerName(i), "network.json"), g))
		}
	}
	fmt.Println("MSL testnet", hash(g))
}
func server(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
}
func start(dir string, index int) *Node {
	n := &Node{dir: filepath.Join(dir, name(index)), id: index}
	var id Identity
	must(read(filepath.Join(n.dir, "identity"), &id))
	must(read(filepath.Join(dir, "network.json"), &n.G))
	if n.G.Protocol != protocol || index < 0 || index >= 6 || id.Index != index || !uniqueRoster(n.G) || len(n.G.Remote) != 6 || len(n.G.Peers) != 6 || len(id.Key) != 64 || !bytes.Equal(id.Key[32:], n.G.Transport[index]) {
		log.Fatal("identity mismatch")
	}
	fd, e := syscall.Open(n.dir, syscall.O_RDONLY, 0)
	must(e)
	must(syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB))

	must(n.recover())
	n.guard.watch(n.dir, filepath.Join(n.dir, "identity"), filepath.Join(dir, "network.json"), filepath.Join(n.dir, "beacon.key"))
	ca, e := x509.ParseCertificate(n.G.CA)
	must(e)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	config := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, Certificates: []tls.Certificate{{Certificate: [][]byte{id.Cert}, PrivateKey: id.Key}}, ClientCAs: pool, RootCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	must(read(filepath.Join(n.dir, "beacon.key"), &n.drawKey))
	n.transport = config
	if n.S.candidate(n.id) != nil {
		n.refreshSigner()
	} else {
		n.configureSigner(config)
	}
	n.loadMesh(id, config)
	for i := range n.G.Peers {
		c := config.Clone()
		c.ServerName = name(i)
		transport := &http.Transport{TLSClientConfig: c, MaxConnsPerHost: 12, IdleConnTimeout: 12 * time.Second}
		wait := 600 * time.Millisecond
		if n.mesh != nil {
			transport.DialContext = n.mesh.dial(i)
			transport.ForceAttemptHTTP2 = true
			transport.MaxConnsPerHost = 2
			wait = 2200 * time.Millisecond
		}
		n.clients = append(n.clients, &http.Client{Transport: transport, Timeout: wait, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
	}
	srv := server(n.G.Peers[index], n.guard.wrap(http.HandlerFunc(n.peer), n.G.Transport))
	srv.TLSConfig = config.Clone()
	if n.mesh == nil {
		go func() { must(listen(srv)) }()
	} else {
		n.mesh.start(srv)
		go n.syncPeers()
	}
	go n.tick()
	return n
}
func (n *Node) call(i int, route string, input, output any) bool {
	if n.blocked(i) {
		return false
	}
	r, e := n.clients[i].Post("https://"+n.G.Peers[i]+route, "application/json", bytes.NewReader(enc(input)))
	if e != nil {
		return false
	}
	defer r.Body.Close()
	limit := int64(maxBytes)
	if route == "/checkpoint" {
		limit = snapshotLimit
	}
	ok := r.StatusCode == 200 && json.NewDecoder(io.LimitReader(r.Body, limit)).Decode(output) == nil
	if ok {
		n.lastReply[i].Store(time.Now().UnixMilli())
	}
	return ok
}
func (n *Node) admit(t Transfer) error {
	if paused(n.dir) {
		return errors.New("safe mode")
	}
	if len(n.pool) >= 128 || len(enc(t)) > 70000 || t.From != governanceAddress && len(enc(t)) > 14000 {
		return errors.New("queue or transfer too large")
	}
	if _, _, e := execute(n.net, n.S, []Transfer{t}); e != nil {
		return e
	}
	for _, other := range n.pool {
		if other.From == t.From {
			return errors.New("pending sender")
		}
	}
	if t.From != governanceAddress {
		n.guard.transfer(t)
	}
	n.pool = append(n.pool, t)
	return nil
}
func (n *Node) peer(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	for i := range 6 {
		if n.blocked(i) && r.URL.Path != "/sync" && r.URL.Path != "/next" && r.URL.Path != "/checkpoint" && r.TLS.PeerCertificates[0].VerifyHostname(name(i)) == nil {
			w.WriteHeader(403)
			return
		}
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if e != nil {
		w.WriteHeader(413)
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	var out any
	switch r.URL.Path {
	case "/peers":
		var contacts []Announcement
		if n.mesh != nil && json.Unmarshal(data, &contacts) == nil && len(contacts) <= 6 {
			for _, a := range contacts {
				n.mesh.learn(a)
			}
			out = n.mesh.announcements()
		}
	case "/checkpoint":
		var h int
		if json.Unmarshal(data, &h) == nil && n.snap != nil && h == n.snap.State.Height {
			out = n.snap
		}
	case "/sync":
		var v View
		if json.Unmarshal(data, &v) == nil && v.valid() && v.Network == n.net {
			out = n.rangeAfter(v)
		}
	case "/next":
		var h int
		if json.Unmarshal(data, &h) == nil && h > 0 && h <= n.S.Height {
			var b Block
			if read(path(n.dir, h), &b) == nil {
				out = b
			}
		}
	case "/round":
		var req RequestRound
		if json.Unmarshal(data, &req) == nil && req.View.valid() && r.TLS.PeerCertificates[0].VerifyHostname(name(req.View.leader())) == nil {
			out = n.answer(req)
		}
	case "/observe":
		var vote Signed
		if json.Unmarshal(data, &vote) == nil {
			out = n.observe(vote)
		}
	case "/tx":
		var t Transfer
		if json.Unmarshal(data, &t) == nil && n.admit(t) == nil {
			out = true
		}
	}
	if out == nil {
		if r.URL.Path == "/next" || r.URL.Path == "/round" || r.URL.Path == "/tx" {
			w.WriteHeader(409)
		} else {
			w.WriteHeader(400)
		}
		return
	}
	w.Write(enc(out))
}
func (n *Node) submit(t Transfer) error {
	n.mu.Lock()
	e := n.admit(t)
	n.mu.Unlock()
	if e != nil {
		return e
	}
	for i := range n.clients {
		if i != n.id {
			go n.call(i, "/tx", t, new(bool))
		}
	}
	return nil
}
func (n *Node) batch() []Transfer {
	for _, t := range n.pool {
		if t.From == governanceAddress {
			return []Transfer{t}
		}
	}
	sort.SliceStable(n.pool, func(i, j int) bool {
		x, _ := strconv.Atoi(n.pool[i].Fee)
		y, _ := strconv.Atoi(n.pool[j].Fee)
		return x > y
	})
	var ts []Transfer
	used := map[string]bool{}
	for _, t := range n.pool {
		if !used[t.From] && !used[t.To] {
			ts = append(ts, t)
			used[t.From] = true
			used[t.To] = true
		}
		if len(ts) == 32 {
			break
		}
	}
	return ts
}
