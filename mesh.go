package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// These addresses are local deployment settings, never part of the genesis hash.
type MeshConfig struct {
	Regions   [6]Region
	Listen    string
	Advertise string
	Seeds     map[int]string
	Allow     []netip.Prefix
	Relay     bool
}
type Announcement struct {
	Network   string
	ID        int
	Address   string
	Until     int64
	Signature []byte
}

func (a Announcement) message() []byte {
	return enc([]any{"MSL/contact/1", a.Network, a.ID, a.Address, a.Until})
}
func (c MeshConfig) allowed(s string) bool {
	ep, e := netip.ParseAddrPort(s)
	if e != nil || ep.Port() < 1024 || ep.Addr().Zone() != "" {
		return false
	}
	ip := ep.Addr().Unmap()
	if ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	for _, sub := range c.Allow {
		if sub.Contains(ip) {
			return true
		}
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}
func (c MeshConfig) validate(self int) error {
	for _, r := range c.Regions {
		if len(r.Label) > 40 || r.Latitude < -90 || r.Latitude > 90 || r.Longitude < -180 || r.Longitude > 180 {
			return errors.New("invalid region")
		}
	}
	if c.Listen == "" && len(c.Seeds) == 0 {
		return errors.New("outbound-only node needs a seed")
	}
	if c.Listen != "" {
		if _, e := netip.ParseAddrPort(c.Listen); e != nil {
			return e
		}
	}
	if c.Advertise != "" && (c.Listen == "" || !c.allowed(c.Advertise)) {
		return errors.New("invalid advertised address or missing Allow prefix")
	}
	for i, s := range c.Seeds {
		host, port, e := net.SplitHostPort(s)
		p, err := strconv.Atoi(port)
		if i < 0 || i >= 6 || i == self || e != nil || host == "" || err != nil || p < 1 || p > 65535 {
			return errors.New("bad bootstrap peer")
		}
	}
	return nil
}

type link struct {
	session  *yamux.Session
	outgoing bool
}
type Mesh struct {
	recoveredSnapshots atomic.Uint64
	mu                 sync.Mutex
	n                  *Node
	cfg                MeshConfig
	key                ed25519.PrivateKey
	tls                *tls.Config
	contacts           [6]Announcement
	links              [6]*link
	ready              chan net.Conn
	dialing            [6]bool
	forwards           chan struct{}
	handshakes         chan struct{}
	relayed            atomic.Uint64
	recovered          atomic.Uint64
	reconnects         atomic.Uint64
	connected          [6]bool
}

func (m *Mesh) status() any {
	m.mu.Lock()
	defer m.mu.Unlock()
	direct := []int{}
	learned := map[int]string{}
	for i, l := range m.links {
		if l != nil && !l.session.IsClosed() {
			direct = append(direct, i)
		}
		a := m.contacts[i]
		if a.Until > time.Now().Unix() {
			learned[i] = a.Address
		}
	}
	return map[string]any{"direct": direct, "signedContacts": learned, "outboundOnly": m.cfg.Listen == "", "relayedStreams": m.relayed.Load(), "reconnections": m.reconnects.Load(), "syncedBlocks": m.recovered.Load(), "fastSyncs": m.recoveredSnapshots.Load()}
}
func (m *Mesh) announcements() []Announcement {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().Unix()
	if m.cfg.Advertise != "" && m.contacts[m.n.id].Until < now+180 {
		a := Announcement{m.n.net, m.n.id, m.cfg.Advertise, now + 300, nil}
		a.Signature = ed25519.Sign(m.key, a.message())
		m.contacts[m.n.id] = a
	}
	var out []Announcement
	for _, a := range m.contacts {
		if a.Until > now {
			out = append(out, a)
		}
	}
	return out
}
func (m *Mesh) learn(a Announcement) bool {
	now := time.Now().Unix()
	if a.ID < 0 || a.ID >= 6 || a.ID == m.n.id || a.Network != m.n.net || a.Until <= now || a.Until > now+330 || !m.cfg.allowed(a.Address) || !ed25519.Verify(m.n.G.Transport[a.ID], a.message(), a.Signature) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.contacts[a.ID].Until >= a.Until {
		return false
	}
	m.contacts[a.ID] = a
	return true
}
func (m *Mesh) peerID(cs tls.ConnectionState) int {
	if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
		return -1
	}
	cert := cs.PeerCertificates[0]
	pub, _ := cert.PublicKey.(ed25519.PublicKey)
	for i, k := range m.n.G.Transport {
		if i != m.n.id && bytes.Equal(pub, k) && cert.VerifyHostname(name(i)) == nil {
			return i
		}
	}
	return -1
}
func (m *Mesh) attach(c *tls.Conn, expected int) bool {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if c.Handshake() != nil {
		c.Close()
		return false
	}
	id := m.peerID(c.ConnectionState())
	out := expected >= 0
	if id < 0 || m.n.blocked(id) || out && id != expected {
		c.Close()
		return false
	}
	c.SetDeadline(time.Time{})
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.AcceptBacklog = 32
	cfg.KeepAliveInterval = 5 * time.Second
	cfg.ConnectionWriteTimeout = 5 * time.Second
	cfg.StreamOpenTimeout = 5 * time.Second
	cfg.StreamCloseTimeout = 5 * time.Second
	var session *yamux.Session
	var e error
	if out {
		session, e = yamux.Client(c, cfg)
	} else {
		session, e = yamux.Server(c, cfg)
	}
	if e != nil {
		c.Close()
		return false
	}
	l := &link{session, out}
	m.mu.Lock()
	old := m.links[id]
	// Both sides keep the connection initiated by the lower ID on simultaneous dial.
	if old != nil && !old.session.IsClosed() && (old.outgoing == out || out != (m.n.id < id)) {
		m.mu.Unlock()
		session.Close()
		return false
	}
	m.links[id] = l
	if m.connected[id] {
		m.reconnects.Add(1)
	}
	m.connected[id] = true
	m.mu.Unlock()
	if old != nil {
		old.session.Close()
	}
	go m.acceptStreams(id, l)
	return true
}
func (m *Mesh) acceptStreams(id int, l *link) {
	defer func() {
		m.mu.Lock()
		if m.links[id] == l {
			m.links[id] = nil
		}
		m.mu.Unlock()
		l.session.Close()
	}()
	slots := make(chan struct{}, 40)
	for {
		c, e := l.session.Accept()
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); m.route(id, c) }()
		default:
			c.Close()
		}
	}
}
func (m *Mesh) direct(id int) *yamux.Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.links[id]; l != nil && !l.session.IsClosed() {
		return l.session
	}
	return nil
}

// One-hop routing only. A relay can reach a registered, already connected
// identity, never a caller-provided host or port. Inner TLS terminates at peers.
func (m *Mesh) route(from int, c net.Conn) {
	var dest [1]byte
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, e := io.ReadFull(c, dest[:]); e != nil {
		c.Close()
		return
	}
	to := int(dest[0])
	if to == m.n.id {
		if _, e := c.Write([]byte{1}); e != nil {
			c.Close()
			return
		}
		c.SetDeadline(time.Time{})
		select {
		case m.ready <- c:
		default:
			c.Close()
		}
		return
	}
	defer c.Close()
	if !m.cfg.Relay || to >= 6 || to == from {
		return
	}
	select {
	case m.forwards <- struct{}{}:
		defer func() { <-m.forwards }()
	default:
		return
	}
	s := m.direct(to)
	if s == nil {
		return
	}
	other, e := stream(s, to)
	if e != nil {
		return
	}
	defer other.Close()
	if _, e = c.Write([]byte{1}); e != nil {
		return
	}
	m.relayed.Add(1)
	deadline := time.Now().Add(2 * time.Minute)
	other.SetDeadline(deadline)
	c.SetDeadline(deadline)
	done := make(chan struct{}, 2)
	copyBounded := func(dst, src net.Conn) { io.Copy(dst, io.LimitReader(src, 64<<20)); done <- struct{}{} }
	go copyBounded(c, other)
	go copyBounded(other, c)
	<-done
}
func stream(s *yamux.Session, id int) (net.Conn, error) {
	c, e := s.Open()
	if e != nil {
		return nil, e
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	var ok [1]byte
	if _, e = c.Write([]byte{byte(id)}); e == nil {
		_, e = io.ReadFull(c, ok[:])
	}
	if e != nil || ok[0] != 1 {
		c.Close()
		return nil, errors.New("route unavailable")
	}
	c.SetDeadline(time.Time{})
	return c, nil
}
func (m *Mesh) dial(id int) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		for _, route := range m.routes(id) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if s := m.direct(route); s != nil {
				if c, e := stream(s, id); e == nil {
					return c, nil
				}
			}
		}
		return nil, errors.New("no authenticated path")
	}
}
func (m *Mesh) connect(i int, addresses []string) {
	defer func() { m.mu.Lock(); m.dialing[i] = false; m.mu.Unlock() }()
	for _, addr := range addresses {
		if m.direct(i) != nil {
			return
		}
		c, e := net.DialTimeout("tcp", addr, 3*time.Second)
		if e != nil {
			continue
		}
		cfg := m.tls.Clone()
		cfg.ServerName = name(i)
		if m.attach(tls.Client(c, cfg), i) {
			return
		}
	}
}
func (m *Mesh) maintain() {
	for tick := 0; ; tick++ {
		m.mu.Lock()
		for i := range 6 {
			if i == m.n.id || m.n.blocked(i) || m.links[i] != nil || m.dialing[i] {
				continue
			}
			var addresses []string
			if s := m.cfg.Seeds[i]; s != "" {
				addresses = append(addresses, s)
			}
			if a := m.contacts[i]; a.Until > time.Now().Unix() {
				addresses = append(addresses, a.Address)
			}
			if len(addresses) > 0 {
				m.dialing[i] = true
				go m.connect(i, addresses)
			}
		}
		m.mu.Unlock()
		if tick%3 == 1 {
			for i := range 6 {
				if m.direct(i) != nil {
					go func() {
						var peers []Announcement
						if m.n.call(i, "/peers", m.announcements(), &peers) && len(peers) <= 6 {
							for _, a := range peers {
								m.learn(a)
							}
						}
					}()
				}
			}
		}
		time.Sleep(time.Second)
	}
}
func (m *Mesh) serveTCP(l net.Listener) {
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		select {
		case m.handshakes <- struct{}{}:
			go func() { defer func() { <-m.handshakes }(); m.attach(tls.Server(c, m.tls), -1) }()
		default:
			c.Close()
		}
	}
}

type streamListener struct{ ready chan net.Conn }

func (l streamListener) Accept() (net.Conn, error) { return <-l.ready, nil }
func (l streamListener) Close() error              { return nil }
func (l streamListener) Addr() net.Addr            { return &net.TCPAddr{} }
func (n *Node) loadMesh(id Identity, config *tls.Config) {
	file := filepath.Join(n.dir, "mesh.json")
	raw, e := os.ReadFile(file)
	if os.IsNotExist(e) {
		return
	}
	must(e)
	var cfg MeshConfig
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	must(d.Decode(&cfg))
	must(cfg.validate(n.id))
	n.mesh = &Mesh{cfg: cfg, n: n, key: id.Key, tls: config, ready: make(chan net.Conn, 64), forwards: make(chan struct{}, 40), handshakes: make(chan struct{}, 16)}
}
func (m *Mesh) start(srv *http.Server) {
	if m.cfg.Listen != "" {
		l, e := net.Listen("tcp", m.cfg.Listen)
		must(e)
		go m.serveTCP(l)
	}
	go func() { must(srv.ServeTLS(streamListener{m.ready}, "", "")) }()
	go m.maintain()
}
