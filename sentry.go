package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Event struct {
	When     time.Time
	Kind     string
	Peer     int
	Previous string
}
type AuditLog struct {
	mu        sync.Mutex
	dir, last string
	recent    []Event
}

func (j *AuditLog) open(dir string) error {
	j.dir = dir
	f, e := os.Open(filepath.Join(dir, "audit.ndjson"))
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	for {
		var v Event
		e = dec.Decode(&v)
		if e == io.EOF {
			return nil
		}
		if e != nil || v.Previous != j.last {
			return errors.New("audit chain interrupted")
		}
		j.remember(v)
	}
}
func (j *AuditLog) remember(v Event) {
	j.last = hash(v)
	j.recent = append(j.recent, v)
	if len(j.recent) > 16 {
		j.recent = j.recent[1:]
	}
}
func (j *AuditLog) record(kind string, i int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	v := Event{time.Now().UTC(), kind, i, j.last}
	if j.dir != "" {
		f, e := os.OpenFile(filepath.Join(j.dir, "audit.ndjson"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if e == nil {
			_, e = f.Write(append(enc(v), '\n'))
			if e == nil {
				e = f.Sync()
			}
			f.Close()
		}
		if e != nil {
			must(changeSafe(j.dir, true))
			return
		}
	}
	j.remember(v)
}
func (j *AuditLog) events() []Event {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]Event(nil), j.recent...)
}
func fingerprint(paths []string) (string, error) {
	var digests []string
	for _, p := range paths {
		f, e := os.Open(p)
		if e != nil {
			return "", e
		}
		h := sha256.New()
		_, e = io.Copy(h, f)
		f.Close()
		if e != nil {
			return "", e
		}
		digests = append(digests, hex.EncodeToString(h.Sum(nil)))
	}
	return hash(digests), nil
}
func (g *Guard) watch(dir string, files ...string) {
	must(g.log.open(dir))
	exe, e := os.Executable()
	must(e)
	files = append(files, exe)
	ref, e := fingerprint(files)
	must(e)
	g.log.record("Service started", -1)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			now, e := fingerprint(files)
			if e != nil || now != ref {
				must(changeSafe(dir, true))
				g.log.record("Integrity mismatch • signing stopped", -1)
				panic("restart only after integrity review")
			}
		}
	}()
}

// Verify an EK certificate against operator-supplied vendor roots. The
// expected public key must be exported independently from the device.
func verifyEK(leaf, roots, chain, pub []byte) error {
	c, e := x509.ParseCertificate(leaf)
	if e != nil || c.IsCA || !equalBytes(c.RawSubjectPublicKeyInfo, pub) {
		return denied
	}
	pool := x509.NewCertPool()
	inter := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(roots) || len(chain) > 0 && !inter.AppendCertsFromPEM(chain) {
		return denied
	}
	valid := false
	for _, oid := range c.UnknownExtKeyUsage {
		if oid.Equal(asn1.ObjectIdentifier{2, 23, 133, 8, 1}) {
			valid = true
		}
	}
	if !valid {
		return denied
	}
	_, e = c.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return e
}
func equalBytes(a, b []byte) bool { return string(a) == string(b) }
func ekCLI() {
	if len(os.Args) != 6 {
		panic("ek-check EK.der VENDOR.pem CHAIN.pem DEVICE-SPKI.der")
	}
	var data [][]byte
	for _, p := range os.Args[2:] {
		b, e := os.ReadFile(p)
		must(e)
		data = append(data, b)
	}
	must(verifyEK(data[0], data[1], data[2], data[3]))
	fmt.Println("EK certificate and public key match", hash(data[0]))
}
func (g *Guard) inspect(id int, a *Window) {
	now := time.Now()
	if a.Invalid >= 12 && a.Score >= 66 && now.After(g.hold[id]) {
		g.hold[id] = now.Add(20 * time.Second)
		g.log.record("Invalid request burst • temporary isolation", id)
		count := 0
		for _, until := range g.hold[:6] {
			if until.After(now) {
				count++
			}
		}
		if count >= 2 {
			g.log.record("Concurrent peer bursts • investigate", id)
		}
	}
}
func (g *Guard) transfer(t Transfer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Since(g.epoch) > time.Minute {
		g.epoch = time.Now()
		g.flows = map[string]map[string]bool{}
	}
	if g.flows[t.To] == nil {
		if len(g.flows) >= 256 {
			return
		}
		g.flows[t.To] = map[string]bool{}
	}
	senders := g.flows[t.To]
	if len(senders) >= 4 {
		return
	}
	senders[t.From] = true
	if len(senders) == 4 {
		g.log.record("Four senders to one address in one minute • review", -1)
	}
}

func (g *Guard) flagRejected(raw []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	w := &g.windows[6]
	w.Invalid++
	if w.Invalid == 5 {
		g.log.record("Repeated invalid submissions", -1)
	}
}
