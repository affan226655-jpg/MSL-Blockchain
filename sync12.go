package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Each published generation contains the signed metadata and one independent
// file per account partition. A single atomic pointer publishes all partitions.
type generation12 struct {
	Height int64
	Root   string
}
type update12 struct {
	Full   bool
	Patch  Delta11
	Root   string
	Header json.RawMessage
}
type source12 struct{ Region, Origin string }
type config12 struct {
	Network, Pin, Region string
	Sources              []source12
}

func (p update12) verified(from Record111, c config12) (r Record111, e error) {
	defer func() {
		if recover() != nil {
			e = denied
		}
	}()
	if from.verify(c.Network, c.Pin) != nil {
		return r, denied
	}
	s := p.Patch.State
	var err error
	if p.Full {
		if p.Patch.From != from.State.Height || p.Patch.Base != root11(from.State) || s.Height <= from.State.Height || root11(s) != p.Root {
			return r, denied
		}
	} else {
		s, err = p.Patch.apply(from.State, p.Root)
	}
	if err != nil {
		return r, err
	}
	r = Record111{Founding: from.Founding, State: s, Header: p.Header}
	return r, r.verify(c.Network, c.Pin)
}
func partition12(s Snapshot5) ([]map[string]Account, error) {
	if s.Plan == nil || s.Plan.Count < 1 || s.Plan.Count > 8 || s.Plan.Count&(s.Plan.Count-1) != 0 {
		return nil, denied
	}
	parts := make([]map[string]Account, s.Plan.Count)
	for i := range parts {
		parts[i] = map[string]Account{}
	}
	for id, a := range s.Ledger.Accounts {
		i := lane11(id, len(parts))
		if i < 0 {
			return nil, denied
		}
		parts[i][id] = a
	}
	return parts, nil
}
func readGeneration12(path string, c config12) (r Record111, e error) {
	defer func() {
		if recover() != nil {
			e = denied
		}
	}()
	if e = read(filepath.Join(path, "metadata.json"), &r); e != nil {
		return
	}
	if r.State.Plan == nil || r.State.Plan.Count > 8 || r.State.Plan.Count < 1 {
		return r, denied
	}
	r.State.Ledger.Accounts = map[string]Account{}
	for i := range r.State.Plan.Count {
		var m map[string]Account
		if e = read(filepath.Join(path, fmt.Sprintf("shard-%d.json", i)), &m); e != nil {
			return
		}
		for id, ac := range m {
			if lane11(id, r.State.Plan.Count) != i {
				return r, denied
			}
			r.State.Ledger.Accounts[id] = ac
		}
	}
	return r, r.verify(c.Network, c.Pin)
}
func current12(dir string, c config12) (Record111, error) {
	var g generation12
	var r Record111
	if e := read(filepath.Join(dir, "CURRENT.json"), &g); e != nil {
		return r, e
	}
	if len(g.Root) != 64 || strings.Trim(g.Root, "abcdef0123456789") != "" {
		return r, denied
	}
	r, e := readGeneration12(filepath.Join(dir, g.Root), c)
	if e != nil || r.State.Height != g.Height || root11(r.State) != g.Root {
		return r, denied
	}
	return r, nil
}
func publish12(dir string, c config12, r Record111) error {
	if r.verify(c.Network, c.Pin) != nil {
		return denied
	}
	lock, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return e
	}
	pointer := filepath.Join(dir, "CURRENT.json")
	if _, err := os.Lstat(pointer); !os.IsNotExist(err) {
		old, err := current12(dir, c)
		if err != nil || old.State.Height >= r.State.Height {
			return denied
		}
	}
	tmp, e := os.MkdirTemp(dir, ".partial-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	parts, e := partition12(r.State)
	if e != nil {
		return e
	}
	g := generation12{r.State.Height, root11(r.State)}
	for i, m := range parts {
		if e = persist(filepath.Join(tmp, fmt.Sprintf("shard-%d.json", i)), m); e != nil {
			return e
		}
	}
	r.State.Ledger.Accounts = nil
	if e = persist(filepath.Join(tmp, "metadata.json"), r); e != nil {
		return e
	}
	if _, e = readGeneration12(tmp, c); e != nil {
		return e
	}
	dest := filepath.Join(dir, g.Root)
	if _, err := os.Lstat(dest); os.IsNotExist(err) {
		if e = os.Rename(tmp, dest); e != nil {
			return e
		}
	} else if saved, err := readGeneration12(dest, c); err != nil || root11(saved.State) != g.Root {
		return denied
	}
	if e = lock.Sync(); e != nil {
		return e
	}
	return replaceSync(pointer, g)
}

var exports12 = make(chan struct{}, 1)

// Serve checkpoint deltas only when an operator explicitly enables the route.
// A missing or pruned base requires a fresh signed checkpoint.
func (a *App5) delta12(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("MSL12_EXPORT") != "yes" || a.rocks == nil {
		w.WriteHeader(404)
		return
	}
	select {
	case exports12 <- struct{}{}:
		defer func() { <-exports12 }()
	default:
		w.WriteHeader(429)
		return
	}
	var base generation12
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&base) != nil || base.Height <= 0 || len(base.Root) != 64 {
		w.WriteHeader(400)
		return
	}
	a.mu.RLock()
	netID := a.state.Network
	target := (a.state.Height - 1) / 64 * 64
	if target <= base.Height {
		a.mu.RUnlock()
		w.WriteHeader(204)
		return
	}
	a.mu.RUnlock()
	b, e := a.rocks.checkpoint(target, netID)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	from, e := a.rocks.checkpoint(base.Height, netID)
	full := e != nil
	if !full && root11(from) != base.Root {
		w.WriteHeader(409)
		return
	}
	var signed struct {
		Result struct {
			Header json.RawMessage `json:"signed_header"`
		}
	}
	if getLocal(fmt.Sprintf("%s/commit?height=%d", a.rpc, target+1), &signed) != nil || len(signed.Result.Header) == 0 {
		w.WriteHeader(503)
		return
	}
	patch := Delta11{Base: base.Root, From: base.Height, State: b}
	if !full {
		patch = delta11(from, b)
	}
	writeUpdate12(w, r, update12{full, patch, root11(b), signed.Result.Header})
}

// Existing JSON clients remain compatible. Go HTTP transports negotiate gzip
// and transparently decompress; pull12 applies its limit *after* decompression.
func writeUpdate12(w http.ResponseWriter, r *http.Request, p update12) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Add("Vary", "Accept-Encoding")
	// Only accept the standard transport's exact gzip token. Do not interpret
	// q-values as permission to gzip for older callers.
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Accept-Encoding")), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		defer z.Close()
		_ = json.NewEncoder(z).Encode(p)
		return
	}
	_ = json.NewEncoder(w).Encode(p)
}

func validOrigin12(origin string) bool {
	u, e := url.Parse(origin)
	return e == nil && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" && (u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())
}
func pull12(dir string, c config12) error {
	old, e := current12(dir, c)
	if e != nil {
		return e
	}
	base := generation12{old.State.Height, root11(old.State)}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}
	if creds := os.Getenv("MSL14_PEER_TLS"); creds != "" {
		var err error
		client, err = privateClient14(creds, 15*time.Second)
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
	}
	sources := append([]source12(nil), c.Sources...)
	sort.SliceStable(sources, func(i, j int) bool { return sources[i].Region == c.Region && sources[j].Region != c.Region })
	idle := false
	for _, src := range sources {
		if !validOrigin12(src.Origin) {
			continue
		}
		res, e := client.Post(src.Origin+"/v12/delta", "application/json", bytes.NewReader(enc(base)))
		if e != nil {
			continue
		}
		if res.StatusCode == 204 {
			idle = true
			res.Body.Close()
			continue
		}
		if res.StatusCode != 200 {
			res.Body.Close()
			continue
		}
		raw, e := io.ReadAll(io.LimitReader(res.Body, max9+1))
		res.Body.Close()
		var p update12
		if e != nil || len(raw) > max9 || json.Unmarshal(raw, &p) != nil {
			continue
		}
		next, e := p.verified(old, c)
		if e != nil {
			continue
		}
		if e = publish12(dir, c, next); e != nil {
			return e
		}
		fmt.Println("verified", src.Region, next.State.Height, root11(next.State))
		return nil
	}
	if idle {
		return nil
	}
	return denied
}
func mirrorCLI12(dir string) {
	args := os.Args
	if len(args) < 4 {
		panic("mirror12 PRIVATE_DIR CONFIG [TRUSTED_SIGNED_CHECKPOINT]")
	}
	var c config12
	must(read(args[3], &c))
	if len(c.Sources) > 32 || len(c.Network) != 64 || len(c.Pin) != 64 {
		panic("bad config")
	}
	must(os.MkdirAll(dir, 0700))
	if len(args) == 5 {
		var r Record111
		must(read(args[4], &r))
		must(publish12(dir, c, r))
		fmt.Println("installed verified height", r.State.Height)
		return
	}
	_, e := current12(dir, c)
	must(e)
	if len(c.Sources) == 0 {
		panic("no configured sources")
	}
	for {
		if pull12(dir, c) != nil {
			fmt.Fprintln(os.Stderr, "no verified delta; retained previous generation")
		}
		time.Sleep(30 * time.Second)
	}
}
