// Non-signing MSL proof worker. Only mounted mirror12 generations are read.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"msl.local/executor/internal/admission"
	"msl.local/executor/light6"
	"net"
	"net/http"
	"os"
	"regexp"
	"sync/atomic"
	"time"
)

type config struct {
	Network, Pin, Mirror, Listen string
	Floor                        *floorConfig
}
type generation struct {
	Height int64
	Root   string
}
type record struct{ State, Header json.RawMessage }
type view struct {
	g       generation
	tree    light6.Tree
	meta    light6.Meta
	keys    [][]byte
	signed  json.RawMessage
	expires time.Time
}

var bad = errors.New("unverified, stale or conflicting mirror")
var addr = regexp.MustCompile("^(p5|q1|q2)[a-zA-Z0-9_-]{43}$")
var digest = regexp.MustCompile("^[a-f0-9]{64}$")

func read(path string, x any) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, x)
}
func (v *view) proof(id string) light6.Proof {
	p := v.tree.Path(id)
	p.Meta = v.meta
	p.Signed = v.signed
	p.Keys = v.keys
	return p
}
func load(c config, g generation, now time.Time) (*view, error) {
	if !digest.MatchString(g.Root) || g.Height < 1 {
		return nil, bad
	}
	dir := c.Mirror + "/" + g.Root
	var r record
	if read(dir+"/metadata.json", &r) != nil {
		return nil, bad
	}
	var s struct {
		Network     string
		Height, Day int64
		Version     int
		Capacity    json.RawMessage
		Members     []struct{ Validator []byte }
		Plan        struct{ Count int }
		Ledger      struct{ Fee string }
		Limits      map[string]light6.Limit
		History     []light6.Payment
		People      struct{ Profiles map[string]json.RawMessage }
	}
	if json.Unmarshal(r.State, &s) != nil || s.Network != c.Network || s.Height != g.Height || s.Plan.Count < 1 || s.Plan.Count > 8 {
		return nil, bad
	}
	accounts := map[string]json.RawMessage{}
	for n := 0; n < s.Plan.Count; n++ {
		var part map[string]json.RawMessage
		if read(fmt.Sprintf("%s/shard-%d.json", dir, n), &part) != nil {
			return nil, bad
		}
		for id, a := range part {
			if accounts[id] != nil {
				return nil, bad
			}
			accounts[id] = a
		}
	}
	// Reconstruct the exact canonical State bytes. Any incompatible encoding
	// will fail the signed root check before publication.
	raw, _ := json.Marshal(r.State)
	marker := []byte(`"Accounts":null},"History":`)
	if bytes.Count(raw, marker) != 1 {
		return nil, bad
	}
	packed, _ := json.Marshal(accounts)
	full := bytes.Replace(raw, marker, append(append([]byte(`"Accounts":`), packed...), []byte(`},"History":`)...), 1)
	sum := sha256.Sum256(full)
	v := &view{g: g, signed: r.Header, meta: light6.Meta{Network: c.Network, Height: s.Height, Day: s.Day, Epoch: s.Version, Fee: s.Ledger.Fee, Adaptive: len(s.Capacity) > 0, State: hex.EncodeToString(sum[:])}}
	for _, m := range s.Members {
		v.keys = append(v.keys, m.Validator)
	}
	for id, data := range accounts {
		var a struct {
			Balance string
			Nonce   *uint64
		}
		if json.Unmarshal(data, &a) != nil || a.Nonce == nil {
			return nil, bad
		}
		i := light6.Index(id)
		if v.tree.Buckets[i] == nil {
			v.tree.Buckets[i] = map[string]light6.Row{}
		}
		v.tree.Buckets[i][id] = light6.Row{Balance: a.Balance, Nonce: *a.Nonce, Limit: s.Limits[id], Person: s.People.Profiles[id]}
	}
	for n := len(s.History) - 1; n >= 0; n-- {
		t := s.History[n]
		for _, id := range []string{t.From, t.To} {
			b := v.tree.Buckets[light6.Index(id)]
			if b == nil {
				return nil, bad
			}
			a := b[id]
			a.History = append(a.History, t)
			b[id] = a
		}
	}
	v.tree.Build()
	id := "p5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	p := v.proof(id)
	if _, e := p.Verify(c.Network, c.Pin, id, g.Height, now); e != nil || hex.EncodeToString(p.Root(id)) != g.Root {
		return nil, bad
	}
	var h struct{ Header struct{ Time time.Time } }
	if json.Unmarshal(r.Header, &h) != nil {
		return nil, bad
	}
	v.expires = h.Header.Time.Add(90 * time.Second)
	return v, nil
}

type server struct {
	config
	current atomic.Pointer[view]
	blocked atomic.Bool
}

func (s *server) refresh(now time.Time) error {
	var g generation
	if s.blocked.Load() || read(s.Mirror+"/CURRENT.json", &g) != nil {
		return bad
	}
	if s.checkFloor(&g, false, false) != nil {
		s.blocked.Store(true)
		return bad
	}
	if v := s.current.Load(); v != nil {
		if v.g == g {
			if s.checkFloor(&g, false, true) != nil {
				s.blocked.Store(true)
				return bad
			}
			return nil
		}
		if g.Height <= v.g.Height {
			s.blocked.Store(true)
			return bad
		}
	}
	v, e := load(s.config, g, now)
	if e != nil {
		return e
	}
	if s.checkFloor(&g, true, false) != nil {
		s.blocked.Store(true)
		return bad
	}
	s.current.Store(v)
	return nil
}
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v := s.current.Load()
	if v == nil || s.blocked.Load() || !time.Now().Before(v.expires) || s.checkFloor(&v.g, false, true) != nil {
		w.WriteHeader(503)
		return
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/v11/network" {
		json.NewEncoder(w).Encode(map[string]any{"active": map[string]string{"networkId": s.Network, "pin": s.Pin}})
		return
	}
	id := r.URL.Query().Get("id")
	if r.URL.Path != "/v6/proof" || !addr.MatchString(id) || r.URL.RawQuery != "id="+id {
		w.WriteHeader(400)
		return
	}
	json.NewEncoder(w).Encode(v.proof(id))
}
func main() {
	s := &server{}
	if len(os.Args) != 2 || read(os.Args[1], &s.config) != nil || !digest.MatchString(s.Pin) || !digest.MatchString(s.Network) {
		log.Fatal("proof41 CONFIG")
	}
	if s.checkFloor(nil, false, false) != nil {
		log.Fatal("proof41 trusted floor unavailable; do not reset")
	}
	host, _, e := net.SplitHostPort(s.Listen)
	if e != nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("loopback only")
	}
	go func() {
		for {
			if s.refresh(time.Now()) != nil {
				log.Print(bad)
			}
			time.Sleep(3 * time.Second)
		}
	}()
	h := admission.Wrap(s, admission.Limits{Concurrent: 16, Burst: 64, PerSecond: 64}, "", admission.Limits{})
	srv := http.Server{Addr: s.Listen, Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8192}
	log.Fatal(admission.ListenAndServe(&srv, 64))
}
