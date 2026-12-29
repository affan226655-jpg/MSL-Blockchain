package main

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	bolt "go.etcd.io/bbolt"
	"io"
	"msl.local/executor/light6"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func commitment(s Snapshot5) (light6.Meta, *light6.Tree) {
	t := new(light6.Tree)
	for id, a := range s.Ledger.Accounts {
		i := light6.Index(id)
		if t.Buckets[i] == nil {
			t.Buckets[i] = map[string]light6.Row{}
		}
		if a.Nonce == nil {
			panic("missing nonce")
		}
		t.Buckets[i][id] = light6.Row{Limit: s.Limits[id], Balance: a.Balance, Nonce: *a.Nonce}
	}
	if s.People != nil {
		for id, p := range s.People.Profiles {
			bucket := t.Buckets[light6.Index(id)]
			if _, ok := bucket[id]; ok {
				row := bucket[id]
				row.Person = enc(p)
				bucket[id] = row
			}
		}
	}
	for i := len(s.History) - 1; i >= 0; i-- {
		v := s.History[i]
		for _, id := range []string{v.From, v.To} {
			b := t.Buckets[light6.Index(id)]
			row := b[id]
			row.History = append(row.History, v)
			b[id] = row
		}
	}
	t.Build()
	return light6.Meta{Adaptive: s.Capacity != nil, Day: s.Day, Network: s.Network, Height: s.Height, Fee: s.Ledger.Fee, Epoch: s.Version, State: hash(s)}, t
}
func digest5(s Snapshot5) []byte { m, t := commitment(s); return light6.Root(m, t.Nodes[1]) }
func getLocal(url string, out any) error {
	c := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}
	r, e := c.Get(url)
	if e != nil {
		return e
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return denied
	}
	return json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(out)
}
func (a *App5) proof(id string) (light6.Proof, string, error) {
	a.mu.RLock()
	s := a.previous
	a.mu.RUnlock()
	var p light6.Proof
	if s.Height <= 0 {
		return p, "", denied
	}
	var signed struct {
		Result struct {
			Header json.RawMessage `json:"signed_header"`
		}
	}
	var roster struct {
		Result struct {
			Validators []struct {
				Key   struct{ Value []byte } `json:"pub_key"`
				Power string                 `json:"voting_power"`
			}
		}
	}
	height := s.Height + 1
	if getLocal(fmt.Sprintf("%s/commit?height=%d", a.rpc, height), &signed) != nil || getLocal(fmt.Sprintf("%s/validators?height=%d&per_page=100", a.rpc, height), &roster) != nil {
		return p, "", denied
	}
	meta, t := commitment(s)
	p = t.Path(id)
	p.Meta = meta
	p.Signed = signed.Result.Header
	for _, v := range roster.Result.Validators {
		if v.Power != "1" {
			return p, "", denied
		}
		p.Keys = append(p.Keys, v.Key.Value)
	}
	set := light6.Set(p.Keys)
	if set == nil {
		return p, "", denied
	}
	pin := hex.EncodeToString(set.Hash())
	_, e := p.Verify(s.Network, pin, id, 1, time.Now())
	return p, pin, e
}
func pin6(f Founding) string {
	var keys [][]byte
	for _, m := range f.Members {
		keys = append(keys, m.Validator)
	}
	return hex.EncodeToString(light6.Set(keys).Hash())
}
func compressed(s Snapshot5) ([]byte, error) {
	var b bytes.Buffer
	z, e := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	if e != nil {
		return nil, e
	}
	if e = json.NewEncoder(z).Encode(s); e != nil {
		return nil, e
	}
	if e = z.Close(); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}
func inflate6(raw []byte, s *Snapshot5) error {
	if bytes.HasPrefix(raw, []byte("MS9Z")) {
		return decode9(raw, s)
	}
	z, e := gzip.NewReader(bytes.NewReader(raw))
	if e != nil {
		return e
	}
	defer z.Close()
	b, e := io.ReadAll(io.LimitReader(z, 128<<20))
	if e != nil || len(b) >= 128<<20 {
		return denied
	}
	return json.Unmarshal(b, s)
}

var bucket6 = []byte("MSL6")

func (a *App5) save6(s Snapshot5) error {
	raw, e := compressed(s)
	if e != nil {
		return e
	}
	digest := digest5(s)
	if e = a.db.Update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists(bucket6)
		if e != nil {
			return e
		}
		for _, key := range []string{"state", "mirror"} {
			if e = b.Put([]byte(key), raw); e != nil {
				return e
			}
		}
		return b.Put([]byte("root"), digest)
	}); e != nil {
		return e
	}
	return nil
}
func (a *App5) load6() error {
	return a.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket6)
		if b == nil {
			return nil
		}
		for _, key := range []string{"state", "mirror"} {
			var s Snapshot5
			raw := b.Get([]byte(key))
			if inflate6(raw, &s) != nil || !valid8(s) || s.Network != a.state.Network || !roster5(s.Members) || !bytes.Equal(digest5(s), b.Get([]byte("root"))) {
				continue
			}
			a.state = s
			if key == "mirror" {
				return b.Put([]byte("state"), bytes.Clone(raw))
			}
			return nil
		}
		return denied
	})
}
func archive6(dir string, s Snapshot5) error {
	key := os.Getenv("MSL_BACKUP_KEY")
	if key == "" {
		return nil
	}
	raw, e := encode9(s, 9)
	if e != nil {
		return e
	}
	a := Archive{Height: int(s.Height), Digest: hash(s), IV: random(12), Salt: random(32)}
	n := &Node{G: Genesis{Protocol: "MSL6/" + s.Network}, dir: dir}
	box, e := a.cipher(n)
	if e != nil {
		return e
	}
	a.Box = box.Seal(nil, a.IV, raw, a.context(n))
	for _, d := range n.targets() {
		file := filepath.Join(d, fmt.Sprintf("msl6-%s-%d.archive", s.Network, s.Height))
		if _, err := os.Lstat(file); err == nil {
			if err = verifyArchive9(file, s); err != nil {
				return fmt.Errorf("existing archive failed verification at height %d", s.Height)
			}
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		if e = persist(file, a); e != nil {
			return e
		}
	}
	return nil
}
func restore6(dir string) {
	if len(os.Args) != 5 {
		panic("restore6 DIR ARCHIVE TRUSTED_APP_HASH")
	}
	f := load5(dir)
	var arc Archive
	must(read(os.Args[3], &arc))
	n := &Node{G: Genesis{Protocol: "MSL6/" + f.net()}}
	c, e := arc.cipher(n)
	must(e)
	if len(arc.IV) != c.NonceSize() {
		panic("invalid archive nonce")
	}
	raw, e := c.Open(nil, arc.IV, arc.Box, arc.context(n))
	must(e)
	var s Snapshot5
	must(inflate6(raw, &s))
	if !valid8(s) || hash(s) != arc.Digest || s.Network != f.net() || int64(arc.Height) != s.Height || !roster5(s.Members) || hex.EncodeToString(digest5(s)) != os.Args[4] {
		panic("backup mismatch")
	}
	for _, name := range []string{"state6.db", "state9.rocks", "STORAGE9"} {
		if _, e := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(e) {
			panic("restore requires fresh observer home")
		}
	}
	must(init9(dir, s))
	must(replaceSync(filepath.Join(dir, "STORAGE9"), s.Network))
}
