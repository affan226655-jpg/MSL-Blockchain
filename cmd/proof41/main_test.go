package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMirror(t *testing.T) {
	var r record
	var c config
	if read("../../ops12/observer.json", &c) != nil || read("../../evidence/block140.json", &r) != nil {
		t.Fatal("fixture")
	}
	c.Mirror = t.TempDir()
	var x struct {
		Ledger struct{ Accounts json.RawMessage }
		Plan   struct{ Count int }
	}
	json.Unmarshal(r.State, &x)
	var h struct {
		Header struct {
			Time time.Time
			Root string `json:"app_hash"`
		}
	}
	json.Unmarshal(r.Header, &h)
	now := h.Header.Time
	g := generation{140, strings.ToLower(h.Header.Root)}
	dir := c.Mirror + "/" + g.Root
	os.Mkdir(dir, 0700)
	write := func(path string, data any) {
		b, _ := json.Marshal(data)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(c.Mirror+"/CURRENT.json", g)
	r.State = bytes.Replace(r.State, x.Ledger.Accounts, []byte("null"), 1)
	write(dir+"/metadata.json", r)
	var rows map[string]json.RawMessage
	json.Unmarshal(x.Ledger.Accounts, &rows)
	groups := make([]map[string]json.RawMessage, x.Plan.Count)
	for n := range groups {
		groups[n] = map[string]json.RawMessage{}
	}
	n := 0
	for id, a := range rows {
		groups[n%len(groups)][id] = a
		n++
	}
	for i, m := range groups {
		write(fmt.Sprintf("%s/shard-%d.json", dir, i), m)
	}
	s := server{config: c}
	if e := s.refresh(now); e != nil {
		t.Fatal(e)
	}
	for id := range rows {
		p := s.current.Load().proof(id)
		if _, e := p.Verify(c.Network, c.Pin, id, 140, now); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := load(c, g, now.Add(91*time.Second)); e == nil {
		t.Fatal("stale")
	}
	write(dir+"/shard-0.json", map[string]any{})
	if _, e := load(c, g, now); e == nil {
		t.Fatal("tampered")
	}
	g.Height--
	write(c.Mirror+"/CURRENT.json", g)
	if s.refresh(now) == nil || !s.blocked.Load() {
		t.Fatal("rollback")
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/v11/network", nil))
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}
