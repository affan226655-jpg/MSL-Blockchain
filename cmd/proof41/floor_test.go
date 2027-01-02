package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func floorFixture(t *testing.T) (config, generation) {
	t.Helper()
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("private floor")
	}
	g := generation{100, strings.Repeat("c", 64)}
	c := config{Network: strings.Repeat("a", 64), Pin: strings.Repeat("b", 64), Mirror: t.TempDir(), Floor: &floorConfig{Path: filepath.Join(dir, "checkpoint-floor.json"), TrustedHeight: g.Height, TrustedRoot: g.Root}}
	raw, _ := json.Marshal(floorRecord{Network: c.Network, Pin: c.Pin, Height: g.Height, Root: g.Root})
	if os.WriteFile(c.Floor.Path, raw, 0600) != nil {
		t.Fatal("fixture")
	}
	return c, g
}
func TestDurableFloor(t *testing.T) {
	c, g := floorFixture(t)
	if c.checkFloor(nil, false, false) != nil || c.checkFloor(&g, false, true) != nil {
		t.Fatal("trusted floor refused")
	}
	next := generation{101, strings.Repeat("d", 64)}
	// Advance is called ONLY after successful signed proof verification by refresh.
	if c.checkFloor(&next, true, false) != nil || c.checkFloor(&next, false, true) != nil {
		t.Fatal("verified generation not durable")
	}
	if c.checkFloor(&g, false, false) == nil || c.checkFloor(&generation{101, g.Root}, false, false) == nil {
		t.Fatal("rollback/conflict accepted")
	}
	// A fresh process starts from the independently reviewed anchor and
	// durable file; it cannot accept an older published mirror generation.
	raw, _ := json.Marshal(g)
	if os.WriteFile(filepath.Join(c.Mirror, "CURRENT.json"), raw, 0600) != nil {
		t.Fatal("fixture")
	}
	restarted := server{config: c}
	if restarted.refresh(time.Now()) == nil || !restarted.blocked.Load() {
		t.Fatal("restart rollback accepted")
	}
	// A current proof cannot be served when its durable record is missing.
	s := server{config: c}
	s.current.Store(&view{g: next, expires: time.Now().Add(time.Minute)})
	req := httptest.NewRequest(http.MethodGet, "/v11/network", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal("matching current proof refused")
	}
	if os.Remove(c.Floor.Path) != nil {
		t.Fatal("fixture")
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 503 || c.checkFloor(&next, true, false) == nil {
		t.Fatal("missing floor silently reset")
	}
}
func TestDurableFloorTrustBinding(t *testing.T) {
	c, g := floorFixture(t)
	fork := c
	fork.Pin = strings.Repeat("d", 64)
	if fork.checkFloor(nil, false, false) == nil {
		t.Fatal("rotated pin silently adopted")
	}
	badAnchor := c
	f := *c.Floor
	f.TrustedRoot = strings.Repeat("e", 64)
	badAnchor.Floor = &f
	if badAnchor.checkFloor(nil, false, false) == nil {
		t.Fatal("mismatched independent anchor accepted")
	}
	badPath := c
	f = *c.Floor
	f.Path = filepath.Join(c.Mirror, "checkpoint-floor.json")
	badPath.Floor = &f
	raw, _ := json.Marshal(floorRecord{Network: c.Network, Pin: c.Pin, Height: g.Height, Root: g.Root})
	if os.WriteFile(f.Path, raw, 0600) != nil {
		t.Fatal("fixture")
	}
	if badPath.checkFloor(nil, false, false) == nil {
		t.Fatal("floor permitted inside read-only mirror")
	}
	noFloor := c
	noFloor.Floor = nil
	if noFloor.checkFloor(nil, false, false) != nil {
		t.Fatal("legacy configuration broken")
	}
}

func TestDurableFloorAdvancesOnlyAfterSignedLoad(t *testing.T) {
	var r record
	var c config
	if read("../../ops12/observer.json", &c) != nil || read("../../evidence/block140.json", &r) != nil {
		t.Fatal("signed fixture")
	}
	c.Mirror = t.TempDir()
	var st struct {
		Ledger struct{ Accounts json.RawMessage }
		Plan   struct{ Count int }
	}
	if json.Unmarshal(r.State, &st) != nil || st.Plan.Count < 1 {
		t.Fatal("state fixture")
	}
	var h struct {
		Header struct {
			Time time.Time
			Root string `json:"app_hash"`
		}
	}
	if json.Unmarshal(r.Header, &h) != nil {
		t.Fatal("header fixture")
	}
	g := generation{140, strings.ToLower(h.Header.Root)}
	dir := filepath.Join(c.Mirror, g.Root)
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("fixture")
	}
	write := func(path string, data any) {
		t.Helper()
		raw, _ := json.Marshal(data)
		if os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("fixture")
		}
	}
	write(filepath.Join(c.Mirror, "CURRENT.json"), g)
	r.State = bytes.Replace(r.State, st.Ledger.Accounts, []byte("null"), 1)
	write(filepath.Join(dir, "metadata.json"), r)
	var rows map[string]json.RawMessage
	if json.Unmarshal(st.Ledger.Accounts, &rows) != nil {
		t.Fatal("row fixture")
	}
	groups := make([]map[string]json.RawMessage, st.Plan.Count)
	for i := range groups {
		groups[i] = map[string]json.RawMessage{}
	}
	for id, row := range rows {
		raw := id
		if len(raw) == 45 {
			raw = raw[2:]
		}
		key, err := base64.RawURLEncoding.Strict().DecodeString(raw)
		if err != nil || len(key) != 32 {
			t.Fatal("fixture account")
		}
		lane := int(key[0]) & (len(groups) - 1)
		groups[lane][id] = row
	}
	for i, rows := range groups {
		write(filepath.Join(dir, fmt.Sprintf("shard-%d.json", i)), rows)
	}
	fd := t.TempDir()
	if os.Chmod(fd, 0700) != nil {
		t.Fatal("private floor")
	}
	// Synthetic prior floor only for this historical signed fixture.
	c.Floor = &floorConfig{Path: filepath.Join(fd, "checkpoint-floor.json"), TrustedHeight: 139, TrustedRoot: strings.Repeat("a", 64)}
	write(c.Floor.Path, floorRecord{Network: c.Network, Pin: c.Pin, Height: 139, Root: c.Floor.TrustedRoot})
	s := server{config: c}
	// An invalid mirror must not advance the durable checkpoint.
	write(filepath.Join(dir, "shard-0.json"), map[string]json.RawMessage{"invalid": []byte("null")})
	if s.refresh(h.Header.Time) == nil {
		t.Fatal("invalid mirror accepted")
	}
	var stored floorRecord
	if read(c.Floor.Path, &stored) != nil || stored.Height != 139 {
		t.Fatal("unverified generation advanced floor")
	}
	write(filepath.Join(dir, "shard-0.json"), groups[0])
	if s.refresh(h.Header.Time) != nil {
		t.Fatal("signed mirror refused")
	}
	if read(c.Floor.Path, &stored) != nil || stored.Height != g.Height || stored.Root != g.Root || s.current.Load() == nil {
		t.Fatal("signed generation not persisted before publication")
	}
	s2 := server{config: c}
	write(filepath.Join(c.Mirror, "CURRENT.json"), generation{139, c.Floor.TrustedRoot})
	if s2.refresh(h.Header.Time) == nil || !s2.blocked.Load() {
		t.Fatal("older mirror accepted after restart")
	}
}
