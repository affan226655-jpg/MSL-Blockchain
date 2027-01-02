package main

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"msl.local/executor/light6"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
)

// Only changed account and limit records travel. A trusted target root is external.
type Delta11 struct {
	Base             string
	From             int64
	State            Snapshot5
	Removed, Expired []string
}

func root11(s Snapshot5) string { return hex.EncodeToString(digest5(s)) }
func diff11[T any](a, b map[string]T) (map[string]T, []string) {
	changed := maps.Clone(b)
	var removed []string
	for k, v := range a {
		if w, ok := b[k]; !ok {
			removed = append(removed, k)
		} else if reflect.DeepEqual(v, w) {
			delete(changed, k)
		}
	}
	sort.Strings(removed)
	return changed, removed
}
func delta11(a, b Snapshot5) Delta11 {
	p := Delta11{Base: root11(a), From: a.Height, State: b}
	if reflect.DeepEqual(a.Members, b.Members) {
		p.State.Members = nil
	}
	p.State.Ledger.Accounts, p.Removed = diff11(a.Ledger.Accounts, b.Ledger.Accounts)
	p.State.Limits, p.Expired = diff11(a.Limits, b.Limits)
	return p
}
func patch11[T any](a, b map[string]T, removed []string) map[string]T {
	if b == nil {
		return nil
	}
	m := maps.Clone(a)
	if m == nil {
		m = map[string]T{}
	}
	for _, k := range removed {
		delete(m, k)
	}
	maps.Copy(m, b)
	return m
}
func (p Delta11) apply(a Snapshot5, trusted string) (s Snapshot5, e error) {
	defer func() {
		if recover() != nil {
			e = denied
		}
	}()
	s = p.State
	if a.Plan == nil || s.Plan == nil || a.Network != s.Network || p.From != a.Height || s.Height <= a.Height || p.Base != root11(a) {
		return s, denied
	}
	if s.Members == nil {
		s.Members = a.Members
	}
	s.Ledger.Accounts = patch11(a.Ledger.Accounts, s.Ledger.Accounts, p.Removed)
	s.Limits = patch11[light6.Limit](a.Limits, s.Limits, p.Expired)
	if !valid8(s) || !roster5(s.Members) || trusted != root11(s) {
		return s, denied
	}
	return s, nil
}
func deltaCLI11(dir string) {
	args := os.Args
	f := load5(dir)
	if args[1] == "sync11" {
		if len(args) != 5 {
			panic("sync11 OBSERVER DELTA TRUSTED_TARGET_ROOT")
		}
		for _, file := range []string{"operator.key", "duty11.key", "config", "data", "genesis-share.key"} {
			if _, e := os.Stat(filepath.Join(dir, file)); !os.IsNotExist(e) {
				panic("requires offline recovery directory only")
			}
		}
	}
	db, e := open9(filepath.Join(dir, "state9.rocks"), false)
	must(e)
	defer db.close()
	head, e := db.load(f.net())
	must(e)
	if args[1] == "delta11" {
		if len(args) != 6 {
			panic("delta11 HOME FROM TO NEW_FILE")
		}
		get := func(id string) Snapshot5 {
			h, e := strconv.ParseInt(id, 10, 64)
			must(e)
			s, e := db.checkpoint(h, f.net())
			must(e)
			return s
		}
		a, b := get(args[3]), get(args[4])
		d := delta11(a, b)
		_, e := d.apply(a, root11(b))
		must(e)
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		must(json.NewEncoder(z).Encode(d))
		must(z.Close())
		file, e := os.OpenFile(args[5], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(e)
		_, e = file.Write(buf.Bytes())
		must(e)
		must(file.Sync())
		must(file.Close())
		fmt.Println("Exported", a.Height, b.Height, buf.Len(), "bytes", len(d.State.Ledger.Accounts), "changed accounts")
		return
	}
	file, e := os.Open(args[3])
	must(e)
	defer file.Close()
	z, e := gzip.NewReader(io.LimitReader(file, max9))
	must(e)
	raw, e := io.ReadAll(io.LimitReader(z, max9+1))
	must(e)
	must(z.Close())
	if len(raw) > max9 {
		panic("oversize")
	}
	var d Delta11
	must(json.Unmarshal(raw, &d))
	s, e := d.apply(head, args[4])
	must(e)
	frame, e := encode9(s, 3)
	must(e)
	must(db.commit(s, frame, true))
	after, e := db.load(f.net())
	must(e)
	if root11(after) != args[4] {
		panic("readback failed")
	}
	fmt.Println("Synced", after.Height, root11(after))
}
