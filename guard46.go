package main

import (
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"msl.local/executor/internal/guard"
	"os"
	"path/filepath"
	"time"
)

func (w watcher40) agree46() (Record111, error) {
	a, e := os.Stat(w.MirrorA)
	if e != nil {
		return Record111{}, e
	}
	b, e := os.Stat(w.MirrorB)
	if e != nil || os.SameFile(a, b) {
		return Record111{}, denied
	}
	c := config12{Network: w.Network, Pin: w.Pin}
	l, e := current12(w.MirrorA, c)
	if e != nil {
		return Record111{}, e
	}
	r, e := current12(w.MirrorB, c)
	if e != nil {
		return Record111{}, e
	}
	if l.State.Height != r.State.Height {
		return Record111{}, lag40
	}
	x, e := anchor40(l, c)
	if e != nil {
		return Record111{}, e
	}
	y, e := anchor40(r, c)
	if e != nil || x != y || root11(l.State) != root11(r.State) {
		return Record111{}, dispute40
	}
	return l, w.hybrid42(l.State)
}

// Single writer. Preserve a high water mark even while submissions are paused.
func (w watcher40) tick46(dir string, now int64) error {
	path := filepath.Join(dir, "lease.json")
	var old guard.Lease
	if e := read(path, &old); e != nil && !os.IsNotExist(e) {
		return e
	}
	if old.Network != "" && (old.Network != w.Network || old.Pin != w.Pin) {
		return denied
	}
	old.Open = false
	old.Network = w.Network
	old.Pin = w.Pin
	l, e := w.agree46()
	if e == nil {
		var h cm.SignedHeader
		next := guard.Lease{Network: w.Network, Pin: w.Pin, Root: root11(l.State), Height: l.State.Height, Checked: now, Open: true}
		if cjson.Unmarshal(l.Header, &h) != nil {
			return denied
		}
		next.BlockTime = h.Time.Unix()
		switch {
		case next.Height < old.Height || next.Height == old.Height && next.Root != old.Root:
			e = dispute40
		case !next.Valid(w.Network, w.Pin, now):
			e = fmt.Errorf("checkpoint time outside freshness window")
		default:
			old = next
		}
	}
	if err := replaceSync(path, old); err != nil {
		return err
	}
	if err := os.Chmod(path, 0644); err != nil {
		return err
	}
	return e
}
func ops49(args []string) error {
	if len(args) < 4 {
		return denied
	}
	var w watcher40
	if e := read(args[2], &w); e != nil {
		return e
	}
	if w.Network == "" || w.Pin == "" {
		return denied
	}
	switch args[1] {
	case "guard46":
		if len(args) != 4 {
			return denied
		}
		for {
			if e := w.tick46(args[3], time.Now().Unix()); e != nil {
				fmt.Fprintln(os.Stderr, "submission guard closed:", e)
			}
			time.Sleep(5 * time.Second)
		}
	case "backup49", "restore49":
		if args[1] == "backup49" && len(args) != 5 || args[1] == "restore49" && len(args) != 7 {
			return denied
		}
		v, e := vaultOpen49(args[3], args[4], w)
		if e != nil {
			return e
		}
		if args[1] == "backup49" {
			r, e := w.agree46()
			if e != nil {
				return e
			}
			id, e := v.save(r)
			if e == nil {
				fmt.Println(r.State.Height, id)
			}
			return e
		}
		return v.restore(args[5], args[6])
	}
	return denied
}
