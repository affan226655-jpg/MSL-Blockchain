package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type endpoint12 struct{ Origin, Duty string }
type directory12 struct {
	Network string
	Peers   []endpoint12
}
type quarantine12 struct {
	path   string
	failed bool
	mu     sync.Mutex
	until  map[string]time.Time
}

func (q *quarantine12) open14(dir string) error {
	q.path = filepath.Join(dir, "peer-holds14.json")
	if e := read(q.path, &q.until); e != nil && !os.IsNotExist(e) {
		return e
	}
	if len(q.until) > 256 {
		return denied
	}
	return nil
}
func (q *quarantine12) blocked(origin string, mark bool) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	if mark {
		if q.until == nil {
			q.until = map[string]time.Time{}
		}
		for k, t := range q.until {
			if !t.After(now) {
				delete(q.until, k)
			}
		}
		if len(q.until) < 256 {
			if !q.until[origin].After(now) {
				q.until[origin] = now.Add(10 * time.Minute)
				if q.path != "" && replaceSync(q.path, q.until) != nil {
					q.failed = true
				}
			}
		}
	}
	return q.until[origin].After(now)
}
func (a *App5) targets12(s Snapshot5, m Item5) ([]endpoint12, error) {
	return a.targetsPrepare12(s, m, false)
}
func (a *App5) targetsPrepare12(s Snapshot5, m Item5, full bool) ([]endpoint12, error) {
	var selected map[string]bool
	if full {
		var ok bool
		selected, _, ok = s.fullRoster11(m)
		if !ok {
			return nil, denied
		}
	}
	var out []endpoint12
	path := os.Getenv("MSL12_DIRECTORY")
	if path == "" {
		for _, url := range a.peers11 {
			out = append(out, endpoint12{Origin: url})
		}
		return out, nil
	}
	var d directory12
	if read(path, &d) != nil || d.Network != s.Network || len(d.Peers) > 32 {
		return nil, denied
	}
	if !full {
		selected = map[string]bool{}
		groups := s.groups11()
		for _, i := range m.lanes15(len(groups)) {
			if i < 0 {
				return nil, denied
			}
			for _, key := range groups[i] {
				selected[key] = true
			}
		}
	}
	seen := map[string]bool{}
	for _, p := range d.Peers {
		if !validOrigin12(p.Origin) || seen[p.Origin] {
			return nil, denied
		}
		seen[p.Origin] = true
		if selected[p.Duty] && !a.quarantine.blocked(p.Origin, false) {
			out = append(out, p)
		}
	}
	return out, nil
}
func (a *App5) checkPeer12(p endpoint12, msg []byte, v Ballot5) bool {
	if p.Duty == "" {
		return true
	}
	if b64(v.Key) != p.Duty || len(v.Key) != 32 || !ed25519.Verify(v.Key, msg, v.Signature) {
		a.quarantine.blocked(p.Origin, true)
		return false
	}
	return true
}
