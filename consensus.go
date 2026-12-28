package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const protocol = "MSL/4.0"
const timeout = 1300 * time.Millisecond

type View struct {
	Network, Parent string
	Height, Round   int
}

func (v View) valid() bool {
	return v.Height > 0 && v.Round >= 0 && v.Round < 1000000 && len(v.Network) == 64 && len(v.Parent) == 64
}
func (v View) order() [6]int {
	for i := 0; ; i++ {
		seed := sha256.Sum256(enc([]any{protocol, "draw", v.Network, v.Parent, v.Height, i}))
		x := binary.BigEndian.Uint32(seed[:4])
		if uint64(x) < (1<<32)/720*720 {
			return seats(int(x%720), v.Round)
		}
	}
}
func (v View) leader() int { return v.order()[0] }
func (v View) matches(h Header) bool {
	return h.Network == v.Network && h.Parent == v.Parent && h.Height == v.Height
}
func (n *Node) view(r int) View                { return View{n.net, n.S.Tip, n.S.Height + 1, r} }
func msg(phase string, h Header, r int) []byte { return enc([]any{protocol, phase, r, h}) }
func cert(g Genesis, h Header, r int, votes map[int][]byte, phase string) bool {
	if !uniqueRoster(g) {
		return false
	}
	v := View{h.Network, h.Parent, h.Height, r}
	if !v.valid() || len(votes) < 4 || len(votes) > 6 {
		return false
	}
	order := v.order()
	active := 0
	for i, s := range votes {
		if !validSig(g, i, msg(phase, h, r), s) {
			return false
		}
		if slices.Contains(order[:4], i) {
			active++
		}
	}
	if phase == "prepare" {
		return votes[order[0]] != nil && active >= 3
	}
	return phase == "commit"
}

type Lock struct {
	Header   Header
	Round    int
	Prepared map[int][]byte
}
type Report struct {
	Lock      *Lock
	Signature []byte
}
type RequestRound struct {
	View    View
	Phase   string
	Block   Block
	Reports map[int]Report
}
type Reply struct {
	Share     []byte
	Report    Report
	Txs       []Transfer
	Signature []byte
}

// A promise forbids all earlier rounds. A commit signature requires a durable
// prepare certificate. A later view must carry the highest lock of four promises.
type Journal struct {
	View      View
	Choice    *Header
	Txs       []Transfer
	Lock      *Lock
	LockedTxs []Transfer
}
type Consensus struct {
	J         Journal
	started   time.Time
	base      int
	seen      map[string]Signed
	conflicts map[string]Evidence
}

func (n *Node) reset() {
	n.J = Journal{View: n.view(0)}
	n.started = time.Time{}
	n.base = 0
	n.seen = nil
}
func (n *Node) file() string { return path(n.dir, n.S.Height+1) + ".journal" }
func (n *Node) save(j Journal) error {
	if e := replaceSync(n.file(), j); e != nil {
		return e
	}
	n.J = j
	return nil
}
func replaceSync(file string, j any) error {
	f, e := os.CreateTemp(filepath.Dir(file), ".journal-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(enc(j))
	if e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e != nil {
		return e
	}
	if c != nil {
		return c
	}
	if e = os.Rename(f.Name(), file); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(file))
	if e != nil {
		panic(e)
	}
	defer d.Close()
	if e = d.Sync(); e != nil {
		panic(e)
	}
	return nil
}
func (n *Node) transition(h Header, ts []Transfer) bool {
	if len(ts) > 32 || len(enc(ts)) > 460000 {
		return false
	}
	_, expected, e := execute(n.net, n.S, ts)
	return e == nil && expected == h
}
func (n *Node) restore() error {
	files, e := filepath.Glob(filepath.Join(n.dir, "*.evidence"))
	if e != nil {
		return e
	}
	n.conflicts = map[string]Evidence{}
	for _, file := range files {
		var pair Evidence
		if read(file, &pair) != nil {
			return errors.New("unreadable evidence")
		}
		a, b := pair.First, pair.Second
		if a.Header == b.Header || a.Phase != b.Phase || a.ID != b.ID || a.Round != b.Round || a.Header.Height != b.Header.Height || a.Header.Parent != b.Header.Parent || a.Header.Network != n.net || b.Header.Network != n.net {
			return errors.New("invalid evidence")
		}
		historical, _, err := roster(n.G, n.historyAt(a.Header.Height), a.Header.Height)
		if err != nil {
			return err
		}
		for _, v := range []Signed{a, b} {
			if !validSig(historical, v.ID, msg(v.Phase, v.Header, v.Round), v.Sig) {
				return errors.New("invalid evidence signature")
			}
		}
		if bytes.Equal(historical.Keys[a.ID], n.active().Keys[a.ID]) {
			n.isolate(a.ID)
		}
		n.conflicts[fmt.Sprintf("%d/%d/%s/%d", a.Header.Height, a.Round, a.Phase, a.ID)] = pair
	}

	n.reset()
	var j Journal
	e = read(n.file(), &j)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if !j.View.valid() || j.View != n.view(j.View.Round) || j.Choice != nil && !n.transition(*j.Choice, j.Txs) {
		return errors.New("invalid journal")
	}
	if l := j.Lock; l != nil {
		if l.Round > j.View.Round || !cert(n.active(), l.Header, l.Round, l.Prepared, "prepare") || !n.transition(l.Header, j.LockedTxs) {
			return errors.New("invalid prepared lock")
		}
	}
	n.J = j
	n.base = j.View.Round
	return nil
}
func reportMsg(v View, l *Lock) []byte { return enc([]any{protocol, "promise", v, l}) }
func validReport(g Genesis, v View, i int, r Report) bool {
	if !validSig(g, i, reportMsg(v, r.Lock), r.Signature) {
		return false
	}
	l := r.Lock
	return l == nil || l.Round < v.Round && v.matches(l.Header) && cert(g, l.Header, l.Round, l.Prepared, "prepare")
}
func highest(g Genesis, v View, reports map[int]Report) (*Lock, bool) {
	if len(reports) < 4 || len(reports) > 6 {
		return nil, false
	}
	var best *Lock
	for i, r := range reports {
		if !validReport(g, v, i, r) {
			return nil, false
		}
		if l := r.Lock; l != nil {
			if best == nil || l.Round > best.Round {
				best = l
			} else if l.Round == best.Round && l.Header != best.Header {
				return nil, false
			}
		}
	}
	return best, true
}
func (n *Node) round() int {
	if n.started.IsZero() {
		return n.J.View.Round
	}
	window := timeout
	if n.mesh != nil {
		window = 8 * time.Second
	}
	return max(n.J.View.Round, n.base+int(time.Since(n.started)/window))
}
func (n *Node) answer(q RequestRound) any {
	if paused(n.dir) {
		return nil
	}
	v := q.View
	if !v.valid() || v != n.view(v.Round) || v.Round < n.J.View.Round {
		return nil
	}
	if n.started.IsZero() {
		n.started = time.Now()
		n.base = n.J.View.Round
	}
	if v.Round > n.round()+1 {
		return nil
	}
	j := n.J
	if v.Round > j.View.Round {
		j.View = v
		j.Choice = nil
		j.Txs = nil
	}
	if q.Phase == "promise" {
		if j.Lock != nil && j.Lock.Round == v.Round {
			return nil
		}
		if j.View != n.J.View && n.save(j) != nil {
			return nil
		}
		sig := n.sign(q, j.Lock)
		if sig == nil {
			return nil
		}
		return Reply{Report: Report{j.Lock, sig}, Txs: j.LockedTxs}
	}
	b := q.Block
	h := b.Header
	if !v.matches(h) || b.Round != v.Round || !n.transition(h, b.Txs) {
		return nil
	}
	switch q.Phase {
	case "prepare":
		l, ok := highest(n.active(), v, q.Reports)
		if !ok || l != nil && l.Header != h {
			return nil
		}
		if j.Choice != nil && *j.Choice != h || j.Lock != nil && j.Lock.Round == v.Round && j.Lock.Header != h {
			return nil
		}
		if n.id != v.leader() && !validSig(n.active(), v.leader(), msg("prepare", h, v.Round), b.Prepared[v.leader()]) {
			return nil
		}
		j.Choice = &h
		j.Txs = b.Txs
	case "commit":
		if !cert(n.active(), h, v.Round, b.Prepared, "prepare") || j.Lock != nil && j.Lock.Round == v.Round && j.Lock.Header != h {
			return nil
		}
		j.Lock = &Lock{h, v.Round, b.Prepared}
		j.LockedTxs = b.Txs
	default:
		return nil
	}
	if n.save(j) != nil {
		return nil
	}
	sig := n.sign(q, nil)
	if sig == nil {
		return nil
	}
	vote := Signed{n.id, q.Phase, v.Round, h, sig}
	n.observe(vote)
	for i := range n.clients {
		if i != n.id {
			go n.call(i, "/observe", vote, new(bool))
		}
	}
	reply := Reply{Signature: vote.Sig}
	if q.Phase == "commit" {
		reply.Share = drawShare(n.id, n.drawKey, h)
	}
	return reply
}

type Signed struct {
	ID     int
	Phase  string
	Round  int
	Header Header
	Sig    []byte
}
type Evidence struct{ First, Second Signed }

func (n *Node) observe(v Signed) bool {
	if v.Phase != "prepare" && v.Phase != "commit" || !n.view(v.Round).valid() || !n.view(v.Round).matches(v.Header) || !validSig(n.active(), v.ID, msg(v.Phase, v.Header, v.Round), v.Sig) {
		return false
	}
	key := fmt.Sprintf("%d/%d/%s/%d", v.Header.Height, v.Round, v.Phase, v.ID)
	if n.seen == nil {
		n.seen = map[string]Signed{}
	}
	if old, ok := n.seen[key]; ok {
		if old.Header != v.Header {
			if n.conflicts == nil {
				n.conflicts = map[string]Evidence{}
			}
			if len(n.conflicts) < 256 {
				n.isolate(v.ID)
				n.conflicts[key] = Evidence{old, v}
				_ = persist(filepath.Join(n.dir, hash(key)+".evidence"), n.conflicts[key])
			}
		}
	} else if len(n.seen) < 1024 {
		n.seen[key] = v
	}
	return true
}
func (n *Node) status() any {
	v := n.view(n.round())
	order := v.order()
	pairs := map[string][]int{}
	for _, e := range n.conflicts {
		a, b := hash(e.First.Header), hash(e.Second.Header)
		if a > b {
			a, b = b, a
		}
		key := fmt.Sprintf("%d/%d/%s/%s/%s", e.First.Header.Height, e.First.Round, e.First.Phase, a, b)
		pairs[key] = append(pairs[key], e.First.ID)
	}
	for k, ids := range pairs {
		if len(ids) < 2 {
			delete(pairs, k)
		} else {
			slices.Sort(ids)
		}
	}
	var last any
	if n.S.Height > 0 {
		var b Block
		if read(path(n.dir, n.S.Height), &b) == nil {
			first := View{n.net, b.Header.Parent, n.S.Height, 0}
			final := first
			final.Round = b.Round
			original, chosen := first.order(), final.order()
			var effective []int
			for _, id := range chosen {
				if b.Prepared[id] != nil && len(effective) < 4 {
					effective = append(effective, id)
				}
			}
			last = map[string]any{"height": n.S.Height, "originalCommittee": original[:4], "round": b.Round, "leader": chosen[0], "effectiveCommittee": effective, "prepareVotes": len(b.Prepared), "commitVotes": len(b.Votes)}
		}
	}
	var quarantined []int
	for i := range 6 {
		if n.blocked(i) {
			quarantined = append(quarantined, i)
		}
	}
	return map[string]any{"isolated": quarantined, "lastFinalized": last, "view": v, "leader": order[0], "committee": order[:4], "reserves": order[4:], "conflicts": n.conflicts, "suspectedCoordination": pairs}
}

func (n *Node) blocked(id int) bool { return id >= 0 && id < 6 && n.isolated.Load()&(1<<id) != 0 }
func (n *Node) isolate(id int) {
	if id < 0 || id >= 6 {
		return
	}
	n.guard.log.record("Conflicting votes • isolated", id)
	n.isolated.Or(1 << id)
	if id == n.id {
		_ = changeSafe(n.dir, true)
	}
	if n.mesh != nil {
		if s := n.mesh.direct(id); s != nil {
			go s.Close()
		}
	}
}
