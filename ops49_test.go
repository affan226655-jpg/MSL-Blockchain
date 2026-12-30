package main

import (
	"crypto/rand"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"msl.local/executor/internal/guard"
	"os"
	"testing"
)

func TestReview43(t *testing.T) {
	s, k, _ := livePo(t)
	id := s.Members[0].Account
	o := s.PoES.Operators[id]
	o.Banned = true
	key := hash("case")
	c := PoCase{Account: id, Offense: s.Height, Review: s.Reg.Now + poReview, Held: o.Reserve, Penalty: 1}
	s.PoES.Cases[key] = c
	p := PoProposal{Epoch: s.Version, Sequence: s.PoES.Sequence, Appeal43: &Appeal43{key, hash("request")}}
	for i := 1; i <= quor(len(s.Members)); i++ {
		p.Votes = append(p.Votes, Ballot5{s.Members[i].Admin, k[i].sign(p.message(s.Network))})
	}
	raw := enc(Item5{PoES: &p})
	if _, _, e := s.apply(raw, s.Height+1); e == nil {
		t.Fatal("disabled")
	}
	s.PoES.Policy.ReviewExtension43 = true
	n, _, e := s.apply(raw, s.Height+1)
	if e != nil || n.PoES.Cases[key].Review != c.Review+7*poDay || s.PoES.Cases[key] != c || !n.PoES.Operators[id].Banned {
		t.Fatal("extension", e)
	}
	if _, _, e = n.apply(raw, n.Height+1); e == nil {
		t.Fatal("replay")
	}
	p.Votes[0] = p.Votes[1]
	if _, e = s.appeal43(p); e == nil {
		t.Fatal("duplicate")
	}
	n.Reg.Now = c.Review
	n.closePo()
	if n.PoES.Cases[key].Final {
		t.Fatal("early")
	}
	n.Reg.Now += 7 * poDay
	n.closePo()
	if !n.PoES.Cases[key].Final || n.PoES.Operators[id].Slashed != 1 {
		t.Fatal("not enforced")
	}
	d := detector38{Samples: 32, Windows: map[string]uint64{id: 15}}
	rows := s.readiness43(d)["performance"].([]reliability43)
	if *rows[0].ScoreBPS != 8750 {
		t.Fatal("performance")
	}
}
func TestMirror49(t *testing.T) {
	var r Record111
	var cfg config12
	must(read("ops12/observer.json", &cfg))
	must(read("evidence/block140.json", &r))
	if networkIdentity(r.State)["active"].(map[string]any)["pin"] != cfg.Pin {
		t.Fatal("upstream pin")
	}
	w := watcher40{Network: cfg.Network, Pin: cfg.Pin, MirrorA: t.TempDir(), MirrorB: t.TempDir()}
	must(publish12(w.MirrorA, cfg, r))
	dir := t.TempDir()
	var h cm.SignedHeader
	must(cjson.Unmarshal(r.Header, &h))
	now := h.Time.Unix()
	if w.tick46(dir, now) == nil {
		t.Fatal("single mirror")
	}
	must(publish12(w.MirrorB, cfg, r))
	must(w.tick46(dir, now))
	var l guard.Lease
	must(read(dir+"/lease.json", &l))
	if !l.Valid(cfg.Network, cfg.Pin, now) || l.Valid(cfg.Network, cfg.Pin, now+15) {
		t.Fatal("lease expiry")
	}
	if w.tick46(dir, now+91) == nil {
		t.Fatal("stale")
	}
	must(read(dir+"/lease.json", &l))
	if l.Open {
		t.Fatal("paused")
	}
	l.Height++
	must(replaceSync(dir+"/lease.json", l))
	if w.tick46(dir, now) == nil {
		t.Fatal("rollback")
	}
	key := t.TempDir() + "/key"
	b := make([]byte, 32)
	_, e := rand.Read(b)
	must(e)
	must(os.WriteFile(key, b, 0600))
	repo := t.TempDir()
	v, e := vaultOpen49(repo, key, w)
	must(e)
	id, e := v.save(r)
	must(e)
	first, _ := os.ReadDir(repo)
	again, e := v.save(r)
	must(e)
	second, _ := os.ReadDir(repo)
	if id != again || len(first) != len(second) {
		t.Fatal("dedup")
	}
	dest := t.TempDir()
	must(v.restore(id, dest))
	x, e := current12(dest, cfg)
	must(e)
	if root11(x.State) != root11(r.State) || v.restore(id, dest) == nil {
		t.Fatal("restore")
	}
	b[0] ^= 1
	must(os.WriteFile(key, b, 0600))
	bad, e := vaultOpen49(repo, key, w)
	must(e)
	if _, e = bad.load(id); e == nil {
		t.Fatal("wrong key")
	}
	for _, f := range first {
		if f.Name() != id {
			must(os.WriteFile(repo+"/"+f.Name(), []byte("null"), 0600))
			break
		}
	}
	if _, e = v.load(id); e == nil {
		t.Fatal("damaged shard")
	}
}
