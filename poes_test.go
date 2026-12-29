package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	ab "github.com/cometbft/cometbft/abci/types"
	"net/http/httptest"
	"testing"
	"time"
)

func poPlan(s Snapshot5, k []VotingKey) PoProposal {
	q := PoProposal{Sequence: 1, Epoch: s.Version, At: 192, Owners: map[string]string{}, Tiers: map[string]uint32{}, Policy: PoPolicy{Floor: 1000, Exposure: 1, Enforcement: 9000, Value: 10000, Slash: 5000, Manifest: hash("rehearsal"), CodeHash: hash("test binary")}}
	for _, m := range s.Members {
		q.Owners[m.Account] = hash(m.Account)
		q.Tiers[m.Account] = 2
	}
	for i := range quor(len(s.Members)) {
		q.Votes = append(q.Votes, Ballot5{s.Members[i].Admin, k[i].sign(q.message(s.Network))})
	}
	return q
}
func livePo(t *testing.T) (Snapshot5, []VotingKey, Founder) {
	t.Helper()
	s, k, m := fixture7()
	q := poPlan(s, k)
	n, _, e := s.apply(enc(Item5{PoES: &q}), 1)
	if e != nil || n.poLive() || s.PoES != nil {
		t.Fatal("schedule")
	}
	for h := int64(1); h <= 193; h++ {
		n = step8(t, n, h*86400)
		if (h >= 192) != n.poLive() {
			t.Fatal("wrong boundary")
		}
	}
	return n, k, m
}
func TestPoGovernance(t *testing.T) {
	s, k, _ := fixture7()
	q := poPlan(s, k)
	for i := 0; i < 6; i++ {
		p := poPlan(s, k)
		switch i {
		case 0:
			p.Votes = p.Votes[:2]
		case 1:
			p.Votes[1] = p.Votes[0]
		case 2:
			p.Policy.Floor++
		case 3:
			p.At = 1
		case 4:
			p.Owners[s.Members[0].Account] = p.Owners[s.Members[1].Account]
		case 5:
			p.Tiers[s.Members[0].Account] = 9
		}
		if _, _, e := s.apply(enc(Item5{PoES: &p}), 1); e == nil {
			t.Fatal("invalid plan", i)
		}
	}
	if _, _, e := s.apply(enc(Item5{PoES: &q, Transfer: &Transfer{}}), 1); e == nil {
		t.Fatal("mixed")
	}
	s.Network = hash("other")
	if _, _, e := s.apply(enc(Item5{PoES: &q}), 1); e == nil {
		t.Fatal("wrong chain")
	}
}
func TestPoLedger(t *testing.T) {
	s, k, _ := livePo(t)
	m := s.Members[0]
	o := s.PoES.Operators[m.Account]
	if o.Reserve == 0 || o.Earned <= o.Reserve || len(o.Lots) != 2 {
		t.Fatal(o)
	}
	if _, _, e := s.proposePo(poPlan(s, k)); e == nil {
		t.Fatal("replay")
	}
	root := root11(s)
	n := step8(t, s, 400*86400)
	if root11(s) != root || n.PoES.Operators[m.Account].Released == 0 || !valid8(n) {
		t.Fatal("release or mutation")
	}
	if _, ok := n.audit8(); !ok {
		t.Fatal("supply")
	}
	raw, e := encode9(n, 3)
	if e != nil {
		t.Fatal(e)
	}
	var restored Snapshot5
	must(decode9(raw, &restored))
	if root11(restored) != root11(n) {
		t.Fatal("restart")
	}
	db, e := open9(t.TempDir()+"/po", true)
	if e != nil {
		t.Fatal(e)
	}
	defer db.close()
	must(db.commit(n, raw, true))
	reloaded, e := db.load(n.Network)
	if e != nil {
		t.Fatal(e)
	}
	if root11(reloaded) != root11(n) {
		t.Fatal("rocks")
	}
	a := App5{state: n}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/v37/poes", nil))
	if w.Code != 200 || !json.Valid(w.Body.Bytes()) || !bytes.Contains(w.Body.Bytes(), []byte(`"active":true`)) {
		t.Fatal("status")
	}
	n.PoES.Operators[m.Account].Reserve++
	if valid8(n) {
		t.Fatal("reserve corruption")
	}
}
func TestPoEvidence(t *testing.T) {
	s, _, _ := livePo(t)
	id := s.Members[0].Account
	o := s.PoES.Operators[id]
	key, _ := hex.DecodeString(o.Key)
	amount := o.Reserve
	now := s.Reg.Now
	ev := ab.Misbehavior{Type: ab.MisbehaviorType_DUPLICATE_VOTE, Validator: ab.Validator{Address: key, Power: 1}, Height: 194, Time: time.Unix(now, 0)}
	apply := func(s Snapshot5, at int64, events ...ab.Misbehavior) Snapshot5 {
		a := App5{state: s}
		_, e := a.FinalizeBlock(context.Background(), &ab.RequestFinalizeBlock{Time: time.Unix(at, 0), Misbehavior: events, Height: s.Height + 1})
		if e != nil {
			t.Fatal(e)
		}
		return a.pending
	}
	s = apply(s, now+1)
	stale := ev
	stale.Time = time.Unix(now-poAge, 0)
	rejected := apply(s, now+2, stale)
	if len(rejected.PoES.Cases) > 0 || rejected.PoES.Operators[id].Slashed != 0 {
		t.Fatal("stale")
	}
	n := apply(s, now+2, ev, ev)
	if len(n.PoES.Cases) != 1 || !n.PoES.Operators[id].Banned || n.PoES.Operators[id].Slashed != 0 {
		t.Fatal("hold")
	}
	treasury := n.Eco.Funds["treasury"]
	n = apply(n, now+poReview+2, ev)
	n = apply(n, now+poReview+3, ev)
	if n.PoES.Operators[id].Slashed != amount/2 || n.Eco.Funds["treasury"] != treasury+amount/2 || !valid8(n) {
		t.Fatal("slash or replay")
	}
}
func TestPoRisk(t *testing.T) {
	p := PoPolicy{Exposure: 3000000, Slash: 10000, Enforcement: 9000, Value: 10000}
	for _, n := range []int{31, 100, 301} {
		a := make([]uint64, n)
		for i := range a {
			a[i] = 144000
		}
		r := poRisk(a, p)
		t.Log(n, r)
		if r.Quorum != quor(n) || !r.BelowTarget || n == 301 && r.MinLoss != 13089600 {
			t.Fatal(r)
		}
		p.Value = 0
		if poRisk(a, p).MinLoss != 0 {
			t.Fatal("collapse")
		}
		p.Value = 10000
	}
}
func TestPoExit(t *testing.T) {
	s, k, m := livePo(t)
	s.Height = 255
	s.Reg.Queue = map[string]Candidate7{hash(m): {Member: m, Last: s.Reg.Now, Start: s.Reg.Now - 100*poDay, Count: 9999}}
	c := Change5{Epoch: s.Version, Add: true, Member: m, Review: hash("independent")}
	n, _, e := s.apply(sign7(s, k, c), 256)
	if e != nil {
		t.Fatal(e)
	}
	n.WaitUntil = 0
	c.Epoch = n.Version
	c.Review = ""
	if _, _, e = n.apply(sign7(n, k, c), 256); e == nil {
		t.Fatal("probation bypass")
	}
	o := n.PoES.Operators[m.Account]
	o.Observed -= 91 * poDay
	n.Eco.Funds["security"] -= 1000
	o.earn(1000, n.PoES.Sequence, 255, n.Reg.Now)
	if !valid8(n) {
		t.Fatal("observer accounting")
	}
	if _, _, e = n.apply(sign7(n, k, c), 255); e == nil {
		t.Fatal("boundary")
	}
	n, _, e = n.apply(sign7(n, k, c), 256)
	if e != nil {
		t.Fatal(e)
	}
	n.WaitUntil = 0
	out := Change5{Epoch: n.Version, Member: s.Members[0]}
	if _, _, e = n.apply(sign7(n, k, out), 320); e == nil {
		t.Fatal("three out of five")
	}
	for i := range 4 {
		out.Votes = append(out.Votes, Ballot5{n.Members[i].Admin, k[i].sign(out.message(n.Network))})
	}
	n, _, e = n.apply(enc(Item5{Change: &out}), 320)
	if e != nil {
		t.Fatal(e)
	}
	x := n.PoES.Operators[out.Member.Account]
	if x.Exit != s.Reg.Now+poExit || x.End != 322 {
		t.Fatal("exit")
	}
}
func TestPoSignalsAndMigration(t *testing.T) {
	a, b := PoSignal{Owner: hash("a"), ISP: hash("isp")}, PoSignal{Owner: hash("b"), ISP: hash("isp")}
	x, e := poAlerts([]PoSignal{a, b})
	if e != nil || len(x) != 1 || x[0].Signal != "isp" {
		t.Fatal(x, e)
	}
	if _, e = poAlerts([]PoSignal{a, a}); e == nil {
		t.Fatal("duplicate")
	}
	s, k, m := fixture7()
	c := Candidate7{Member: m, Review: hash("standby")}
	s.Reg.Queue = map[string]Candidate7{hash(m): c}
	q := poPlan(s, k)
	n, _, e := s.proposePo(q)
	if e != nil {
		t.Fatal(e)
	}
	n.Reg.Now = 99 * poDay
	n.beginPo(&ab.RequestFinalizeBlock{Height: q.At})
	if !n.poObserver(c) || n.PoES.Operators[m.Account].Observed != n.Reg.Now {
		t.Fatal("standby migration")
	}
	c.Review = hash("changed")
	if n.poObserver(c) {
		t.Fatal("owner substitution")
	}
}

func TestPoPolicyTransition(t *testing.T) {
	s, k, _ := livePo(t)
	id := s.Members[0].Account
	prev := s.PoES.Operators[id].Lots[0]
	q := poPlan(s, k)
	q.Sequence = 2
	q.At = 384
	q.Tiers[id] = 4
	q.Votes = nil
	for i := range quor(len(s.Members)) {
		q.Votes = append(q.Votes, Ballot5{s.Members[i].Admin, k[i].sign(q.message(s.Network))})
	}
	n, _, e := s.proposePo(q)
	if e != nil {
		t.Fatal(e)
	}
	n.beginPo(&ab.RequestFinalizeBlock{Height: q.At})
	o := n.PoES.Operators[id]
	if o.Lots[0] != prev || o.Tier != 4 || n.PoES.floor(o) != 2*q.Policy.Floor || n.riskPo().Level < 3 {
		t.Fatal("prospective policy")
	}
	if !n.restrictPo(Item5{Pay: &Action15{Kind: "mandate"}}) || n.restrictPo(Item5{Transfer: &Transfer{Value: "1"}}) {
		t.Fatal("risk gate")
	}
	for _, m := range n.Members[:2] {
		n.PoES.Operators[m.Account].Banned = true
	}
	if n.riskPo().Level != 5 {
		t.Fatal("emergency")
	}
}
