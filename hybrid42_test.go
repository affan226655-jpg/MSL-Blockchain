package main

import (
	"bytes"
	"context"
	"encoding/json"
	ab "github.com/cometbft/cometbft/abci/types"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/share"
	"github.com/drand/kyber/sign/tbls"
	"net/http/httptest"
	"testing"
	"time"
)

func setup42(t *testing.T, msg []byte) (*Beacon42, []byte) {
	t.Helper()
	suite := bls.NewBLS12381Suite()
	scheme := tbls.NewThresholdSchemeOnG1(suite)
	secret := share.NewPriPoly(suite.G2(), quor(4), nil, suite.RandomStream())
	_, p := secret.Commit(nil).Info()
	b := &Beacon42{Participants: 4}
	for _, point := range p {
		buf, e := point.MarshalBinary()
		must(e)
		b.Draw = append(b.Draw, buf)
	}
	var parts [][]byte
	for _, k := range secret.Shares(4) {
		v, e := scheme.Sign(k, msg)
		must(e)
		parts = append(parts, v)
	}
	if _, e := b.combine(msg, parts[:2]); e == nil {
		t.Fatal("minority")
	}
	if _, e := b.combine(msg, [][]byte{parts[0], parts[0], parts[1]}); e == nil {
		t.Fatal("duplicate")
	}
	a, e := b.combine(msg, parts[:3])
	must(e)
	z, e := b.combine(msg, parts[1:])
	must(e)
	if !bytes.Equal(a, z) {
		t.Fatal("beacon disagrees")
	}
	return b, a
}
func TestGovernance42(t *testing.T) {
	s, k, _ := fixture7()
	q := poPlan(s, k)
	q.Policy.Beacon42, _ = setup42(t, []byte("test"))
	if _, _, e := s.proposePo(q); e == nil {
		t.Fatal("policy substitution")
	}
	q.Votes = nil
	for i := range 3 {
		q.Votes = append(q.Votes, Ballot5{s.Members[i].Admin, k[i].sign(q.message(s.Network))})
	}
	n, _, e := s.proposePo(q)
	must(e)
	if n.enabled42() {
		t.Fatal("early activation")
	}
	n.beginPo(&ab.RequestFinalizeBlock{Height: q.At})
	if !n.enabled42() {
		t.Fatal("activation")
	}
	q.Policy.Beacon42.Participants = 8
	if q.Policy.valid() {
		t.Fatal("bad polynomial")
	}
}
func TestRecovery42(t *testing.T) {
	s, k, m := livePo(t)
	s.Height = 255
	id := hash(m)
	s.Reg.Queue = map[string]Candidate7{id: {Member: m, Last: s.Reg.Now, Start: s.Reg.Now - 100*poDay, Count: 9999}}
	c := Change5{Epoch: s.Version, Member: m, Add: true, Review: hash("standby")}
	s, _, e := s.apply(sign7(s, k, c), 256)
	must(e)
	s.Height = 300
	o := s.PoES.Operators[m.Account]
	o.Observed -= 91 * poDay
	s.Eco.Funds["security"] -= 1000
	o.earn(1000, s.PoES.Sequence, 256, s.Reg.Now)
	b, seal := setup42(t, drawMessage42(s.Network, s.PoES.Sequence, s.Version, 320))
	s.PoES.Policy.Beacon42 = b
	c = Change5{Epoch: s.Version, Member: s.Members[3], Swap: id, Recovery42: &Recovery42{s.PoES.Sequence, 320, seal}}
	if s.best7() != id || !valid8(s) {
		t.Fatal("fixture")
	}
	if _, e := s.committee42(c); e != nil {
		t.Fatal("committee", e)
	}
	raw := sign7(s, k, c)
	var item Item5
	must(json.Unmarshal(raw, &item))
	for _, mutate := range []func(*Change5){
		func(x *Change5) { x.Recovery42.At += 64 }, func(x *Change5) { x.Epoch++ }, func(x *Change5) { x.Recovery42.Sequence++ },
		func(x *Change5) { x.Recovery42.Seal[0] ^= 1 }, func(x *Change5) { x.Votes[0].Signature[90] ^= 1 },
		func(x *Change5) { x.Votes[0].Signature[0] ^= 1 }, func(x *Change5) { x.Votes[2] = x.Votes[1] },
	} {
		var copy Item5
		must(json.Unmarshal(raw, &copy))
		mutate(copy.Change)
		if _, _, e := s.apply(enc(copy), 301); e == nil {
			t.Fatal("accepted altered authorization")
		}
	}
	n, u, e := s.apply(raw, 301)
	if e != nil || u != nil || n.PoES.Recovery42 == nil || s.PoES.Recovery42 != nil {
		t.Fatal("schedule", e)
	}
	if _, _, e = n.apply(raw, 302); e == nil {
		t.Fatal("duplicate")
	}
	if n.finish42(319) != nil {
		t.Fatal("early")
	}
	n.Height = 319
	var restored Snapshot5
	must(json.Unmarshal(enc(n), &restored))
	if restored.finish42(320) != nil || restored.PoES.Recovery42 != nil {
		t.Fatal("healthy validator removed")
	}
	if _, _, e = restored.apply(raw, 321); e == nil {
		t.Fatal("expired")
	}
	n.Reg.Stats[c.Member.Account] = Record7{Missed: 4, Since: n.Reg.Now - 1000}
	old := hash(n)
	var root []byte
	for range 2 {
		a := App5{state: n}
		result, e := a.FinalizeBlock(context.Background(), &ab.RequestFinalizeBlock{Height: 320, Time: time.Unix(n.Reg.Now+1, 0)})
		if e != nil {
			t.Fatal(e)
		}
		updates := result.ValidatorUpdates
		if len(updates) != 2 || updates[0].Power != 0 || updates[1].Power != 1 || a.pending.Version != n.Version+1 || a.pending.PoES.Recovery42 != nil || hash(n) != old || a.pending.Members[3].Account != m.Account || !valid8(a.pending) {
			t.Fatal("non-atomic replacement", updates, a.pending.Reg.Events)
		}
		if root != nil && !bytes.Equal(root, result.AppHash) {
			t.Fatal("nondeterministic")
		}
		root = result.AppHash
		if _, _, e := a.pending.apply(raw, 321); e == nil {
			t.Fatal("replayed")
		}
	}
}
func TestArchive42(t *testing.T) {
	var r Record111
	must(read("evidence/block140.json", &r))
	must(r.verify(network111, pin111))
	a := App5{state: r.State}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/v42/consensus", nil))
	if !bytes.Contains(w.Body.Bytes(), []byte(`"recoveryEnabled":false`)) || !bytes.Contains(w.Body.Bytes(), []byte(`"required":6`)) {
		t.Fatal(w.Body.String())
	}
}

func TestEight42(t *testing.T) {
	var r Record111
	must(read("evidence/block140.json", &r))
	s := r.State
	b, seal := setup42(t, drawMessage42(s.Network, 1, s.Version, 192))
	s.PoES = &PoState{Sequence: 1, Since: 1, Policy: PoPolicy{Beacon42: b, Floor: 1}, Operators: map[string]*PoOperator{}}
	for _, m := range s.Members {
		s.PoES.Operators[m.Account] = &PoOperator{Start: 1, Reserve: 1, Key: poKey(m)}
	}
	c := Change5{Epoch: s.Version, Member: s.Members[7], Swap: hash("candidate"), Recovery42: &Recovery42{1, 192, seal}}
	group, e := s.committee42(c)
	must(e)
	if len(group) != 3 || quor(len(s.Members)) != 6 {
		t.Fatal(group)
	}
	// Check the quorum gate separately from signature verification.
	for _, m := range s.Members[:7] {
		if m.Account != group[0] {
			c.Votes = append(c.Votes, Ballot5{Key: m.Admin})
		}
	}
	if s.authorize42(c, 141, false) {
		t.Fatal("missing committee approval")
	}
	for _, m := range s.Members[:7] {
		if m.Account == group[0] {
			c.Votes = append(c.Votes, Ballot5{Key: m.Admin})
		}
	}
	if !s.authorize42(c, 141, false) {
		t.Fatal("expected both quorums")
	}
	s.PoES.Operators[group[1]].Banned = true
	if s.authorize42(c, 141, false) {
		t.Fatal("banned vote")
	}
	s.Network = hash("other")
	if _, e = s.committee42(c); e == nil {
		t.Fatal("wrong chain")
	}
}
func TestModel42(t *testing.T) {
	s, _, _ := fixture7()
	d := detector38{Samples: 64, Windows: map[string]uint64{s.Members[0].Account: 255}}
	before := hash(s)
	if len(d.patterns42(s.Members)) != 1 {
		t.Fatal("missing alert")
	}
	d.Samples = 31
	if len(d.patterns42(s.Members)) != 0 || hash(s) != before {
		t.Fatal("unsafe monitor")
	}
}

func TestPinned42(t *testing.T) {
	s, k, _ := livePo(t)
	s.PoES.Policy.Beacon42, _ = setup42(t, []byte("checkpoint test"))
	w := watcher40{}
	if w.hybrid42(s) == nil {
		t.Fatal("unpinned")
	}
	w.HybridPin42 = operatorPin42(s)
	w.Approvals42 = t.TempDir()
	if w.hybrid42(s) == nil {
		t.Fatal("no endorsements")
	}
	var votes []Ballot5
	for i := range quor(len(s.Members)) {
		votes = append(votes, Ballot5{s.Members[i].Admin, k[i].sign(endorsement12(s))})
	}
	path := w.Approvals42 + "/" + root11(s) + ".json"
	must(persist(path, votes))
	must(w.hybrid42(s))
	votes[0].Signature[85] ^= 1
	w.Approvals42 = t.TempDir()
	path = w.Approvals42 + "/" + root11(s) + ".json"
	must(persist(path, votes))
	if w.hybrid42(s) == nil {
		t.Fatal("bad ML-DSA signature")
	}
	votes[0].Signature[85] ^= 1
	w.Approvals42 = t.TempDir()
	path = w.Approvals42 + "/" + root11(s) + ".json"
	must(persist(path, votes))
	s.PoES = nil
	if w.hybrid42(s) == nil {
		t.Fatal("downgrade")
	}
}
