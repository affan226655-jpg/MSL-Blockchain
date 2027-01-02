package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	ab "github.com/cometbft/cometbft/abci/types"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
)

func assertMinCommittee11(t *testing.T, s Snapshot5) {
	t.Helper()
	if s.Plan.Count > resilientCap11(len(s.Members)) || s.Ledger.Shards != s.Plan.Count {
		t.Fatal("layout exceeds roster cap", len(s.Members), s.Plan.Count)
	}
	for _, g := range s.groups11() {
		if len(g) < prepareCommitteeMin11 || quor(len(g)) > len(g)-1 {
			t.Fatal("committee cannot tolerate one unavailable member", len(g))
		}
	}
}

func TestResilientCommitteeBounds11(t *testing.T) {
	for n := 4; n <= 32; n++ {
		s := Snapshot5{Network: hash("resilience bounds"), Plan: &Plan11{Count: 8, Revision: 1}, Members: make([]Founder, n), PoES: &PoState{Since: 1, Sequence: 1, Policy: PoPolicy{ResilientCommittees11: true}}}
		for i := range s.Members {
			s.Members[i].Duty = random(32)
		}
		expected := 1
		switch {
		case n >= 32:
			expected = 8
		case n >= 16:
			expected = 4
		case n >= 8:
			expected = 2
		}
		s.advance11(s, 1)
		if s.Plan.Count != expected || s.Plan.Revision != 1+boolIntResilient11(expected != 8) {
			t.Fatal("forced cap", n, s.Plan)
		}
		assertMinCommittee11(t, s)
		for h := int64(2); h <= 20; h++ {
			for range 32 {
				s.History = append(s.History, Payment5{Height: h})
			}
			s.advance11(s, h)
			assertMinCommittee11(t, s)
		}
		if s.Plan.Count != expected {
			t.Fatal("unlimited load exceeded cap", n, s.Plan)
		}
	}
	// Eight validators have only two safe committees of four. The
	// historical code split to four; the disabled option still does.
	s := Snapshot5{Network: "legacy", Plan: &Plan11{Count: 2}, Members: make([]Founder, 8)}
	for i := range s.Members {
		s.Members[i].Duty = random(32)
	}
	for h := int64(1); h <= 4; h++ {
		s.History = append(s.History, Payment5{Height: h})
		s.advance11(s, h)
	}
	if s.Plan.Count != 4 || bytes.Contains(enc(PoPolicy{}), []byte("ResilientCommittees11")) {
		t.Fatal("legacy layout or encoding changed")
	}
	prev := s
	s.PoES = &PoState{Since: 1, Sequence: 1, Policy: PoPolicy{ResilientCommittees11: true}}
	s.advance11(prev, 5)
	if s.Plan.Count != 2 || s.Plan.Revision != prev.Plan.Revision+1 || s.Plan.Load != 0 || s.Plan.Recent != ([8]int{}) {
		t.Fatal("forced merge or stale load on policy transition")
	}
	// A subsequently grown roster may split again after enough load.
	prev = s
	for range 8 {
		s.Members = append(s.Members, Founder{Duty: random(32)})
	}
	s.Version++
	for h := int64(6); h <= 9; h++ {
		s.History = append(s.History, Payment5{Height: h})
		s.advance11(prev, h)
		prev = s
	}
	if s.Plan.Count != 4 {
		t.Fatal("load split not restored after roster growth")
	}
	assertMinCommittee11(t, s)
	for h := int64(10); h <= 33; h++ {
		s.advance11(s, h)
	}
	if s.Plan.Count != 2 {
		t.Fatal("idle merge should preserve two lanes if supported")
	}
}

func boolIntResilient11(b bool) int {
	if b {
		return 1
	}
	return 0
}

func signPolicyResilience11(s Snapshot5, keys []VotingKey, q *PoProposal) {
	q.Votes = nil
	for i := range quor(len(s.Members)) {
		q.Votes = append(q.Votes, Ballot5{s.Members[i].Admin, keys[i].sign(q.message(s.Network))})
	}
}

func TestResilientCommitteeGovernance11(t *testing.T) {
	l := newLab15()
	s := start5(Founding{Charter: Charter{Members: l.s.Members[:4]}})
	if s.Plan.Count != 2 {
		t.Fatal("genesis changed")
	}
	q := poPlan(s, l.admins)
	q.Policy.ResilientCommittees11 = true
	if _, _, e := s.apply(enc(Item5{PoES: &q}), 1); e == nil {
		t.Fatal("old signatures authorized new policy")
	}
	signPolicyResilience11(s, l.admins, &q)
	weak := q
	weak.Votes = weak.Votes[:len(weak.Votes)-1]
	if _, _, e := s.apply(enc(Item5{PoES: &weak}), 1); e == nil {
		t.Fatal("policy without quorum")
	}
	next, _, e := s.apply(enc(Item5{PoES: &q}), 1)
	if e != nil || next.resilientCommittees11() {
		t.Fatal("early policy activation", e)
	}
	for h := int64(1); h <= q.At; h++ {
		next = step8(t, next, h*86400)
		if h < q.At && (next.resilientCommittees11() || next.Plan.Count != 2) {
			t.Fatal("legacy layout changed before activation")
		}
	}
	if !next.resilientCommittees11() || next.Plan.Count != 1 || next.Network != s.Network {
		t.Fatal("activation did not merge to safe roster")
	}
	assertMinCommittee11(t, next)
	a := &App5{state: next}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/v11/shards", nil))
	var report map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || report["minPrepareCommittee"] != float64(4) || report["maxResilientLanes"] != float64(1) {
		t.Fatal("active resilience status")
	}
	off := q
	off.Policy.ResilientCommittees11 = false
	off.Sequence++
	off.At += 3 * poEpoch
	signPolicyResilience11(next, l.admins, &off)
	next, _, e = next.apply(enc(Item5{PoES: &off}), next.Height+1)
	if e != nil || !next.resilientCommittees11() {
		t.Fatal("early opt-out", e)
	}
	for h := next.Height + 1; h <= off.At; h++ {
		next = step8(t, next, h*86400)
		if h < off.At && (!next.resilientCommittees11() || next.Plan.Count != 1) {
			t.Fatal("layout changed before opted-out boundary")
		}
	}
	if next.resilientCommittees11() || next.Plan.Count != 2 || next.Network != s.Network {
		t.Fatal("governed opt-out did not restore historical minimum")
	}
}

func TestResilientRosterShrink11(t *testing.T) {
	l := newLab15()
	s := l.s
	q := poPlan(s, l.admins)
	q.Policy.ResilientCommittees11 = true
	signPolicyResilience11(s, l.admins, &q)
	next, _, e := s.apply(enc(Item5{PoES: &q}), 1)
	must(e)
	for h := int64(1); h <= 255; h++ {
		next = step8(t, next, h*86400)
	}
	if next.Plan.Count != 2 || !next.resilientCommittees11() {
		t.Fatal("safe two-lane precondition")
	}
	c := Change5{Epoch: next.Version, Member: next.Members[7]}
	for i := range quor(len(next.Members)) {
		c.Votes = append(c.Votes, Ballot5{next.Members[i].Admin, l.admins[i].sign(c.message(next.Network))})
	}
	r := &ab.RequestFinalizeBlock{Height: 256, Txs: [][]byte{enc(Item5{Change: &c})}, Time: time.Unix(1000000+256*86400, 0)}
	for _, v := range next.Members {
		d := sha256.Sum256(v.Validator)
		r.DecidedLastCommit.Votes = append(r.DecidedLastCommit.Votes, ab.VoteInfo{Validator: ab.Validator{Address: d[:20]}, BlockIdFlag: pb.BlockIDFlagCommit})
	}
	app := App5{state: next}
	out, e := app.FinalizeBlock(context.Background(), r)
	if e != nil || len(out.TxResults) != 1 || out.TxResults[0].Code != 0 || len(app.pending.Members) != 7 || app.pending.Network != next.Network || app.pending.Plan.Count != 1 || app.pending.Plan.Revision != next.Plan.Revision+1 || !valid8(app.pending) {
		t.Fatal("signed removal did not force safe merge", e)
	}
	assertMinCommittee11(t, app.pending)
}

func TestResilientSingleLaneOffline11(t *testing.T) {
	s, keys, m := fullFixture11(t)
	s.Members = s.Members[:4]
	keys = keys[:4]
	s.Plan = &Plan11{Count: 2, Revision: 1}
	s.Ledger.Shards = 2
	s.PoES = nil // old committed, default-disabled mode
	// Cross-lane fixture requires both two-member committees.
	if lane11(m.Transfer.From, 2) == lane11(m.Transfer.To, 2) {
		t.Fatal("cross-lane fixture")
	}
	m.Certificate = &Cert11{Revision: s.Plan.Revision}
	for _, k := range keys {
		m.Certificate.Votes = append(m.Certificate.Votes, Ballot5{k[32:], ed25519.Sign(k, s.message11(m))})
	}
	if !s.check11(m) {
		t.Fatal("legacy certificate")
	}
	legacy := m
	legacy.Certificate = &Cert11{Revision: m.Certificate.Revision, Votes: append([]Ballot5(nil), m.Certificate.Votes...)}
	m.Certificate.Votes = m.Certificate.Votes[:3]
	if s.check11(m) {
		t.Fatal("legacy accepted partial two-person committee")
	}
	m.Certificate = nil
	raw := enc(m)
	old := s
	s.PoES = &PoState{Since: 1, Sequence: 1, Policy: PoPolicy{ResilientCommittees11: true}}
	s.advance11(old, 1)
	if s.Plan.Count != 1 || s.check11(legacy) {
		t.Fatal("merged layout or revision replay")
	}
	assertMinCommittee11(t, s)
	d := directory12{Network: s.Network}
	var servers []*httptest.Server
	for _, k := range keys {
		a := &App5{state: s, duty: k}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			a.ServeHTTP(w, r)
		}))
		t.Cleanup(server.Close)
		servers = append(servers, server)
		d.Peers = append(d.Peers, endpoint12{server.URL, b64(k[32:])})
	}
	servers[3].Close() // actual local endpoint unavailable
	path := filepath.Join(t.TempDir(), "directory.json")
	t.Setenv("MSL12_DIRECTORY", path)
	must(persist(path, d))
	a := &App5{state: s}
	out, e := a.collect11(raw)
	var got Item5
	if e != nil || json.Unmarshal(out, &got) != nil || got.Certificate == nil || got.Certificate.FullRoster || len(got.Certificate.Votes) != 3 || !s.check11(got) {
		t.Fatal("three live peers in one four-member committee", e)
	}
	before := hash(s)
	next, _, e := s.apply(out, 1)
	if e != nil || account(next.Ledger, m.Transfer.To).Balance != "125" || next.Ledger.Shards != 1 || hash(s) != before {
		t.Fatal("safe one-lane transfer", e)
	}
	if _, _, e = next.apply(out, 2); e == nil {
		t.Fatal("replay")
	}
	servers[2].Close()
	if _, e = a.collect11(raw); e == nil {
		t.Fatal("two live peers must not form a quorum")
	}
}
