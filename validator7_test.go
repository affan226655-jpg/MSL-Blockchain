package main

import (
	"context"
	"crypto/sha256"
	ab "github.com/cometbft/cometbft/abci/types"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	"testing"
)

func fixture7() (Snapshot5, []VotingKey, Founder) {
	var f Founding
	var ks []VotingKey
	for range 5 {
		var g Genesis
		k := addKey(&g, false)
		ks = append(ks, k)
		m := Founder{Admin: g.Keys[0], PQ: g.PQ[0], Validator: random(32), Exchange: random(96), Account: "p5" + b64(random(32))}
		m.Signature = k.sign(m.message())
		f.Members = append(f.Members, m)
	}
	other := f.Members[4]
	f.Members = f.Members[:4]
	s := start5(f)
	s.Reg.Now = 700000
	return s, ks, other
}
func sign7(s Snapshot5, k []VotingKey, c Change5) []byte {
	for i := range 3 {
		c.Votes = append(c.Votes, Ballot5{s.Members[i].Admin, k[i].sign(c.message(s.Network))})
	}
	return enc(Item5{Change: &c})
}
func TestCandidate7(t *testing.T) {
	s, k, m := fixture7()
	id := hash(m)
	p := Pulse7{Member: m, Height: 1}
	p.Signature = k[4].sign(p.message(s.Network))
	s, _, e := s.pulse7(p, 2)
	must(e)
	if _, _, e := s.pulse7(p, 3); e == nil {
		t.Fatal("duplicate heartbeat")
	}
	c := Change5{Add: true, Member: m, Review: hash("operator")}
	if _, _, e := s.apply(sign7(s, k, c), 3); e == nil {
		t.Fatal("early")
	}
	for i := int64(2); i <= 29; i++ {
		s.Reg.Now += 21600
		p.Height = i
		p.Signature = k[4].sign(p.message(s.Network))
		s, _, e = s.pulse7(p, i+1)
		must(e)
	}
	if s.best7() != "" {
		t.Fatal("unreviewed")
	}
	s, _, e = s.apply(sign7(s, k, c), 31)
	must(e)
	if s.best7() != id {
		t.Fatal("not selected")
	}
	old := s.Members[3]
	change := Change5{Epoch: 1, Member: old, Swap: id}
	raw := sign7(s, k, change)
	if _, _, e = s.apply(raw, 35); e == nil {
		t.Fatal("healthy removed by swap")
	}
	s.Reg.Stats = map[string]Record7{old.Account: {Missed: 5, Since: s.Reg.Now - 901}}
	s.Height = 34
	a := App5{state: s}
	out, e := a.FinalizeBlock(context.Background(), &ab.RequestFinalizeBlock{Height: 35, Txs: [][]byte{raw}})
	must(e)
	if len(out.ValidatorUpdates) != 2 || len(a.pending.Members) != 4 || a.pending.Members[3].Account != m.Account || a.pending.Version != 2 {
		t.Fatal("swap failed")
	}
	if _, _, e = a.pending.apply(raw, 39); e == nil {
		t.Fatal("stale votes")
	}
}
func TestRewards7(t *testing.T) {
	s, _, m := fixture7()
	s.Reg.Queue = map[string]Candidate7{hash(m): {Member: m, Start: 1, Last: 700000, Count: 29, Review: hash("owner")}}
	r := &ab.RequestFinalizeBlock{Height: 2}
	for _, v := range s.Members[:3] {
		id := sha256.Sum256(v.Validator)
		r.DecidedLastCommit.Votes = append(r.DecidedLastCommit.Votes, ab.VoteInfo{Validator: ab.Validator{Address: id[:20]}, BlockIdFlag: pb.BlockIDFlagCommit})
	}
	next := s
	next.begin7(r)
	next.Ledger.Burn += 100
	next.pay8(s, r)
	g := next.Reg
	if g.Fees != 100 || g.Active != 45 || g.Standby != 5 || g.Development != 10 || g.Reserve != 5 || g.Security != 7 || g.Burned != 0 || g.Pending != 0 || account(next.Ledger, m.Account).Balance != "5" || g.Stats[s.Members[3].Account].Earned != 0 || account(s.Ledger, m.Account).Balance != "0" {
		t.Log(g.Fees, g.Active, g.Standby, g.Development, g.Reserve, g.Security, g.Burned, g.Pending, account(next.Ledger, m.Account).Balance, g.Stats[s.Members[3].Account].Earned, account(s.Ledger, m.Account).Balance)
		t.Fatal("fee split")
	}
}
