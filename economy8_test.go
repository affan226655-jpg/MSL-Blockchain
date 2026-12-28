package main

import (
	"context"
	"crypto/sha256"
	ab "github.com/cometbft/cometbft/abci/types"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	"testing"
	"time"
)

func step8(t *testing.T, s Snapshot5, age int64) Snapshot5 {
	a := App5{state: s}
	r := &ab.RequestFinalizeBlock{Height: s.Height + 1, Time: time.Unix(1000000+age, 0)}
	for _, v := range s.Members {
		d := sha256.Sum256(v.Validator)
		r.DecidedLastCommit.Votes = append(r.DecidedLastCommit.Votes, ab.VoteInfo{Validator: ab.Validator{Address: d[:20]}, BlockIdFlag: pb.BlockIDFlagCommit})
	}
	if _, e := a.FinalizeBlock(context.Background(), r); e != nil {
		t.Fatal("block", age, e)
	}
	if _, ok := a.pending.audit8(); !ok {
		t.Fatal("cap", age)
	}
	return a.pending
}
func TestCentury8(t *testing.T) {
	s, _, _ := fixture7()
	if n, ok := s.audit8(); !ok || n != 5*crore8 {
		t.Fatal("genesis")
	}
	s = step8(t, s, 0)
	s = step8(t, s, 0)
	for i := int64(1); i <= 1200; i++ {
		s = step8(t, s, i*year8/12)
		if i <= 36 && s.Eco.Vested > 0 {
			t.Fatal("early unlock")
		}
	}
	if s.Eco.Vested != 5*crore8 || s.Eco.Released != 35*crore8 || s.Eco.Funds["validator"] != 0 {
		t.Fatal("pools")
	}
	s = step8(t, s, 101*year8)
	s.Ledger.Accounts["bad"] = Account{"1", new(uint64)}
	if _, ok := s.audit8(); ok {
		t.Fatal("inflation accepted")
	}
}
func TestBands8(t *testing.T) {
	for y, w := range map[int64]uint64{5: 100, 10: 175, 20: 250, 30: 290, 50: 330, 75: 342, 100: 350} {
		n := schedule8(y*year8, false)
		if y == 75 {
			if n != 3425*crore8/100 {
				t.Fatal(y)
			}
		} else if n != w*crore8/10 {
			t.Fatal(y, n)
		}
	}
	for y, w := range map[int64]uint64{3: 0, 8: 100, 13: 225, 18: 350, 23: 450, 25: 500} {
		if schedule8(y*year8, true) != w*crore8/100 {
			t.Fatal(y)
		}
	}
	s, _, _ := fixture7()
	e := s.Eco
	e.Last = year8
	for volume, rate := range map[uint64]int{1: 1, 10000000: 3, 100000000: 5} {
		e.Yesterday = volume
		if e.rate8() != rate {
			t.Fatal(rate)
		}
	}
	e.Emergency = true
	if e.rate8() != 0 {
		t.Fatal("emergency")
	}
	e.Emergency = false
	e.Funds["validator"] = 0
	if e.rate8() != 0 {
		t.Fatal("reserve")
	}
}
func TestGovernance8(t *testing.T) {
	s, k, m := fixture7()
	s = step8(t, s, 0)
	s = step8(t, s, 0)
	sign := func(p Plan8) Plan8 {
		for i := range 3 {
			p.Votes = append(p.Votes, Ballot5{s.Members[i].Admin, k[i].sign(p.msg(s.Network))})
		}
		return p
	}
	for _, pool := range []string{"team", "teamLocked", "validator", "future", "unknown"} {
		if _, _, e := s.plan8(sign(Plan8{Seq: 1, Pool: pool, To: m.Account, Amount: 1})); e == nil {
			t.Fatal(pool)
		}
	}
	p := sign(Plan8{Seq: 1, Pool: "community", To: m.Account, Amount: 100})
	q := p
	q.Votes = q.Votes[:2]
	if _, _, e := s.plan8(q); e == nil {
		t.Fatal("minority")
	}
	next, _, e := s.plan8(p)
	must(e)
	next = step8(t, next, 172799)
	if account(next.Ledger, m.Account).Balance != "0" {
		t.Fatal("timelock")
	}
	next = step8(t, next, 172800)
	if account(next.Ledger, m.Account).Balance != "100" {
		t.Fatal("payment")
	}
	if _, _, e := next.plan8(p); e == nil {
		t.Fatal("replay")
	}
}
func TestReserve8(t *testing.T) {
	s, _, _ := fixture7()
	s = step8(t, s, 0)
	s = step8(t, s, 0)
	s = step8(t, s, 100*year8)
	s.Eco.Funds["community"] -= 500000 * unit8
	s.Eco.Funds["future"] += 500000 * unit8
	s = step8(t, s, 101*year8)
	if s.Eco.Draw != 300000*unit8 {
		t.Fatal("reserve cap")
	}
	s = step8(t, s, 102*year8)
	if s.Eco.Draw != 500000*unit8 || s.Eco.Funds["future"] != 0 {
		t.Fatal("reserve exhaustion")
	}
}
func TestActivity8(t *testing.T) {
	var s Snapshot5
	for range 5 {
		s.History = append(s.History, Payment5{From: "a", To: "b", Amount: "1"}, Payment5{From: "b", To: "a", Amount: "1"})
	}
	if s.signals8()["score"].(int) != 80 {
		t.Fatal("round trips")
	}
}
func TestGenesisClock8(t *testing.T) {
	s, _, _ := fixture7()
	s = step8(t, s, 0)
	s = step8(t, s, 10*year8)
	if s.Eco.Released != 0 || s.Eco.Vested != 0 {
		t.Fatal("genesis placeholder advanced vesting")
	}
}
