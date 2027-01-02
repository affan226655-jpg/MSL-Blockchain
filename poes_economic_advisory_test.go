package main

import (
	"bytes"
	"slices"
	"testing"
)

func TestPoEconomicAdvisoryInactive(t *testing.T) {
	s, _, _ := fixture7()
	a := s.economicAdvisoryPo()
	if a.Active || !a.AdvisoryOnly || !a.OwnershipUnverified || len(a.Scenarios) != 0 || a.LocalEconomicGatePassed || !slices.Contains(a.LocalEconomicGateBlockers, "poes_inactive") {
		t.Fatal(a)
	}
}

func TestPoEconomicAdvisoryStress(t *testing.T) {
	s, _, _ := livePo(t)
	s.PoES = s.PoES.copy()
	// Deliberately synthetic balances. This is a reporting fixture, not an
	// accepted ledger state. A recent and a mature lot do not enter the
	// conservative pre-offense calculation.
	s.PoES.Policy.Exposure = 300000
	s.PoES.Policy.Enforcement = 10000
	s.PoES.Policy.Value = 10000
	s.PoES.Policy.Slash = 10000
	for _, m := range s.Members {
		o := s.PoES.Operators[m.Account]
		o.Reserve = 900000
		o.Lots = []PoLot{
			{Last: s.Height - 1, Unlock: s.Reg.Now + 1, Amount: 800000},
			{Last: s.Height, Unlock: s.Reg.Now + 1, Amount: 50000},
			{Last: s.Height - 1, Unlock: s.Reg.Now, Amount: 50000},
		}
	}
	before := enc(s)
	a := s.economicAdvisoryPo()
	if !bytes.Equal(before, enc(s)) {
		t.Fatal("report altered state")
	}
	n := len(s.Members)
	if !a.Active || !a.AdvisoryOnly || !a.OwnershipUnverified || a.KnownOwnerGroups != n || a.UnknownOwnerSeats != 0 || a.GroupsToIntersection != a.Intersection || a.GroupsToBlock != a.Blocking || a.SingleDeclaredGroupCanBlock || a.TotalActiveReserve != uint64(n)*900000 || a.ConservativePreOffenseReserve != uint64(n)*800000 {
		t.Fatal(a)
	}
	v := a.Scenarios
	if len(v) != 5 || v[0].ModeledLoss != uint64(a.Intersection)*800000 || v[0].BelowTarget || v[1].ModeledLoss != v[0].ModeledLoss/4 || !v[1].BelowTarget || v[2].Target != 2*v[1].Target || !v[2].BelowTarget || v[3].ModeledLoss != 0 || v[4].ModeledLoss != 0 || !v[3].BelowTarget || !v[4].BelowTarget {
		t.Fatal(v)
	}
	if a.LocalEconomicGatePassed || !a.ExternalReviewRequired || !slices.Contains(a.LocalEconomicGateBlockers, "economic_shock_target") {
		t.Fatal("shock gate did not fail", a)
	}
	s.PoES.Policy.Exposure = 10000
	passed := s.economicAdvisoryPo()
	if !passed.LocalEconomicGatePassed || len(passed.LocalEconomicGateBlockers) != 0 || !passed.ExternalReviewRequired {
		t.Fatal("strong synthetic scenario should pass local gate only", passed)
	}
	s.PoES.Policy.Floor = 1000000
	floor := s.economicAdvisoryPo()
	if floor.LocalEconomicGatePassed || !slices.Contains(floor.LocalEconomicGateBlockers, "reserve_below_floor") {
		t.Fatal("floor gate did not fail", floor)
	}
	// Concentration and missing ownership. In real governance repeated owner
	// commitments are rejected; this is a stress scenario for imported or
	// incomplete evidence and not an assertion of actual collusion.
	shared := s.PoES.Operators[s.Members[0].Account].Owner
	s.PoES.Operators[s.Members[1].Account].Owner = shared
	delete(s.PoES.Operators, s.Members[2].Account)
	b := s.economicAdvisoryPo()
	if b.LocalEconomicGatePassed || !slices.Contains(b.LocalEconomicGateBlockers, "unknown_ownership") || !slices.Contains(b.LocalEconomicGateBlockers, "ownership_concentration") || !slices.Contains(b.LocalEconomicGateBlockers, "unready_validator") || b.LargestDeclaredGroup != 2 || b.UnknownOwnerSeats != 1 || b.WorstCaseGroupWithUnknown != 3 || b.UnreadySeats != 1 || b.GroupsToBlock != 1 || !b.UnresolvedOwnershipCanBlock || b.ConservativePreOffenseReserve >= a.ConservativePreOffenseReserve {
		t.Fatal(b)
	}
	t.Logf("independent declarations: seats=%d blocking=%d intersection=%d scenarios=%+v; concentrated+unknown=%d seats", n, a.Blocking, a.Intersection, v, b.WorstCaseGroupWithUnknown)
}

func TestPoEconomicRewardTierAccounting(t *testing.T) {
	const amount uint64 = 10001
	want := []uint64{10001, 9500, 8000, 7000, 10001}
	days := []int64{365, 180, 180, 90, 365}
	for tier := range want {
		o := PoOperator{Tier: uint32(tier)}
		now := int64(10 * poDay)
		paid := o.earn(amount, 1, 100, now)
		if o.Reserve != want[tier] || paid+o.Reserve != amount || o.Earned != amount || len(o.Lots) != 1 || o.Lots[0].Unlock != now+(1+days[tier])*poDay {
			t.Fatal(tier, o, paid)
		}
		o.earn(amount, 1, 101, now+1)
		if len(o.Lots) != 1 || o.Lots[0].Last != 101 || o.Reserve != 2*want[tier] {
			t.Fatal("same day bucket", tier, o)
		}
		o.earn(amount, 2, 102, now+1)
		if len(o.Lots) != 2 || o.Lots[1].Version != 2 || o.Reserve != 3*want[tier] {
			t.Fatal("policy-version isolation", tier, o)
		}
	}
}

func TestPoEconomicCorrelationSignals(t *testing.T) {
	// Shared infrastructure creates operational risk; it is not evidence of
	// collusion or a reason to change rewards or slash.
	ownerA, ownerB, ownerC := hash("owner-a"), hash("owner-b"), hash("owner-c")
	router, host := hash("router"), hash("host")
	rows := []PoSignal{
		{Owner: ownerA, Router: router, Hosting: host},
		{Owner: ownerB, Router: router, Hosting: host},
		{Owner: ownerC, Hosting: host},
	}
	got, err := poAlerts(rows)
	if err != nil || len(got) != 2 || got[0].Signal != "hosting" || len(got[0].Owners) != 3 || got[1].Signal != "router" || len(got[1].Owners) != 2 {
		t.Fatal(got, err)
	}
	if _, err := poAlerts(append(rows, PoSignal{Owner: ownerA})); err == nil {
		t.Fatal("duplicate owner accepted")
	}
}
