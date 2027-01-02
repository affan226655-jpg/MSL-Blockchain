package main

import "sort"

// This is a local/reporting-only stress assessment of recorded PoES state.
// It neither changes consensus policy nor proves ownership, collusion or the
// real-world value/enforceability of reward reserves.
type poEconomicScenario struct {
	Name                          string
	EnforcementBPS, ValueBPS      uint32
	Exposure, Target, ModeledLoss uint64
	BelowTarget                   bool
}

type poEconomicAdvisory struct {
	Active, AdvisoryOnly, OwnershipUnverified                      bool
	LocalEconomicGatePassed, ExternalReviewRequired                bool
	LocalEconomicGateBlockers                                      []string
	Seats, Intersection, Blocking                                  int
	KnownOwnerGroups, UnknownOwnerSeats, LargestDeclaredGroup      int
	WorstCaseGroupWithUnknown, GroupsToIntersection, GroupsToBlock int
	SingleDeclaredGroupCanIntersect, SingleDeclaredGroupCanBlock   bool
	UnresolvedOwnershipCanIntersect, UnresolvedOwnershipCanBlock   bool
	UnreadySeats, BelowReserveFloorSeats                           int
	TotalActiveReserve, ConservativePreOffenseReserve              uint64
	PolicySlashBPS                                                 uint32
	Scenarios                                                      []poEconomicScenario
}

func poGroupsToSeats(groups []int, seats int) int {
	if seats <= 0 {
		return 0
	}
	remaining := seats
	for i, count := range groups {
		remaining -= count
		if remaining <= 0 {
			return i + 1
		}
	}
	return 0
}

func (s Snapshot5) economicAdvisoryPo() poEconomicAdvisory {
	a := poEconomicAdvisory{
		Active: s.poLive(), AdvisoryOnly: true, OwnershipUnverified: true,
		Seats: len(s.Members), Scenarios: []poEconomicScenario{},
		ExternalReviewRequired: true, LocalEconomicGateBlockers: []string{},
	}
	if !a.Active {
		a.LocalEconomicGateBlockers = append(a.LocalEconomicGateBlockers, "poes_inactive")
		return a
	}
	q := quor(a.Seats)
	a.Intersection, a.Blocking = 2*q-a.Seats, a.Seats-q+1
	p := s.PoES
	a.PolicySlashBPS = p.Policy.Slash
	owners := map[string]int{}
	reserves := make([]uint64, 0, a.Seats)
	for _, m := range s.Members {
		o := p.Operators[m.Account]
		if o == nil || !validReview7(o.Owner) {
			a.UnknownOwnerSeats++
		} else {
			owners[o.Owner]++
			a.LargestDeclaredGroup = max(a.LargestDeclaredGroup, owners[o.Owner])
		}
		if o == nil || o.Banned || o.End != 0 || o.Start <= 0 || o.Key != poKey(m) {
			a.UnreadySeats++
			reserves = append(reserves, 0)
			continue
		}
		if o.Reserve < p.floor(o) {
			a.BelowReserveFloorSeats++
		}
		a.TotalActiveReserve += o.Reserve
		// Current complete tranches strictly preceding the reference height,
		// excluding already mature lots. Future evidence, newly merged lots,
		// releases and actual collection can further reduce enforceable value.
		var conservative uint64
		for _, lot := range o.Lots {
			if lot.Last < s.Height && lot.Unlock > s.Reg.Now {
				conservative += lot.Amount
			}
		}
		conservative = min(conservative, o.Reserve)
		a.ConservativePreOffenseReserve += conservative
		reserves = append(reserves, conservative)
	}
	a.KnownOwnerGroups = len(owners)
	a.WorstCaseGroupWithUnknown = a.LargestDeclaredGroup + a.UnknownOwnerSeats
	a.SingleDeclaredGroupCanIntersect = a.LargestDeclaredGroup >= a.Intersection
	a.SingleDeclaredGroupCanBlock = a.LargestDeclaredGroup >= a.Blocking
	a.UnresolvedOwnershipCanIntersect = a.WorstCaseGroupWithUnknown >= a.Intersection
	a.UnresolvedOwnershipCanBlock = a.WorstCaseGroupWithUnknown >= a.Blocking
	// Worst case among declared groups plus unresolved seats: assume all
	// unresolved seats belong to the largest known group. Even this is not
	// proof that differently committed groups are independent.
	groups := make([]int, 0, len(owners)+1)
	for _, n := range owners {
		groups = append(groups, n)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(groups)))
	if len(groups) == 0 {
		if a.UnknownOwnerSeats > 0 {
			groups = append(groups, a.UnknownOwnerSeats)
		}
	} else {
		groups[0] += a.UnknownOwnerSeats
	}
	a.GroupsToIntersection = poGroupsToSeats(groups, a.Intersection)
	a.GroupsToBlock = poGroupsToSeats(groups, a.Blocking)
	// The governed inputs are never edited. Stress assumptions only lower
	// nominal valuation/enforcement or increase exposure within supply bounds.
	appendScenario := func(name string, policy PoPolicy) {
		r := poRisk(append([]uint64(nil), reserves...), policy)
		a.Scenarios = append(a.Scenarios, poEconomicScenario{name, policy.Enforcement, policy.Value, policy.Exposure, r.Target, r.MinLoss, r.BelowTarget})
	}
	appendScenario("governed parameters, conservative reserve", p.Policy)
	shock := p.Policy
	shock.Value /= 2
	shock.Enforcement /= 2
	appendScenario("50% value and enforcement shock", shock)
	shock.Exposure = min(uint64(cap8), p.Policy.Exposure*2)
	appendScenario("50% shock and doubled exposure", shock)
	shock = p.Policy
	shock.Value = 0
	appendScenario("valuation collapse", shock)
	shock = p.Policy
	shock.Enforcement = 0
	appendScenario("enforcement failure", shock)
	// Operator release prerequisites, not a new consensus restriction. Total
	// valuation collapse and zero enforcement are contingency indicators only:
	// both mechanically fail for any positive exposure.
	if a.Seats < 4 {
		a.LocalEconomicGateBlockers = append(a.LocalEconomicGateBlockers, "insufficient_roster")
	}
	if a.UnknownOwnerSeats > 0 {
		a.LocalEconomicGateBlockers = append(a.LocalEconomicGateBlockers, "unknown_ownership")
	}
	if a.UnresolvedOwnershipCanIntersect || a.UnresolvedOwnershipCanBlock {
		a.LocalEconomicGateBlockers = append(a.LocalEconomicGateBlockers, "ownership_concentration")
	}
	if a.UnreadySeats > 0 {
		a.LocalEconomicGateBlockers = append(a.LocalEconomicGateBlockers, "unready_validator")
	}
	if a.BelowReserveFloorSeats > 0 {
		a.LocalEconomicGateBlockers = append(a.LocalEconomicGateBlockers, "reserve_below_floor")
	}
	if a.Scenarios[0].BelowTarget {
		a.LocalEconomicGateBlockers = append(a.LocalEconomicGateBlockers, "nominal_economic_target")
	}
	if a.Scenarios[1].BelowTarget || a.Scenarios[2].BelowTarget {
		a.LocalEconomicGateBlockers = append(a.LocalEconomicGateBlockers, "economic_shock_target")
	}
	a.LocalEconomicGatePassed = len(a.LocalEconomicGateBlockers) == 0
	return a
}
