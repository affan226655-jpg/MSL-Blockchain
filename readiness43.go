package main

import (
	"math/bits"
	"net/http"
	"slices"
)

type reliability43 struct {
	Account             string
	Signed, Observed    int64
	RecentSigned        int
	ScoreBPS            *int
	ReplacementEvidence bool
}

func (s Snapshot5) readiness43(d detector38) map[string]any {
	rows := []reliability43{}
	owners := map[string]int{}
	largest, unknown, eligible := 0, 0, 0
	pending := []string{}
	for _, m := range s.Members {
		id := m.Account
		a := s.Reg.Stats[id]
		row := reliability43{Account: id, Signed: a.Signed, Observed: a.Total, ReplacementEvidence: s.replace7(a)}
		if d.Samples > 0 {
			row.RecentSigned = d.Samples - bits.OnesCount64(d.Windows[id])
			if d.Samples >= 32 {
				score := 10000 * row.RecentSigned / d.Samples
				row.ScoreBPS = &score
			}
		}
		rows = append(rows, row)
		if s.poLive() {
			o := s.PoES.Operators[id]
			if o != nil {
				if o.Start > 0 && o.End == 0 && !o.Banned && o.Key == poKey(m) && o.Reserve >= s.PoES.floor(o) && !row.ReplacementEvidence {
					eligible++
				}
				if o.Owner != "" {
					owners[o.Owner]++
					largest = max(largest, owners[o.Owner])
					continue
				}
			}
		}
		unknown++
	}
	if s.poLive() {
		for id, c := range s.PoES.Cases {
			if !c.Final {
				pending = append(pending, id)
			}
		}
	}
	slices.Sort(pending)
	q := quor(len(rows))
	return map[string]any{"height": s.Height, "network": s.Network, "advisoryOnly": true, "samples": d.Samples, "performance": rows, "knownOwnerGroups": len(owners), "unknownOwners": unknown, "largestDeclaredGroup": largest, "singleGroupCanBlock": largest > len(rows)-q, "eligibleRecoveryVoters": eligible, "required": q, "pendingPenaltyCases": pending}
}
func (a *App5) report43(w http.ResponseWriter) {
	a.mu.RLock()
	b := enc(a.state.readiness43(a.detector))
	a.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

// One constrained review extension. Evidence, held funds and the ban persist.
type Appeal43 struct{ CaseID, EvidenceHash string }

func (s Snapshot5) appeal43(p PoProposal) (Snapshot5, error) {
	a := p.Appeal43
	if !s.poLive() || !s.PoES.Policy.ReviewExtension43 || a == nil || p.Policy != (PoPolicy{}) || p.At != 0 || p.Tiers != nil || p.Owners != nil || p.Epoch != s.Version || p.Sequence != s.PoES.Sequence || !validReview7(a.EvidenceHash) || len(p.Votes) < quor(len(s.Members)) || len(p.Votes) > len(s.Members) {
		return s, denied
	}
	c, ok := s.PoES.Cases[a.CaseID]
	if !ok || c.Final || c.ReviewHash43 != "" || s.Reg.Now >= c.Review {
		return s, denied
	}
	allowed := map[string]Founder{}
	for _, m := range s.Members {
		o := s.PoES.Operators[m.Account]
		if m.Account != c.Account && o != nil && !o.Banned && o.End == 0 && o.Start > 0 {
			allowed[string(m.Admin)] = m
		}
	}
	msg := p.message(s.Network)
	for _, vote := range p.Votes {
		k := string(vote.Key)
		m, ok := allowed[k]
		if !ok || !m.auth(msg, vote.Signature) {
			return s, denied
		}
		delete(allowed, k)
	}
	c.Review += 7 * poDay
	c.ReviewHash43 = a.EvidenceHash
	s.PoES = s.PoES.copy()
	s.PoES.Cases[a.CaseID] = c
	s.event7("PoES review extended " + a.CaseID)
	return s, nil
}
