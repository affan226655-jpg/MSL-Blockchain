package main

/*
#include <stdint.h>
uint64_t poes_lock(uint64_t,uint32_t);
uint32_t poes_days(uint32_t);
uint64_t poes_release(uint64_t,uint64_t,uint64_t,uint64_t);
uint64_t poes_loss(uint64_t,uint32_t,uint32_t,uint32_t);
*/
import "C"
import (
	"crypto/sha256"
	"encoding/hex"

	"fmt"
	ab "github.com/cometbft/cometbft/abci/types"
	"maps"
	"slices"
	"sort"
)

const (
	poDay    int64 = 86400
	poEpoch  int64 = 64
	poAge          = 150 * poDay
	poReview       = 14 * poDay
	poExit         = 180 * poDay
	poChain        = 91938236
)

type PoPolicy struct {
	ResilientCommittees11     bool         `json:",omitempty"` // governed minimum four members per prepare committee
	FullRosterPrepare11       bool         `json:",omitempty"` // governed full-roster prepare fallback
	Wallet22                  bool         `json:",omitempty"` // opt-in basic wallet identity and P2P on unified networks
	Native58                  bool         `json:",omitempty"`
	Dynamic58                 bool         `json:",omitempty"`
	VM50                      bool         `json:",omitempty"`
	ReviewExtension43         bool         `json:",omitempty"`
	Beacon42                  *Beacon42    `json:",omitempty"`
	MaxKiB39                  int          `json:",omitempty"`
	Reviewers                 *Reviewers38 `json:",omitempty"`
	Floor                     uint64
	Exposure                  uint64 // model profit, denominated in base units
	Enforcement, Value, Slash uint32 // basis points
	CodeHash, Manifest        string
}
type PoProposal struct {
	Appeal43 *Appeal43 `json:",omitempty"`
	Sequence uint64
	Epoch    int
	At       int64
	Policy   PoPolicy
	// Owner IDs are reviewed commitments. No personal details belong on the ledger.
	Owners map[string]string
	Tiers  map[string]uint32
	Votes  []Ballot5
}

func (p PoProposal) message(net string) []byte {
	if p.Appeal43 != nil {
		return enc([]any{"MSL/43/appeal", poChain, net, p.Epoch, p.Sequence, p.Appeal43})
	}
	p.Votes = nil
	return enc([]any{"MSL/PoES/3/policy", poChain, net, p})
}

type PoLot struct {
	First, Last, Unlock int64
	Version, Amount     uint64
	Tier                uint32
}
type PoOperator struct {
	Identity                           string `json:",omitempty"`
	Owner, Key                         string
	Start, End, Exit, Observed         int64
	Tier                               uint32
	Reserve, Released, Slashed, Earned uint64
	Lots                               []PoLot
	Banned                             bool
}
type PoCase struct {
	ReviewHash43    string `json:",omitempty"`
	Account         string
	Offense, Review int64
	Held, Penalty   uint64
	Final           bool
}
type PoState struct {
	Recovery42 *Change5 `json:",omitempty"`
	Since      int64
	Sequence   uint64
	Policy     PoPolicy
	Pending    *PoProposal
	Operators  map[string]*PoOperator
	Cases      map[string]PoCase
}

func (p *PoState) copy() *PoState {
	if p == nil {
		return nil
	}
	n := *p
	n.Operators = maps.Clone(p.Operators)
	n.Cases = maps.Clone(p.Cases)
	for id, o := range p.Operators {
		v := *o
		v.Lots = slices.Clone(o.Lots)
		n.Operators[id] = &v
	}
	return &n
}
func (s Snapshot5) poLive() bool { return s.PoES != nil && s.PoES.Since > 0 }
func (p PoPolicy) valid() bool {
	if p.Native58 && !p.VM50 || p.Dynamic58 && !p.Native58 {
		return false
	}
	return (p.Beacon42 == nil || p.Beacon42.poly() != nil) && p.Reviewers.valid() && p.Floor > 0 && p.Floor <= crore8 && p.Exposure > 0 && p.Exposure <= cap8 && p.Enforcement <= 10000 && p.Value <= 10000 && p.Slash >= 5000 && p.Slash <= 10000 && validReview7(p.Manifest) && validReview7(p.CodeHash)
}
func (s Snapshot5) proposePo(p PoProposal) (Snapshot5, *ab.ValidatorUpdate, error) {
	if p.Appeal43 != nil {
		next, e := s.appeal43(p)
		return next, nil, e
	}
	bad := func() (Snapshot5, *ab.ValidatorUpdate, error) { return s, nil, denied }
	n := len(s.Members)
	if !s.validCeiling39(p.Policy.MaxKiB39) || n < 4 || !p.Policy.valid() || p.Epoch != s.Version || p.At%poEpoch != 0 || p.At < s.Height+1+2*poEpoch || p.At > s.Height+4096 || len(p.Votes) < quor(n) || len(p.Votes) > n || len(p.Tiers) > n || s.Height < s.WaitUntil {
		return bad()
	}
	old := s.PoES
	if old == nil {
		old = &PoState{Operators: map[string]*PoOperator{}, Cases: map[string]PoCase{}}
	}
	if old.Policy.Wallet22 && !p.Policy.Wallet22 {
		return bad() // activated wallet identities must not disappear on a policy update
	}
	if old.Policy.Reviewers != nil && p.Policy.Reviewers == nil {
		return bad()
	}
	if old.Recovery42 != nil || old.Pending != nil || p.Sequence != old.Sequence+1 || len(p.Owners) != n {
		return bad()
	}
	allowed := map[string]Founder{}
	owners := map[string]bool{}
	for _, m := range s.Members {
		if p.Policy.Reviewers != nil {
			for _, key := range p.Policy.Reviewers.Keys {
				if equalBytes(key, m.Admin) || equalBytes(key, m.Validator) || equalBytes(key, m.Duty) {
					return bad()
				}
			}
		}
		id := m.Account
		owner := p.Owners[id]
		if !validReview7(owner) || owners[owner] || p.Tiers[id] > 4 {
			return bad()
		}
		if o := old.Operators[id]; o != nil && o.Owner != owner {
			return bad()
		}
		for _, c := range s.Reg.Queue {
			if c.Review == owner {
				return bad()
			}
		}
		owners[owner] = true
		allowed[string(m.Admin)] = m
	}
	for id := range p.Tiers {
		if _, ok := p.Owners[id]; !ok {
			return bad()
		}
	}
	msg := p.message(s.Network)
	for _, v := range p.Votes {
		m, ok := allowed[string(v.Key)]
		if !ok || !m.auth(msg, v.Signature) {
			return bad()
		}
		delete(allowed, string(v.Key))
	}
	p.Votes = nil
	p.Owners = maps.Clone(p.Owners)
	p.Tiers = maps.Clone(p.Tiers)
	s.PoES = old.copy()
	s.PoES.Pending = &p
	s.event7(fmt.Sprintf("PoES scheduled #%d at %d", p.Sequence, p.At))
	return s, nil, nil
}
func poKey(m Founder) string { h := sha256.Sum256(m.Validator); return hex.EncodeToString(h[:20]) }
func (s *Snapshot5) beginPo(r *ab.RequestFinalizeBlock) {
	if s.PoES == nil {
		return
	}
	s.PoES = s.PoES.copy()
	p := s.PoES
	if q := p.Pending; q != nil && r.Height >= q.At {
		p.Pending = nil
		if r.Height == q.At && q.Epoch == s.Version {
			if p.Since == 0 {
				for _, c := range s.Reg.Queue {
					if c.Review != "" {
						p.Operators[c.Member.Account] = &PoOperator{Owner: c.Review, Key: poKey(c.Member), Observed: s.Reg.Now}
					}
				}
				p.Since = r.Height
			}
			p.Sequence = q.Sequence
			p.Policy = q.Policy
			for _, m := range s.Members {
				o := p.Operators[m.Account]
				if o == nil {
					o = &PoOperator{Owner: q.Owners[m.Account], Key: poKey(m), Start: r.Height}
					p.Operators[m.Account] = o
				}
				o.Tier = q.Tiers[m.Account]
			}
			s.event7("PoES activated " + hash(q))
		}
	}
	if !s.poLive() {
		return
	}
	// Only authenticated CometBFT FinalizeBlock misbehavior, never transaction fields.
	// ABCI omits round and vote type. Charge at most once per key and height.
	for _, ev := range r.Misbehavior {
		age := s.Reg.Now - ev.Time.Unix()
		if ev.Type != ab.MisbehaviorType_DUPLICATE_VOTE || ev.Height < p.Since || ev.Height >= r.Height || age < 0 || age > poAge || ev.Validator.Power != 1 {
			continue
		}
		key := hex.EncodeToString(ev.Validator.Address)
		id := hash([]any{"MSL/PoES/3/double-vote", s.Network, key, ev.Height})
		if _, ok := p.Cases[id]; ok {
			continue
		}
		for _, account := range slices.Sorted(maps.Keys(p.Operators)) {
			o := p.Operators[account]
			if o.Key != key || o.Start == 0 || ev.Height < o.Start || o.End != 0 && ev.Height >= o.End || o.Banned {
				continue
			}
			// Only complete pre-offense tranches are eligible. Freeze the account during review.
			var held uint64
			for _, l := range o.Lots {
				if l.Last < ev.Height {
					held += l.Amount
				}
			}
			o.Banned = true
			p.Cases[id] = PoCase{Account: account, Offense: ev.Height, Review: s.Reg.Now + poReview, Held: held, Penalty: fraction8(held, uint64(p.Policy.Slash), 10000)}
			s.event7("PoES evidence hold " + id)
			break
		}
	}
}
func (o *PoOperator) earn(n, version uint64, h, now int64) uint64 {
	if n == 0 {
		return 0
	}
	locked := uint64(C.poes_lock(C.uint64_t(n), C.uint32_t(o.Tier)))
	o.Earned += n
	o.Reserve += locked
	if locked != 0 {
		// Bucket at the end of the consensus UTC day, never earlier than the minimum.
		until := (now/poDay + 1 + int64(C.poes_days(C.uint32_t(o.Tier)))) * poDay
		i := len(o.Lots) - 1
		if i >= 0 && o.Lots[i].Unlock == until && o.Lots[i].Version == version && o.Lots[i].Tier == o.Tier {
			o.Lots[i].Amount += locked
			o.Lots[i].Last = h
		} else {
			o.Lots = append(o.Lots, PoLot{h, h, until, version, locked, o.Tier})
		}
	}
	return n - locked
}
func (p *PoState) floor(o *PoOperator) uint64 {
	f := p.Policy.Floor
	if o.Tier == 4 {
		return 2 * f
	}
	return f
}
func (s *Snapshot5) closePo() {
	if !s.poLive() {
		return
	}
	p := s.PoES
	now := s.Reg.Now
	frozen := map[string]bool{}
	for _, id := range slices.Sorted(maps.Keys(p.Cases)) {
		c := p.Cases[id]
		if c.Final {
			continue
		}
		if now < c.Review {
			frozen[c.Account] = true
			continue
		}
		o := p.Operators[c.Account]
		left := c.Penalty
		for i := range o.Lots {
			l := &o.Lots[i]
			if l.Last >= c.Offense {
				continue
			}
			x := min(l.Amount, left)
			l.Amount -= x
			left -= x
		}
		o.Reserve -= c.Penalty
		o.Slashed += c.Penalty
		s.Eco.Funds["treasury"] += c.Penalty
		c.Final = true
		p.Cases[id] = c
		s.event7("PoES treasury slash " + id)
	}
	for _, id := range slices.Sorted(maps.Keys(p.Operators)) {
		o := p.Operators[id]
		if frozen[id] || o.Exit > now {
			continue
		}
		floor := p.floor(o)
		if o.Exit != 0 || o.Start == 0 {
			floor = 0
		}
		kept := o.Lots[:0]
		for _, l := range o.Lots {
			if l.Unlock <= now {
				x := uint64(C.poes_release(C.uint64_t(o.Reserve), C.uint64_t(l.Amount), C.uint64_t(floor), 0))
				if x != 0 {
					o.Reserve -= x
					o.Released += x
					l.Amount -= x
					s.credit8(id, x)
				}
			}
			if l.Amount != 0 {
				kept = append(kept, l)
			}
		}
		o.Lots = kept
	}
}
func (p *PoState) audit(total uint64) (uint64, bool) {
	if p == nil {
		return total, true
	}
	if p.Since > 0 && !p.Policy.valid() {
		return 0, false
	}
	for _, c := range p.Cases {
		o := p.Operators[c.Account]
		if o == nil || !o.Banned || c.Penalty > c.Held || !c.Final && c.Held > o.Reserve || c.Offense < o.Start {
			return 0, false
		}
	}
	for _, o := range p.Operators {
		if o == nil || o.Tier > 4 || !validReview7(o.Owner) {
			return 0, false
		}
		var sum uint64
		for _, l := range o.Lots {
			if l.Amount > cap8-total || l.Tier > 4 || l.Last < l.First || l.Version > p.Sequence {
				return 0, false
			}
			total += l.Amount
			sum += l.Amount
		}
		if sum != o.Reserve || o.Reserve > o.Earned || o.Released > o.Earned-o.Reserve || o.Slashed > o.Earned-o.Reserve-o.Released {
			return 0, false
		}
	}
	return total, true
}

// Membership changes retain the original Change5 quorum and signer checks.
func (s Snapshot5) membershipPo(c Change5, h int64) (*PoState, bool) {
	if s.PoES == nil {
		return nil, true
	}
	if s.PoES.Pending != nil {
		return nil, false
	}
	p := s.PoES.copy()
	if c.Review != "" {
		if o := p.Operators[c.Member.Account]; o != nil {
			if o.Start != 0 || o.Banned || o.Key != poKey(c.Member) || o.Owner != c.Review {
				return nil, false
			}
			o.Observed = s.Reg.Now
			return p, true
		}
		for _, o := range p.Operators {
			if o.Owner == c.Review || o.Key == poKey(c.Member) {
				return nil, false
			}
		}
		p.Operators[c.Member.Account] = &PoOperator{Owner: c.Review, Key: poKey(c.Member), Observed: s.Reg.Now}
		return p, true
	}
	if h%poEpoch != 0 {
		return nil, false
	}
	if !c.Add {
		o := p.Operators[c.Member.Account]
		if o == nil || o.End != 0 {
			return nil, false
		}
		o.End = h + 2
		o.Exit = s.Reg.Now + poExit
	}
	if c.Add || c.Swap != "" {
		id := hash(c.Member)
		if c.Swap != "" {
			id = c.Swap
		}
		v := s.Reg.Queue[id]
		o := p.Operators[v.Member.Account]
		if o == nil || o.Start != 0 || o.Banned || v.Review == "" || o.Owner != v.Review || o.Key != poKey(v.Member) || s.Reg.Now-o.Observed < 90*poDay || o.Reserve < p.floor(o) || !s.qualified7(v) {
			return nil, false
		}
		o.Start = h + 2
	}
	return p, true
}
func (s Snapshot5) poObserver(c Candidate7) bool {
	if !s.poLive() {
		return true
	}
	o := s.PoES.Operators[c.Member.Account]
	return o != nil && o.Start == 0 && !o.Banned && o.Key == poKey(c.Member) && o.Owner == c.Review
}
func (s Snapshot5) poRewardable(id string) bool {
	if !s.poLive() {
		return true
	}
	o := s.PoES.Operators[id]
	return o != nil && !o.Banned && o.End == 0
}

type PoRisk struct {
	N, Quorum, Blocking, Intersection, Faults int
	MinLoss, Target                           uint64
	BelowTarget                               bool
	Level                                     int
}

func poRisk(amounts []uint64, p PoPolicy) PoRisk {
	n := len(amounts)
	q := quor(n)
	x := PoRisk{N: n, Quorum: q, Blocking: n - q + 1, Intersection: 2*q - n, Faults: (n - 1) / 3, Target: 5 * p.Exposure, Level: 1}
	if n < 4 {
		x.Level = 5
		x.BelowTarget = true
		return x
	}
	// Equal, independently admitted owners. Weakest quorum intersection.
	sort.Slice(amounts, func(i, j int) bool { return amounts[i] < amounts[j] })
	for _, v := range amounts[:x.Intersection] {
		x.MinLoss += uint64(C.poes_loss(C.uint64_t(v), C.uint32_t(p.Enforcement), C.uint32_t(p.Slash), C.uint32_t(p.Value)))
	}
	x.BelowTarget = x.MinLoss < x.Target
	if x.BelowTarget {
		x.Level = 3
	}
	return x
}
func (s Snapshot5) riskPo() PoRisk {
	if !s.poLive() {
		return PoRisk{}
	}
	p := s.PoES
	var reserves []uint64
	ready, level := 0, 1
	for _, m := range s.Members {
		o := p.Operators[m.Account]
		if o == nil || o.Banned {
			level = max(level, 4)
			reserves = append(reserves, 0)
			continue
		}
		ready++
		if o.Reserve < p.floor(o) || o.Tier == 4 {
			level = max(level, 3)
		}
		if s.Reg.Stats[m.Account].Missed >= 3 {
			level = max(level, 2)
		}
		reserves = append(reserves, o.Reserve)
	}
	x := poRisk(reserves, p.Policy)
	x.Level = max(x.Level, level)
	if ready < x.Quorum {
		x.Level = 5
	}
	return x
}
func (s Snapshot5) restrictPo(m Item5) bool {
	if !s.poLive() {
		return false
	}
	risky := m.Pay != nil && (m.Pay.Kind == "mandate" || m.Pay.Kind == "create" && m.Pay.Terms.Amount >= large6)
	if m.Transfer != nil {
		v, _ := money(m.Transfer.Value)
		risky = risky || v >= large6 || m.P2P != nil && (m.P2P.Kind == "hold" || m.P2P.Kind == "schedule" || m.P2P.Kind == "india-uae")
	}
	return risky && s.riskPo().Level >= 3
}
func (s Snapshot5) reportPo() map[string]any {
	return map[string]any{"network": s.Network, "plannedNumericID": poChain, "height": s.Height, "active": s.poLive(), "risk": s.riskPo(), "economicAdvisory": s.economicAdvisoryPo(), "state": s.PoES, "epochBlocks": poEpoch, "evidenceDays": poAge / poDay, "reviewDays": poReview / poDay, "exitDays": poExit / poDay, "quorum": quor(len(s.Members)), "privateCommittee": false, "independentShardCommit": false}
}
