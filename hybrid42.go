package main

import (
	"bytes"
	"fmt"
	ab "github.com/cometbft/cometbft/abci/types"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/share"
	"github.com/drand/kyber/sign/tbls"
	"slices"
	"strconv"
)

// The beacon group is independent of Comet voting keys. A release must
// provision a reviewed threshold DKG. No secret shares enter application state.
type Beacon42 struct {
	Participants int
	Draw         [][]byte
}
type Recovery42 struct {
	Sequence uint64
	At       int64
	Seal     []byte
}

func (b *Beacon42) poly() *share.PubPoly {
	if b == nil || b.Participants < 4 || b.Participants > 32 {
		return nil
	}
	return (Charter{Members: make([]Founder, b.Participants), Draw: b.Draw}).poly()
}
func (s Snapshot5) enabled42() bool { return s.poLive() && s.PoES.Policy.Beacon42 != nil }
func drawMessage42(net string, seq uint64, epoch int, at int64) []byte {
	return enc([]any{"MSL/42/recovery-draw", net, seq, epoch, at})
}

func (b *Beacon42) combine(msg []byte, parts [][]byte) ([]byte, error) {
	pub := b.poly()
	if pub == nil || len(parts) < quor(b.Participants) || len(parts) > b.Participants {
		return nil, denied
	}
	scheme := tbls.NewThresholdSchemeOnG1(bls.NewBLS12381Suite())
	seen := map[int]bool{}
	for _, p := range parts {
		if len(p) != 50 {
			return nil, denied
		}
		j, e := scheme.IndexOf(p)
		if e != nil || j < 0 || j >= b.Participants || seen[j] || scheme.VerifyPartial(pub, msg, p) != nil {
			return nil, denied
		}
		seen[j] = true
	}
	return scheme.Recover(pub, msg, parts, quor(b.Participants), b.Participants)
}

// Public, reproducible selection for replacement approval only.
func (s Snapshot5) committee42(c Change5) ([]string, error) {
	r := c.Recovery42
	if !s.enabled42() || r == nil || r.Sequence != s.PoES.Sequence || c.Epoch != s.Version || r.At <= 0 || r.At%poEpoch != 0 || len(r.Seal) != 48 {
		return nil, denied
	}
	poly := s.PoES.Policy.Beacon42.poly()
	msg := drawMessage42(s.Network, r.Sequence, c.Epoch, r.At)
	if poly == nil || tbls.NewThresholdSchemeOnG1(bls.NewBLS12381Suite()).VerifyRecovered(poly.Commit(), msg, r.Seal) != nil {
		return nil, denied
	}
	var pool []string
	for _, m := range s.Members {
		o := s.PoES.Operators[m.Account]
		if m.Account == c.Member.Account || o == nil || o.Start == 0 || o.End != 0 || o.Banned || o.Key != poKey(m) || o.Reserve < s.PoES.floor(o) || s.replace7(s.Reg.Stats[m.Account]) {
			continue
		}
		pool = append(pool, m.Account)
	}
	size := max(3, (len(s.Members)+2)/3)
	if len(pool) < quor(len(s.Members)) {
		return nil, denied
	}
	rank := func(id string) string { return hash([]any{"MSL/42/rank", r.Seal, id}) }
	slices.SortFunc(pool, func(a, b string) int { return bytes.Compare([]byte(rank(a)), []byte(rank(b))) })
	return pool[:size], nil
}

func (s Snapshot5) authorize42(c Change5, h int64, execute bool) bool {
	r := c.Recovery42
	if r == nil || !s.enabled42() || s.PoES.Pending != nil || c.Add || c.Review != "" || c.Swap == "" || r.At < h || r.At-h > 4*poEpoch || execute != (r.At == h) {
		return false
	}
	if !execute && (s.PoES.Recovery42 != nil || r.At-h < 4) {
		return false
	}
	group, e := s.committee42(c)
	if e != nil {
		return false
	}
	votes := map[string]bool{}
	for _, v := range c.Votes {
		votes[string(v.Key)] = true
	}
	count, eligible := 0, 0
	for _, m := range s.Members {
		if !votes[string(m.Admin)] {
			continue
		}
		o := s.PoES.Operators[m.Account]
		if m.Account == c.Member.Account || o == nil || o.Banned || o.End != 0 || s.replace7(s.Reg.Stats[m.Account]) || o.Reserve < s.PoES.floor(o) {
			return false
		}
		eligible++
		if slices.Contains(group, m.Account) {
			count++
		}
	}
	return count >= quor(len(group)) && eligible >= quor(len(s.Members))
}

// Consume once after normal transactions. A recovered validator, expired review,
// changed roster, stale standby or lost authorization cancels the whole swap.
func (s *Snapshot5) finish42(h int64) []ab.ValidatorUpdate {
	if !s.enabled42() || s.PoES.Recovery42 == nil {
		return nil
	}
	c := *s.PoES.Recovery42
	if c.Recovery42 != nil && h < c.Recovery42.At {
		return nil
	}
	s.PoES = s.PoES.copy()
	s.PoES.Recovery42 = nil
	candidate, ok := s.Reg.Queue[c.Swap]
	next, remove, e := s.change42(c, h, true)
	if e != nil || !ok || remove == nil || remove.Power != 0 {
		s.event7("Recovery expired without replacement")
		return nil
	}
	*s = next
	return []ab.ValidatorUpdate{*remove, ab.Ed25519ValidatorUpdate(candidate.Member.Validator, 1)}
}

func cli42(args []string) {
	switch args[1] {
	case "draw-message42", "draw-combine42":
		if len(args) != 6 && len(args) != 8 || !validReview7(args[2]) {
			panic("draw-message42 NETWORK SEQUENCE VERSION HEIGHT | draw-combine42 NETWORK SEQUENCE VERSION HEIGHT BEACON PARTS")
		}
		seq, e := strconv.ParseUint(args[3], 10, 64)
		must(e)
		epoch, e := strconv.Atoi(args[4])
		must(e)
		h, e := strconv.ParseInt(args[5], 10, 64)
		must(e)
		if h < 1 || h%poEpoch != 0 || epoch < 0 || seq == 0 {
			panic("invalid draw context")
		}
		msg := drawMessage42(args[2], seq, epoch, h)
		if args[1] == "draw-message42" && len(args) == 6 {
			fmt.Println(b64(msg))
			return
		}
		if args[1] != "draw-combine42" || len(args) != 8 {
			panic("expected beacon and parts")
		}
		var b Beacon42
		var parts [][]byte
		must(read(args[6], &b))
		must(read(args[7], &parts))
		seal, e := b.combine(msg, parts)
		must(e)
		fmt.Println(string(enc(Recovery42{seq, h, seal})))
	case "operator-pin42":
		if len(args) != 5 {
			panic("operator-pin42 SIGNED_RECORD NETWORK PIN")
		}
		var r Record111
		must(read(args[2], &r))
		must(r.verify(args[3], args[4]))
		fmt.Println(operatorPin42(r.State))
	case "committee42":
		if len(args) != 6 {
			panic("committee42 SIGNED_RECORD NETWORK PIN CHANGE")
		}
		var r Record111
		var c Change5
		must(read(args[2], &r))
		must(r.verify(args[3], args[4]))
		must(read(args[5], &c))
		group, e := r.State.committee42(c)
		must(e)
		fmt.Println(string(enc(map[string]any{"height": r.State.Height, "committee": group, "committeeRequired": quor(len(group)), "rosterRequired": quor(len(r.State.Members))})))
	case "recovery-message42":
		if len(args) != 4 || !validReview7(args[3]) {
			panic("recovery-message42 CHANGE NETWORK")
		}
		var c Change5
		must(read(args[2], &c))
		if c.Recovery42 == nil || c.Swap == "" || c.Add || c.Review != "" {
			panic("expected replacement")
		}
		fmt.Println(b64(c.message(args[3])))
	}
}
func (s Snapshot5) report42() map[string]any {
	out := map[string]any{"height": s.Height, "network": s.Network, "finality": "CometBFT", "voters": len(s.Members), "required": quor(len(s.Members)), "poes": s.poLive(), "recoveryEnabled": s.enabled42(), "governanceSignatures": "Ed25519 + ML-DSA-65", "blockSignatures": "Ed25519", "monitorAdvisoryOnly": true}
	if s.enabled42() {
		out["sequence"] = s.PoES.Sequence
		if c := s.PoES.Recovery42; c != nil && c.Recovery42 != nil {
			out["scheduledHeight"] = c.Recovery42.At
			out["candidate"] = c.Swap
		}
	}
	return out
}
