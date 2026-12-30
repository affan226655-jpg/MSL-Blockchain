package main

import (
	"encoding/json"
	"maps"
	"msl.local/executor/light6"
)

// Candidate batches are strictly disjoint. A failed batch falls back to ordered single checks.
func (s Snapshot5) batch6(raw [][]byte, h int64) (Snapshot5, int) {
	seen := map[string]bool{}
	var batch []Transfer
	for _, b := range raw[:min(32, len(raw))] {
		var m Item5
		if len(b) > 256000 || json.Unmarshal(b, &m) != nil || m.VM != nil || m.PoES != nil || m.P2P != nil || m.Pay != nil || !s.check11(m) || m.Budget != nil || m.Pulse != nil || m.Change != nil || m.Transfer == nil {
			break
		}
		if !s.window39(m, h) {
			break
		}
		t := *m.Transfer
		v, ok := money(t.Value)
		if !ok || s.managed22(t.From) || t.From == governanceAddress || seen[t.From] || seen[t.To] || t.Fee != s.Ledger.Fee || t.Fee != s.price39(t.From) || v >= large6 || s.Limits[t.From].Guardian != "" || m.Enroll != "" {
			break
		}
		seen[t.From] = true
		seen[t.To] = true
		batch = append(batch, t)
	}
	if len(batch) < 2 {
		return s, 0
	}
	next, _, e := execute(s.Network, s.Ledger, batch)
	if e != nil {
		return s, 0
	}
	saved := s
	s.Limits = maps.Clone(s.Limits)
	s.History = append([]Payment5{}, s.History[max(0, len(s.History)+len(batch)-1000):]...)
	for _, t := range batch {
		if !s.spend6(t) {
			return saved, 0
		}
		s.History = append(s.History, Payment5{Height: h, ID: hash(t), From: t.From, To: t.To, Amount: t.Value, Fee: t.Fee})
	}
	if s.Plan != nil {
		next.Shards = s.Plan.Count
		next.Quiet = 0
	}
	next.Fee = s.Ledger.Fee
	s.Ledger = next
	return s, len(batch)
}

const large6 = 2500000000
const daily6 = 10000000000

func (s *Snapshot5) spend6(t Transfer) bool {
	if len(t.From) != 45 {
		return true
	}
	v, ok := money(t.Value)
	if !ok || v > daily6 {
		return false
	}
	if s.Limits == nil {
		s.Limits = map[string]light6.Limit{}
	}
	l := s.Limits[t.From]
	if s.Day > l.Day {
		l.Day = s.Day
		l.Used = 0
	}
	if l.Used > daily6-v {
		return false
	}
	l.Used += v
	l.Pending = ""
	l.Unlock = 0
	s.Limits[t.From] = l
	return true
}
func (s *Snapshot5) authorize6(m Item5, h int64) (bool, error) {
	t := *m.Transfer
	if len(t.From) != 45 {
		if m.Enroll != "" {
			return false, denied
		}
		return true, nil
	}
	l := s.Limits[t.From]
	s.Limits = maps.Clone(s.Limits)
	if s.Limits == nil {
		s.Limits = map[string]light6.Limit{}
	}
	v, _ := money(t.Value)
	if l.Guardian != "" || m.Enroll != "" {
		if m.Enroll != "" {
			if l.Guardian != "" || m.Enroll == t.From || len(m.Enroll) != 45 || !deviceSig(t.From, t.Ed, m.Bind, enc([]any{"MSL6/enroll", s.Network, t.From, t.To, t.Value, *t.Nonce, t.Fee, m.Enroll})) {
				return false, denied
			}
			l.Guardian = m.Enroll
		}
		if !deviceSig(l.Guardian, m.CoKey, m.CoSig, enc([]any{"MSL6/approve", s.Network, t.From, t.To, t.Value, *t.Nonce, t.Fee, l.Guardian})) {
			return false, denied
		}
	}
	if v >= large6 {
		if m.Enroll != "" || v > daily6 {
			return false, denied
		}
		id := hash(body(s.Network, t))
		if l.Pending != id {
			if l.Pending != "" {
				return false, denied
			}
			l.Pending = id
			l.Unlock = h + 30
			s.Limits[t.From] = l
			return false, nil
		}
		if h < l.Unlock || !deviceSig(t.From, t.Ed, m.Release, enc([]any{"MSL6/release", s.Network, t.From, t.To, t.Value, *t.Nonce, t.Fee, l.Unlock})) {
			return false, denied
		}
	}
	s.Limits[t.From] = l
	if !s.spend6(t) {
		return false, denied
	}
	return true, nil
}
