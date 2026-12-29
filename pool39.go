package main

import (
	"crypto/sha256"
	ab "github.com/cometbft/cometbft/abci/types"
	"maps"
)

const poolMax39 = 50000
const poolBytes39 = 256 << 20

type slot39 struct {
	from  string
	nonce uint64
}
type reservation39 struct {
	slot  slot39
	size  int
	until int64
	fee   string
}
type pool39 struct {
	entries map[[32]byte]reservation39
	slots   map[slot39][32]byte
	counts  map[string]int
	bytes   int
}

func (p *pool39) drop(id [32]byte) {
	v, ok := p.entries[id]
	if !ok {
		return
	}
	delete(p.entries, id)
	p.bytes -= v.size
	if v.slot.from != "" {
		delete(p.slots, v.slot)
		p.counts[v.slot.from]--
		if p.counts[v.slot.from] == 0 {
			delete(p.counts, v.slot.from)
		}
	}
}
func (p *pool39) prune(s Snapshot5, ids [][32]byte) {
	for _, id := range ids {
		p.drop(id)
	}
	for id, v := range p.entries {
		if v.until <= s.Height || v.slot.from != "" && (v.fee != s.Ledger.Fee || *account(s.Ledger, v.slot.from).Nonce > v.slot.nonce) {
			p.drop(id)
		}
	}
}
func (p *pool39) check(s Snapshot5, raw []byte, save, recheck bool) (valid bool) {
	h := s.Height + 1
	if s.Capacity == nil {
		_, _, e := s.apply(raw, h)
		return e == nil
	}
	id := sha256.Sum256(raw)
	old, found := p.entries[id]
	if found && !recheck || recheck && !found {
		return false
	}
	if recheck {
		defer func() {
			if !valid {
				p.drop(id)
			}
		}()
	}
	if !found && (len(p.entries) >= poolMax39 || p.bytes+len(raw) > poolBytes39) {
		return false
	}
	t, ok := s.inspect39(raw, h)
	if !ok {
		return false
	}
	v := reservation39{size: len(raw), until: h + 99}
	if found {
		v.until = old.until
	}
	if x := t.m.Transfer; x != nil {
		v.slot = slot39{x.From, *x.Nonce}
		v.fee = s.Ledger.Fee
		if x.Window != nil {
			v.until = min(v.until, x.Window.Until)
		}
		if _, taken := p.slots[v.slot]; !found && (taken || p.counts[x.From] >= 32) {
			return false
		}
		if !s.project39(t.m) {
			return false
		}
	}
	if _, _, e := s.apply(enc(t.m), h); e != nil {
		return false
	}
	if save && !found {
		if p.entries == nil {
			p.entries = map[[32]byte]reservation39{}
			p.slots = map[slot39][32]byte{}
			p.counts = map[string]int{}
		}
		p.entries[id] = v
		p.bytes += len(raw)
		if v.slot.from != "" {
			p.slots[v.slot] = id
			p.counts[v.slot.from]++
		}
	}
	return true
}
func (a *App5) precheck39(raw []byte) *ab.ResponseCheckTx {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.pool.check(a.state, raw, false, false) {
		return &ab.ResponseCheckTx{Code: 1}
	}
	return &ab.ResponseCheckTx{}
}

// Only admission and shard preparation may project a future nonce.
func (s *Snapshot5) project39(m Item5) bool {
	if s.Capacity == nil || m.Transfer == nil {
		return true
	}
	x := m.Transfer
	if x.Nonce == nil {
		return false
	}
	a := account(s.Ledger, x.From)
	if a.Nonce == nil || *x.Nonce < *a.Nonce || *x.Nonce-*a.Nonce > 16 {
		return false
	}
	// Project a future counter only for admission. Settlement requires exact nonce.
	if *x.Nonce > *a.Nonce {
		amount, ok := money(x.Value)
		if !ok || amount >= large6 || x.Window == nil || m.Pay != nil || m.P2P != nil || m.Enroll != "" || s.Limits[x.From].Guardian != "" {
			return false
		}
		s.Ledger.Accounts = maps.Clone(s.Ledger.Accounts)
		s.Ledger.cache = nil
		a.Nonce = x.Nonce
		s.Ledger.Accounts[x.From] = a
	}
	return true
}
