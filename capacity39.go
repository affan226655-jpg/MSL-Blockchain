package main

/*
#include <stdint.h>
uint64_t epoch39(uint32_t,uint32_t,uint32_t,uint32_t,uint64_t,uint64_t,uint32_t);
*/
import "C"
import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"math/bits"
	"net/http"
	"strconv"
)

type Capacity39 struct {
	KiB, Ceiling, High, Low, Blocks                     int
	Bytes, Work, LastBytes, LastTxs, LastUtilizationBPS int
}
type Window39 struct {
	Chain       uint64
	From, Until int64
	MaxFee      string
}

const maxWork39 = 32768
const maxWrites39 = 16384
const maxCount39 = 8192

func (s Snapshot5) validCeiling39(n int) bool {
	if s.Capacity == nil {
		return n == 0 || n == 2048 && (s.Eco.Pending == nil || s.Eco.Pending.Pool != "fee")
	}
	return n >= 2048 && n <= 16384 && n&(n-1) == 0
}
func (s *Snapshot5) finish39(b budget39) error {
	if !s.poLive() || s.PoES.Policy.MaxKiB39 == 0 {
		return nil
	}
	ceiling := s.PoES.Policy.MaxKiB39
	if !s.validCeiling39(ceiling) {
		return denied
	}
	if s.Capacity == nil {
		s.Capacity = &Capacity39{KiB: 1024, Ceiling: ceiling}
		s.changeFee39("100000")
		return nil
	}
	c := *s.Capacity
	c.LastBytes = b.bytes
	c.LastTxs = b.count
	c.Bytes += b.bytes
	c.Work += b.work
	c.Blocks++
	if c.Blocks == 64 {
		paused := 0
		if s.Eco.Emergency || s.riskPo().Level >= 4 {
			paused = 1
		}
		result := uint64(C.epoch39(C.uint32_t(c.KiB), C.uint32_t(c.Ceiling), C.uint32_t(c.High), C.uint32_t(c.Low), C.uint64_t(c.Bytes), C.uint64_t(c.Work), C.uint32_t(paused)))
		if result == 0 {
			return denied
		}
		c.LastUtilizationBPS = int(int64(c.Bytes) * 10000 / int64(c.KiB*65536))
		c.KiB = min(ceiling, int(result&65535))
		c.High = int(result >> 16 & 15)
		c.Low = int(result >> 20 & 15)
		c.Ceiling = ceiling
		c.Bytes = 0
		c.Work = 0
		c.Blocks = 0
		s.changeFee39(strconv.FormatUint(result>>24, 10))
	}
	s.Capacity = &c
	return nil
}
func (s *Snapshot5) changeFee39(next string) {
	if next == s.Ledger.Fee {
		return
	}
	s.Ledger.Fee = next
	// Large-payment notices commit the exact fee and must be renewed after repricing.
	s.Limits = maps.Clone(s.Limits)
	for id, v := range s.Limits {
		if v.Pending != "" {
			v.Pending = ""
			v.Unlock = 0
			s.Limits[id] = v
		}
	}
}
func (s Snapshot5) window39(m Item5, h int64) bool {
	x := m.Transfer
	if x == nil {
		return true
	}
	w := x.Window
	if w == nil {
		amount, _ := money(x.Value)
		return s.Capacity == nil || m.Pay != nil || m.P2P != nil || amount >= large6 || !p5id22(x.From)
	}
	cap, ok := money(w.MaxFee)
	fee, _ := money(x.Fee)
	return s.Capacity != nil && ok && cap >= fee && w.Chain == poChain && w.From > 0 && w.From <= h && w.Until >= h && w.Until-w.From < 100 && m.Pay == nil && m.P2P == nil
}

type budget39 struct{ bytes, work, writes, count int }
type entry39 struct {
	m        Item5
	cost     budget39
	priority int
	id       [32]byte
}

func wire39(n int) int { return n + 1 + (bits.Len(uint(n))+6)/7 }
func (b budget39) add(t entry39, limit int) (budget39, bool) {
	c := t.cost
	n := budget39{b.bytes + c.bytes, b.work + c.work, b.writes + c.writes, b.count + 1}
	return n, n.bytes <= limit && n.count <= maxCount39 && n.work <= maxWork39 && n.writes <= maxWrites39
}
func (s Snapshot5) inspect39(raw []byte, h int64) (entry39, bool) {
	var t entry39
	if len(raw) == 0 || len(raw) > 256000 {
		return t, false
	}
	m := &t.m
	if bytes.HasPrefix(raw, magic39) {
		if !s.decode39(raw, m) {
			return t, false
		}
	} else if json.Unmarshal(raw, m) != nil || !bytes.Equal(raw, enc(m)) {
		return t, false
	}
	t.id = sha256.Sum256(raw)
	c := budget39{bytes: wire39(len(raw)), work: 1 + (len(raw)+1023)/1024, writes: 2, count: 1}
	kinds := 0
	for _, present := range []bool{m.VM != nil, m.PoES != nil, m.Budget != nil, m.Change != nil, m.Pulse != nil, m.Transfer != nil} {
		if present {
			kinds++
		}
	}
	if kinds != 1 || m.Pay != nil && m.P2P != nil || !s.window39(*m, h) {
		return t, false
	}
	limit := 256000
	t.priority = 2
	if m.Transfer == nil {
		if m.Pay != nil || m.P2P != nil || m.Certificate != nil || m.Release+m.Enroll+m.Bind+m.CoSig != "" || len(m.CoKey) > 0 {
			return t, false
		}
		c.work += 32
		c.writes += 64
		switch {
		case m.VM != nil:
			if !s.vmActive() {
				return t, false
			}
			tx, _, err := m.VM.Decode(s.Network)
			if err != nil {
				return t, false
			}
			c.work += 2048 + int(tx.Gas()/250)
			c.writes += 1024
		case m.Pulse != nil:
			limit = 64 << 10
			t.priority = 1
		case m.Change != nil:
			c.work += 8 * len(m.Change.Votes)
			if m.Change.Recovery42 != nil {
				c.work += 96
			}
			if m.Change.Admission != nil {
				c.work += len(m.Change.Admission.Votes)
			}
		case m.PoES != nil:
			c.work += 8 * len(m.PoES.Votes)
		case m.Budget != nil:
			c.work += 8 * len(m.Budget.Votes)
		}
	} else {
		x := m.Transfer
		if x.Nonce == nil || x.Fee != s.price39(x.From) {
			return t, false
		}
		if m.Certificate != nil {
			c.work += len(m.Certificate.Votes)
		}
		limit = 4096
		switch {
		case m.Pay != nil:
			limit = 8192
			c.work += 8 + len(m.Pay.Votes)
			c.writes += 16
		case m.P2P != nil:
			limit = 8192
			c.work += 6 + len(m.P2P.Votes)
			c.writes += 8
		case m.CoSig != "" || m.Enroll != "" || len(x.PQ) > 0:
			limit = 32768
			c.work += 8
		default:
			t.priority = 0
		}
		if s.Plan != nil && lane11(x.From, s.Plan.Count) != lane11(x.To, s.Plan.Count) {
			limit = max(limit, 16384)
			c.work += 2
		}
	}
	t.cost = c
	return t, len(raw) <= limit
}
func (s Snapshot5) checkBlock39(raw [][]byte, h int64) (budget39, [][]byte, [][32]byte, error) {
	var b budget39
	if s.Capacity == nil {
		return b, raw, nil, nil
	}
	if len(raw) > maxCount39 {
		return b, nil, nil, denied
	}
	seen := map[[32]byte]bool{}
	var ids [][32]byte
	var normalized [][]byte
	for _, v := range raw {
		t, ok := s.inspect39(v, h)
		if !ok || seen[t.id] {
			return b, nil, nil, denied
		}
		seen[t.id] = true
		if b, ok = b.add(t, s.Capacity.KiB*1024); !ok {
			return b, nil, nil, denied
		}
		normalized = append(normalized, enc(t.m))
		ids = append(ids, t.id)
	}
	return b, normalized, ids, nil
}
func (a *App5) status39(w http.ResponseWriter) {
	a.mu.RLock()
	s := a.state
	count, size := len(a.pool.entries), a.pool.bytes
	a.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"height": s.Height, "network": s.Network, "enabled": s.Capacity != nil, "capacity": s.Capacity, "feeBaseUnits": s.Ledger.Fee, "hybridFees": map[string]string{"q1": s.classPrice39("q1"), "q2": s.classPrice39("q2")}, "maxTxCount": maxCount39, "maxWork": maxWork39, "maxWriteUnits": maxWrites39, "epoch": 64, "localPending": count, "localPayloadBytes": size})
}

// Price the sender's signature class before signing, without including variable
// shard votes that are only known after the wallet approves the payment.
func (s Snapshot5) price39(id string) string {
	base := s.Ledger.Fee
	if s.Capacity == nil || len(id) != 45 || (id[:2] != "q1" && id[:2] != "q2") {
		return base
	}
	return s.classPrice39(id[:2])
}
func (s Snapshot5) classPrice39(kind string) string {
	base := s.Ledger.Fee
	if s.Capacity == nil {
		return base
	}
	verifier := scheme(kind)
	proofBytes := verifier.PublicKeySize() + verifier.SignatureSize()
	steps := 1
	if proofBytes > 6144 {
		steps++
	}
	tiers := [...]string{"10000", "100000", "200000", "500000", "1000000"}
	for i, v := range tiers {
		if base == v {
			return tiers[min(i+steps, len(tiers)-1)]
		}
	}
	return base
}
