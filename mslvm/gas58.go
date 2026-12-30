package mslvm

import (
	"encoding/binary"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/crypto"
	"maps"
	"math/big"
)

// A monthly allowance is a spending limit on the sponsor's own native MSL.
// The sponsor can revoke it. No issuer token, conversion or oracle is involved.
var PlanHub = common.HexToAddress("0x0803")

type Plan struct{ Until, Remaining, PerTx, Count uint64 }

func PlanID(owner, user Address) Hash {
	return crypto.Keccak256Hash([]byte("MSLVM/58/plan"), owner[:], user[:])
}
func PlanData(user Address, budget, limit, count uint64) (hexutil.Bytes, error) {
	if user == (Address{}) || budget > 1e18 || limit > 3000000000000000 || limit > budget || count > 10000 || budget > 0 && (limit == 0 || count == 0) || budget == 0 && count != 0 {
		return nil, bad
	}
	raw := append([]byte("MSL58"), user[:]...)
	for _, v := range []uint64{budget, limit, count} {
		raw = binary.BigEndian.AppendUint64(raw, v)
	}
	return raw, nil
}
func (s State) authorize(b Block, q Request, m *core.Message, r *Receipt) (State, error) {
	if m.GasPrice.Cmp(new(big.Int).SetUint64(b.Floor)) < 0 {
		return s, bad
	}
	if q.Plan != nil {
		if !b.Native58 || r.Sponsor != nil || *q.Plan == m.From || m.GasLimit > 300000 || m.GasFeeCap.Cmp(big.NewInt(10*Price)) > 0 {
			return s, bad
		}
		p := s.Plans[PlanID(*q.Plan, m.From)]
		maxCost := m.GasLimit * m.GasFeeCap.Uint64()
		if p.Count == 0 || b.Time >= p.Until || maxCost > p.PerTx || maxCost > p.Remaining {
			return s, bad
		}
		r.Sponsor = q.Plan
	}
	if b.Native58 && m.To != nil && *m.To == PlanHub {
		d := m.Data
		if len(d) != 49 || string(d[:5]) != "MSL58" || m.Value.Sign() != 0 || r.Sponsor != nil || len(s.Accounts[PlanHub].Code) != 0 {
			return s, bad
		}
		user := common.BytesToAddress(d[5:25])
		p := Plan{b.Time + 30*86400, binary.BigEndian.Uint64(d[25:]), binary.BigEndian.Uint64(d[33:]), binary.BigEndian.Uint64(d[41:])}
		if _, e := PlanData(user, p.Remaining, p.PerTx, p.Count); e != nil || user == m.From {
			return s, bad
		}
		s.Plans = maps.Clone(s.Plans)
		if s.Plans == nil {
			s.Plans = map[Hash]Plan{}
		}
		key := PlanID(m.From, user)
		if p.Count == 0 {
			delete(s.Plans, key)
		} else {
			s.Plans[key] = p
		}
	}
	return s, nil
}
func (s *State) chargePlan(q Request, r Receipt) {
	if q.Plan == nil {
		return
	}
	key := PlanID(*q.Plan, r.From)
	p := s.Plans[key]
	p.Remaining -= r.GasUsed * r.Price.Uint64()
	p.Count--
	s.Plans = maps.Clone(s.Plans)
	if p.Count == 0 || p.Remaining == 0 {
		delete(s.Plans, key)
	} else {
		s.Plans[key] = p
	}
}
