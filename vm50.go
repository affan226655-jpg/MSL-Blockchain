package main

import (
	"maps"
	"msl.local/executor/mslvm"
)

func (s Snapshot5) vmActive() bool { return s.Capacity != nil && s.poLive() && s.PoES.Policy.VM50 }
func (s Snapshot5) vmBlock(h int64) mslvm.Block {
	b := mslvm.Block{Network: s.Network, Height: uint64(h), Time: uint64(s.Reg.Now), Floor: mslvm.Price}
	if s.vmActive() && s.PoES.Policy.Native58 {
		b.Native58 = true
		if s.PoES.Policy.Dynamic58 {
			b.Floor += uint64(min(10000, max(0, s.Capacity.LastUtilizationBPS))) * mslvm.Price / 5000
		}
	}
	return b
}
func (s Snapshot5) vmState() mslvm.State {
	if s.VM != nil {
		return *s.VM
	}
	return mslvm.State{}
}

// Deposit routing is bound to the full native network and the EVM signer.
func (s Snapshot5) depositVM(a mslvm.Address) string {
	return address("p5", []byte("MSLVM/deposit/"+s.Network), a[:])
}
func (s Snapshot5) fundVM(a mslvm.Address) (mslvm.State, uint64, error) {
	id := s.depositVM(a)
	n, ok := money(account(s.Ledger, id).Balance)
	if !ok {
		return mslvm.State{}, 0, denied
	}
	v := s.vmState()
	if n > 0 {
		next, e := v.Credit(a, n)
		return next, n, e
	}
	return v, n, nil
}
func (s Snapshot5) executeVM(q mslvm.Request, h int64) (Snapshot5, error) {
	if !s.vmActive() {
		return s, denied
	}
	_, m, e := q.Decode(s.Network)
	if e != nil {
		return s, e
	}
	v, n, e := s.fundVM(m.From)
	if e != nil {
		return s, e
	}
	next, _, e := v.Execute(s.vmBlock(h), q)
	if e != nil {
		return s, e
	}
	if n > 0 {
		id := s.depositVM(m.From)
		a := s.Ledger.Accounts[id]
		a.Balance = "0"
		s.Ledger.Accounts = maps.Clone(s.Ledger.Accounts)
		s.Ledger.Accounts[id] = a
		s.Ledger.cache = nil
	}
	s.VM = &next
	return s, nil
}
