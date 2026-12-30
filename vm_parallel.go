package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"msl.local/executor/mslvm"
	"sync"
)

// Shadow execution. Compare every merged write set with ordered execution.
// Conflicts use the ordered replay. Native deposits run outside this path.
func (s Snapshot5) batchVM(raw [][]byte, h int64) (Snapshot5, int, int) {
	if !s.vmActive() {
		return s, 0, 0
	}
	var qs []mslvm.Request
	for _, data := range raw[:min(4, len(raw))] {
		var m Item5
		if json.Unmarshal(data, &m) != nil || m.VM == nil || !bytes.Equal(data, enc(Item5{VM: m.VM})) {
			break
		}
		_, msg, e := m.VM.Decode(s.Network)
		if e != nil || account(s.Ledger, s.depositVM(msg.From)).Balance != "0" {
			break
		}
		qs = append(qs, *m.VM)
	}
	if len(qs) < 2 {
		return s, 0, 0
	}
	type result struct {
		state   mslvm.State
		receipt mslvm.Receipt
		err     error
	}
	base := s.vmState()
	b := s.vmBlock(h)
	results := make([]result, len(qs))
	var wg sync.WaitGroup
	for i, q := range qs {
		wg.Go(func() { r := &results[i]; r.state, r.receipt, r.err = base.Execute(b, q) })
	}
	wg.Wait()
	next := base
	conflicts := 0
	for i, q := range qs {
		serial, r, e := next.Execute(b, q)
		if e != nil {
			return s, 0, 0
		}
		x := results[i]
		if x.err != nil {
			conflicts++
			next = serial
			continue
		}
		candidate := next
		candidate.Accounts = maps.Clone(next.Accounts)
		if candidate.Accounts == nil {
			candidate.Accounts = map[mslvm.Address]mslvm.Account{}
		}
		for id, acct := range x.state.Accounts {
			if !bytes.Equal(enc(acct), enc(base.Accounts[id])) {
				candidate.Accounts[id] = acct
			}
		}
		for id := range base.Accounts {
			if _, ok := x.state.Accounts[id]; !ok {
				delete(candidate.Accounts, id)
			}
		}
		candidate.Accounts[mslvm.Fees] = serial.Accounts[mslvm.Fees]
		x.receipt.Index = r.Index
		for _, l := range x.receipt.Logs {
			l.TxIndex = uint(r.Index)
		}
		candidate.Receipts = append(append([]mslvm.Receipt{}, next.Receipts...), x.receipt)
		if len(candidate.Receipts) > 128 {
			candidate.Receipts = candidate.Receipts[1:]
		}
		if !bytes.Equal(enc(candidate), enc(serial)) {
			conflicts++
			next = serial
		} else {
			next = candidate
		}
	}
	s.VM = &next
	return s, len(qs), conflicts
}
