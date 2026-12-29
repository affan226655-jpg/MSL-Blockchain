package main

import (
	"encoding/json"
	"math/big"
	"os"
)

// Private audit artifact. The full snapshot must stay in the lossless envelope.
type evidence23 struct {
	Tiers    map[string]string
	Manifest manifest23
	Snapshot proof211
	Journal  []entry23
	Orders   map[string]*invoice23
}

func (b *business23) evidence(r Record111) evidence23 {
	proof := evidence23{Tiers: map[string]string{}, Manifest: b.Manifest, Snapshot: envelope211(r), Orders: map[string]*invoice23{}}
	for _, addr := range b.Manifest.Pool {
		proof.Tiers[addr] = b.Tiers[addr]
	}
	for _, entry := range b.Journal {
		if entry.Asset == native23 {
			proof.Journal = append(proof.Journal, entry)
		}
	}
	for id, o := range b.Orders {
		if o.Asset == native23 {
			proof.Orders[id] = o
		}
	}
	return proof
}
func verifyReport23(file, manifest, journal string, floor int64) (map[string]any, error) {
	var p evidence23
	var r Record111
	info, e := os.Stat(file)
	if e != nil || info.Size() > 128<<20 || floor < 1 || read(file, &p) != nil || p.Snapshot.Format != "msl-proof-21.1" || hash(p.Manifest) != manifest || hash(p.Journal) != journal || json.Unmarshal(p.Snapshot.Payload, &r) != nil || r.State.Height < floor || r.verify(network15, pin15) != nil {
		return nil, denied
	}
	b, e := newBusiness23(p.Manifest)
	if e != nil {
		return nil, e
	}
	if e = b.native(r.State); e != nil {
		return nil, e
	}
	for addr := range b.Tiers {
		tier := p.Tiers[addr]
		if tier != "hot" && tier != "warm" && tier != "cold" {
			return nil, denied
		}
		b.Tiers[addr] = tier
	}
	b.Orders = p.Orders
	b.Journal = p.Journal
	if !b.match23() {
		return nil, denied
	}
	return b.report(native23)
}
func (b *business23) match23() bool {
	pending := map[string]*big.Int{}
	sales := map[string]*big.Int{}
	seen := map[string]bool{}
	for id, o := range b.Orders {
		if o == nil || o.Asset != native23 || o.ID != id || !id15.MatchString(id) || o.Index < 2 || o.Index >= len(b.Manifest.Pool) || b.Manifest.Pool[o.Index] != o.Address || seen[o.Address] {
			return false
		}
		seen[o.Address] = true
		pending[id] = new(big.Int)
		sales[id] = new(big.Int)
	}
	for _, j := range b.Journal {
		if j.Asset != native23 || j.Height > b.Rails[native23].Height || j.Height < 1 || j.Units == 0 || pending[j.Order] == nil {
			return false
		}
		n := new(big.Int).SetUint64(j.Units)
		p, s := pending[j.Order], sales[j.Order]
		switch j.Debit + "/" + j.Credit {
		case "receipts/pending":
			p.Add(p, n)
		case "receipts/unmatched", "receipts/treasury_funding", "network_fees/receipts":
		case "pending/direct_sales":
			p.Sub(p, n)
			s.Add(s, n)
		case "direct_sales/pending":
			s.Sub(s, n)
			p.Add(p, n)
		case "pending/receipts":
			p.Sub(p, n)
		default:
			return false
		}
		if p.Sign() < 0 || s.Sign() < 0 {
			return false
		}
	}
	for id, o := range b.Orders {
		if o.Booked > o.Received || o.Refunded > o.Received-o.Booked || sales[id].Cmp(new(big.Int).SetUint64(o.Booked)) != 0 || pending[id].Cmp(new(big.Int).SetUint64(o.Received-o.Booked-o.Refunded)) != 0 {
			return false
		}
	}
	return true
}
