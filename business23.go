package main

import (
	"crypto/ed25519"
	"fmt"
	"math/big"
	"slices"
	"time"
)

const native23 = "MSL"
const usd23 = "SIM-USD"

type request23 struct {
	ID, Asset, Payer, Amount, Reason string
	TTL                              int64
	Parts                            [][]byte
}
type invoice23 struct {
	ID, Asset, Payer, Address, Status, Case string
	Amount, Received, Refunded, Booked      uint64 `json:",string"`
	Index, Count                            int
	Start, Expiry                           int64
	Flags                                   []string
	Refund                                  *refund23
	Approval                                []byte
	ApprovedAt                              int64
}
type entry23 struct {
	Asset, Order, Event, Debit, Credit string
	Units                              uint64 `json:",string"`
	Height                             int64
}
type rail23 struct {
	Height   int64
	Root     string
	Balances map[string]string
}
type audit23 struct {
	Action, ID, Reference string
	At                    int64
}
type business23 struct {
	Token    *token23
	Manifest manifest23
	KYB      string
	Restored bool
	Active   bool
	Tokens   map[string]string
	Orders   map[string]*invoice23
	Seen     map[string]bool
	Rails    map[string]rail23
	Tiers    map[string]string
	Journal  []entry23
	Audit    []audit23
}

func newBusiness23(m manifest23) (*business23, error) {
	if !account23(m.Merchant) || m.committee() == nil || len(m.Simulator) != 32 || len(m.Pool) < 3 || len(m.Pool) > 10000 {
		return nil, denied
	}
	tiers := map[string]string{}
	for i, id := range m.Pool {
		if !p5id22(id) || id == m.Merchant || tiers[id] != "" {
			return nil, denied
		}
		tiers[id] = "hot"
		if i == 0 {
			tiers[id] = "warm"
		} else if i == 1 {
			tiers[id] = "cold"
		}
	}
	return &business23{Manifest: m, Tokens: map[string]string{}, Orders: map[string]*invoice23{}, Seen: map[string]bool{}, Rails: map[string]rail23{native23: {}, usd23: {}}, Tiers: tiers}, nil
}
func (b *business23) note(action, id, ref string) {
	b.Audit = append(b.Audit, audit23{action, id, ref, time.Now().Unix()})
}
func (b *business23) create(q request23) (*invoice23, error) {
	n, ok := money(q.Amount)
	r, known := b.Rails[q.Asset]
	payerOK := account23(q.Payer)
	if q.Asset == erc23 {
		payerOK = addr23(q.Payer) && r.Height > 0 && b.Token != nil
	}
	if !known || !b.Active || b.KYB == "" || !ok || n == 0 || !id15.MatchString(q.ID) || !payerOK || b.Tiers[q.Payer] != "" || q.TTL < 1 || q.TTL > 100000 {
		return nil, denied
	}
	if o := b.Orders[q.ID]; o != nil {
		if o.Payer != q.Payer || o.Asset != q.Asset || o.Amount != n || o.Expiry-o.Start != q.TTL {
			return nil, denied
		}
		return o, nil
	}
	i := 2
	pool := b.Manifest.Pool
	if q.Asset == erc23 {
		i = 0
		pool = b.Token.Addresses
	}
	for _, prev := range b.Orders {
		if (prev.Asset == erc23) == (q.Asset == erc23) && i <= prev.Index {
			i = prev.Index + 1
		}
	}
	for i < len(pool) && b.Tiers[pool[i]] != "hot" {
		i++
	}
	if b.Restored {
		return nil, denied
	}
	if i >= len(pool) {
		return nil, denied
	}
	o := &invoice23{ID: q.ID, Asset: q.Asset, Payer: q.Payer, Address: pool[i], Amount: n, Index: i, Status: "open", Start: r.Height, Expiry: r.Height + q.TTL}
	b.Orders[q.ID] = o
	b.note("create", q.ID, o.Address)
	return o, nil
}
func (b *business23) post(o *invoice23, h int64, event, d, c string, n uint64) {
	if n > 0 {
		b.Journal = append(b.Journal, entry23{o.Asset, o.ID, event, d, c, n, h})
	}
}
func (o *invoice23) flag(s string) {
	if !slices.Contains(o.Flags, s) {
		o.Flags = append(o.Flags, s)
	}
}
func (b *business23) classify(o *invoice23, h int64) {
	switch {
	case o.Refund != nil && o.Refunded == 0:
		o.Status = "disputed"
		if len(o.Approval) > 0 {
			o.Status = "refund_authorized"
		}
	case o.Refunded > 0 && o.Refunded == o.Received:
		o.Status = "refunded"
	case len(o.Flags) > 0:
		o.Status = "review"
	case o.Received > o.Amount:
		o.Status = "overpaid"
	case o.Booked > 0:
		o.Status = "settled"
	case h >= o.Expiry:
		o.Status = "expired"
		if o.Received > 0 {
			o.Status = "expired_partial"
		}
	case o.Received > 0:
		o.Status = "partial"
	}
}
func (b *business23) apply(asset string, h int64, root string, history []Payment5, balances map[string]string) error {
	rail, ok := b.Rails[asset]
	if !ok || h < 1 || h < rail.Height || root == "" {
		return denied
	}
	if h == rail.Height {
		if root != rail.Root {
			return denied
		}
		return nil
	}
	if asset == native23 && rail.Height > 0 && len(history) >= 1000 && history[0].Height > rail.Height {
		return fmt.Errorf("payment history gap")
	}
	byAddress := map[string]*invoice23{}
	for _, o := range b.Orders {
		if o.Asset == asset {
			byAddress[o.Address] = o
		}
	}
	for _, p := range history {
		if p.Height <= rail.Height {
			continue
		}
		n, ok := money(p.Amount)
		if !ok || n == 0 || p.Height > h || !validReview7(p.ID) {
			return denied
		}
		event := asset + "/" + p.ID
		if b.Seen[event] {
			return denied
		}
		o, out := byAddress[p.To], byAddress[p.From]
		if asset == usd23 {
			b.Seen[event] = true
		}
		if o == nil && out == nil {
			continue
		}
		b.Seen[event] = true
		if out != nil {
			if len(out.Approval) > 0 && out.Refund != nil && out.Refunded == 0 && p.Height > out.ApprovedAt && p.To == out.Payer && fmt.Sprint(n) == out.Refund.Amount {
				if fee, ok := money(p.Fee); asset == native23 && ok {
					b.post(out, p.Height, event, "network_fees", "receipts", fee)
				}
				out.Refunded = n
				b.post(out, p.Height, event, "pending", "receipts", n)
				b.note("refund_confirmed", out.ID, event)
			} else {
				out.flag("unexpected_outgoing")
			}
		}
		if o == nil {
			continue
		}
		if asset == native23 && (p.From == b.Manifest.Pool[0] || p.From == b.Manifest.Pool[1]) {
			b.post(o, p.Height, event, "receipts", "treasury_funding", n)
			continue
		}
		if p.From != o.Payer {
			o.flag("unexpected_sender")
			b.post(o, p.Height, event, "receipts", "unmatched", n)
			continue
		}
		if n > 999999999999999999-o.Received {
			return denied
		}
		o.Received += n
		o.Count++
		b.post(o, p.Height, event, "receipts", "pending", n)
		if p.Height > o.Expiry {
			o.flag("late")
		}
		if o.Count > 5 {
			o.flag("velocity")
		}
		if o.Refund != nil {
			o.flag("after_dispute")
		}
		if !b.Active || b.KYB == "" {
			o.flag("merchant_hold")
		}
		limit := uint64(1000 * unit8)
		if asset != native23 {
			limit = 1000000000
		}
		if o.Received >= limit {
			o.flag("large_amount")
		}
		if o.Received == o.Amount && len(o.Flags) == 0 && o.Booked == 0 {
			o.Booked = o.Amount
			b.post(o, p.Height, event, "pending", "direct_sales", o.Amount)
			b.note("settled", o.ID, event)
		}
	}
	for _, o := range byAddress {
		b.classify(o, h)
	}
	b.Rails[asset] = rail23{h, root, balances}
	return nil
}
func (b *business23) dispute(q request23) (*invoice23, error) {
	o := b.Orders[q.ID]
	if o == nil || o.Received == 0 || o.Refund != nil || !validReview7(q.Reason) {
		return nil, denied
	}
	h := b.Rails[o.Asset].Height
	o.Case = hash([]any{q.Reason, q.ID, random(32)})
	o.Refund = &refund23{network15, b.Manifest.Merchant, o.Asset, o.ID, o.Address, o.Payer, fmt.Sprint(o.Received), o.Case, h}
	b.post(o, h, o.Case, "direct_sales", "pending", o.Booked)
	o.Booked = 0
	b.classify(o, h)
	b.note("dispute", o.ID, q.Reason)
	return o, nil
}
func (b *business23) authorize(q request23) (*invoice23, error) {
	o := b.Orders[q.ID]
	if o == nil || o.Refund == nil || len(o.Approval) != 0 || !b.Active || b.KYB == "" || fmt.Sprint(o.Received) != o.Refund.Amount {
		return nil, denied
	}
	sig, e := b.Manifest.approve(*o.Refund, q.Parts)
	if e != nil {
		return nil, e
	}
	o.Approval = sig
	o.ApprovedAt = b.Rails[o.Asset].Height
	b.classify(o, o.ApprovedAt)
	b.note("authorized", o.ID, hash(sig))
	return o, nil
}
func (b *business23) native(s Snapshot5) error {
	if s.Network != network15 {
		return denied
	}
	b.Active = s.Pay != nil && s.Pay.Merchants[b.Manifest.Merchant] == "verified"
	balances := map[string]string{}
	for addr := range b.Tiers {
		if a, ok := s.Ledger.Accounts[addr]; ok {
			balances[addr] = a.Balance
		}
	}
	return b.apply(native23, s.Height, fmt.Sprintf("%x", digest5(s)), s.History, balances)
}

// Independent signed simulator blocks, never accepted as native deposits.
type block23 struct {
	Merchant, Parent string
	Height           int64
	Payments         []Payment5
	Signature        []byte
}

func (p block23) msg() []byte { p.Signature = nil; return enc([]any{"MSL23/SIM-USD", network15, p}) }
func (b *business23) simulate(p block23) error {
	r := b.Rails[usd23]
	if p.Merchant != b.Manifest.Merchant || p.Parent != r.Root || p.Height != r.Height+1 || len(p.Payments) > 256 || !ed25519.Verify(b.Manifest.Simulator, p.msg(), p.Signature) {
		return denied
	}
	balances := map[string]string{}
	for k, v := range r.Balances {
		balances[k] = v
	}
	for _, v := range p.Payments {
		n, ok := money(v.Amount)
		if !ok || n == 0 || v.Height != p.Height || !account23(v.From) || !account23(v.To) || v.To == v.From || v.Fee != "0" {
			return denied
		}
		for _, id := range []string{v.From, v.To} {
			if b.Tiers[id] == "" {
				continue
			}
			prev, _ := money(balances[id])
			if id == v.From {
				if prev < n {
					return denied
				}
				prev -= n
			} else {
				if prev > 999999999999999999-n {
					return denied
				}
				prev += n
			}
			balances[id] = fmt.Sprint(prev)
		}
	}
	return b.apply(usd23, p.Height, hash(p), p.Payments, balances)
}
func (b *business23) report(asset string) (map[string]any, error) {
	r, ok := b.Rails[asset]
	if !ok {
		return nil, denied
	}
	tiers := map[string]*big.Int{"hot": {}, "warm": {}, "cold": {}}
	total, due := new(big.Int), new(big.Int)
	for id, amount := range r.Balances {
		n, ok := new(big.Int).SetString(amount, 10)
		if !ok || n.Sign() < 0 || tiers[b.Tiers[id]] == nil {
			return nil, denied
		}
		total.Add(total, n)
		tiers[b.Tiers[id]].Add(tiers[b.Tiers[id]], n)
	}
	for _, j := range b.Journal {
		if asset != j.Asset {
			continue
		}
		n := new(big.Int).SetUint64(j.Units)
		if j.Credit == "pending" || j.Credit == "unmatched" {
			due.Add(due, n)
		}
		if j.Debit == "pending" || j.Debit == "unmatched" {
			due.Sub(due, n)
		}
	}
	return map[string]any{"asset": asset, "height": r.Height, "root": r.Root, "balanceHash": hash(r.Balances), "journalHash": hash(b.Journal), "watched": total.String(), "openLiabilities": due.String(), "coverage": total.Cmp(due) >= 0, "tiers": map[string]string{"hot": tiers["hot"].String(), "warm": tiers["warm"].String(), "cold": tiers["cold"].String()}}, nil
}

func account23(id string) bool { _, ok := public(id); return ok && len(id) == 45 }
