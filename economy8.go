package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	ab "github.com/cometbft/cometbft/abci/types"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	"maps"
	"math/bits"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
)

const unit8 = 100000000
const crore8 = 10000000 * unit8
const cap8 = 100 * crore8
const year8 = 365 * 86400

type Economy8 struct {
	Start, Last                                         int64
	Funds                                               map[string]uint64
	Released, Vested, Sequence, Draw, Volume, Yesterday uint64
	BurnRate                                            int
	Emergency                                           bool
	Pending                                             *Plan8
	Due                                                 int64
	Log                                                 []string
}

func (s *Snapshot5) init8() {
	s.Eco.Funds = map[string]uint64{"validator": 35 * crore8, "community": 15 * crore8, "ecosystem": 10 * crore8, "liquidity": 10 * crore8, "treasury": 10 * crore8, "teamLocked": 5 * crore8, "team": 0, "security": 5 * crore8, "emergency": 5 * crore8, "future": 0, "development": 0}
	s.Ledger.Fee = "100000"
	for i, m := range s.Members {
		n := uint64(5 * crore8 / len(s.Members))
		if i < 5*crore8%len(s.Members) {
			n++
		}
		s.Ledger.Accounts[m.Account] = Account{strconv.FormatUint(n, 10), new(uint64)}
	}
	s.Ledger.cache = nil
}
func fraction8(n, x, d uint64) uint64 {
	hi, lo := bits.Mul64(n, x)
	q, _ := bits.Div64(hi, lo, d)
	return q
}
func schedule8(t int64, team bool) uint64 {
	bands := [][2]uint64{{5, 10 * crore8}, {5, 75 * crore8 / 10}, {10, 75 * crore8 / 10}, {10, 4 * crore8}, {20, 4 * crore8}, {25, 125 * crore8 / 100}, {25, 75 * crore8 / 100}}
	if team {
		bands = [][2]uint64{{3, 0}, {5, crore8}, {5, 125 * crore8 / 100}, {5, 125 * crore8 / 100}, {5, crore8}, {2, crore8 / 2}}
	}
	var total uint64
	elapsed := uint64(max(t, 0))
	for _, b := range bands {
		d := b[0] * year8
		total += fraction8(b[1], min(d, elapsed), d)
		if elapsed <= d {
			break
		}
		elapsed -= d
	}
	return total
}
func (s Snapshot5) audit8() (uint64, bool) {
	if c := s.Capacity; c != nil {
		if !s.poLive() || !s.validCeiling39(s.PoES.Policy.MaxKiB39) || !s.validCeiling39(c.Ceiling) || c.KiB < 256 || c.KiB > c.Ceiling || c.KiB&(c.KiB-1) != 0 || c.Blocks < 0 || c.Blocks >= 64 || c.Bytes < 0 || c.Bytes > c.Blocks*c.KiB*1024 || c.Work < 0 || c.Work > c.Blocks*maxWork39 || c.Low < 0 || c.Low > 2 || c.High < 0 || c.High > 1 {
			return 0, false
		}
		switch s.Ledger.Fee {
		case "10000", "100000", "200000", "500000", "1000000":
		default:
			return 0, false
		}
	}
	var liquid uint64
	for _, a := range s.Ledger.Accounts {
		v, ok := money(a.Balance)
		if !ok || v > cap8-liquid {
			return 0, false
		}
		liquid += v
	}
	total := liquid
	if s.VM != nil {
		if s.VM.Backing > cap8-total || !s.VM.Valid() {
			return 0, false
		}
		total += s.VM.Backing
	}
	if s.People != nil {
		for _, p := range s.People.Profiles {
			for _, j := range p.Jobs {
				if j.Kind == "hold" {
					if j.Amount > cap8-total {
						return 0, false
					}
					total += j.Amount
				}
			}
		}
	}
	if s.Pay != nil {
		for _, o := range s.Pay.Orders {
			if o.Status == "held" {
				if o.Terms.Amount > cap8-total {
					return 0, false
				}
				total += o.Terms.Amount
			}
			if o.Reserve > cap8-total {
				return 0, false
			}
			total += o.Reserve
		}
	}
	for _, v := range s.Eco.Funds {
		if v > cap8-total {
			return 0, false
		}
		total += v
	}
	total, validPo := s.PoES.audit(total)
	return liquid, validPo && total <= cap8 && cap8-total == s.Ledger.Burn && s.Ledger.Burn == s.Reg.Burned && s.Eco.Released <= 35*crore8 && s.Eco.Funds["validator"] == 35*crore8-s.Eco.Released && s.Eco.Vested <= 5*crore8 && s.Eco.Funds["teamLocked"] == 5*crore8-s.Eco.Vested
}
func (e Economy8) rate8() int {
	if e.Emergency || e.Last-e.Start < year8 || e.Funds["validator"]+e.Funds["future"] < 300000*unit8 {
		return 0
	}
	if e.Yesterday >= 100000000 {
		return 5
	}
	if e.Yesterday >= 10000000 {
		return 3
	}
	return 1
}
func (s *Snapshot5) credit8(id string, n uint64) {
	if n == 0 {
		return
	}
	a := account(s.Ledger, id)
	v, _ := money(a.Balance)
	a.Balance = strconv.FormatUint(v+n, 10)
	s.Ledger.Accounts[id] = a
}
func (s *Snapshot5) pay8(before Snapshot5, r *ab.RequestFinalizeBlock) {
	e := &s.Eco
	g := &s.Reg
	e.Funds = maps.Clone(e.Funds)
	s.Ledger.Accounts = maps.Clone(s.Ledger.Accounts)
	s.Ledger.cache = nil
	if e.Start == 0 || r.Height == 2 {
		e.Start = g.Now
		e.Last = g.Now
	}
	prior := e.Last - e.Start
	e.Last = max(e.Last, g.Now)
	age := e.Last - e.Start
	if elapsed := e.Last/86400 - before.Eco.Last/86400; elapsed > 0 {
		e.Yesterday = 0
		if elapsed == 1 {
			e.Yesterday = e.Volume
		}
		e.Volume = 0
	}
	e.BurnRate = e.rate8()
	fee := s.Ledger.Burn - before.Ledger.Burn
	price, _ := money(before.Ledger.Fee)
	e.Volume += fee / price
	burned := fee * uint64(e.BurnRate) / 100
	g.Burned += burned
	s.Ledger.Burn = g.Burned
	g.Fees += fee
	active, standby := []string{}, []string{}
	for _, m := range before.Members {
		k := sha256.Sum256(m.Validator)
		for _, v := range r.DecidedLastCommit.Votes {
			if v.BlockIdFlag == pb.BlockIDFlagCommit && equalBytes(k[:20], v.Validator.Address) && s.poRewardable(m.Account) && !g.Stats[m.Account].Evidence {
				active = append(active, m.Account)
				break
			}
		}
	}
	for _, c := range before.Reg.Queue {
		if c.Review != "" && s.poObserver(c) && s.qualified7(c) && !g.Stats[c.Member.Account].Evidence {
			standby = append(standby, c.Member.Account)
		}
	}
	give := func(ids []string, total uint64) uint64 {
		if len(ids) == 0 {
			return 0
		}
		sort.Strings(ids)
		l := uint64(len(ids))
		for i, id := range ids {
			n := total / l
			if (uint64(i)+uint64(r.Height))%l < total%l {
				n++
			}
			liquid := n
			if s.poLive() {
				liquid = s.PoES.Operators[id].earn(n, s.PoES.Sequence, r.Height, s.Reg.Now)
			}
			s.credit8(id, liquid)
			v := g.Stats[id]
			v.Earned += n
			g.Stats[id] = v
		}
		return total
	}
	a, b := give(active, fee*45/100), give(standby, fee*5/100)
	g.Active += a
	g.Standby += b
	dev, sec, em, eco := fee*10/100, fee*7/100, fee*5/100, fee*5/100
	g.Development += dev
	g.Security += sec
	g.Reserve += em
	e.Funds["development"] += dev
	e.Funds["security"] += sec
	e.Funds["emergency"] += em
	e.Funds["ecosystem"] += eco
	e.Funds["future"] += fee - a - b - dev - sec - em - eco - burned
	unlocked := schedule8(age, true) - e.Vested
	e.Vested += unlocked
	e.Funds["teamLocked"] -= unlocked
	e.Funds["team"] += unlocked
	due := schedule8(age, false) - e.Released
	e.Released += due
	e.Funds["validator"] -= due
	paid := give(active, due)
	e.Funds["future"] += due - paid
	if age > 100*year8 {
		draw := func(t int64) uint64 { return fraction8(300000*unit8, uint64(max(0, t-100*year8)), year8) }
		n := give(active, min(e.Funds["future"], draw(age)-draw(prior)))
		e.Draw += n
		e.Funds["future"] -= n
	}
	if p := e.Pending; p != nil && g.Now >= e.Due {
		status := "Expired"
		if p.Epoch == s.Version {
			switch p.Pool {
			case "fee":
				s.Ledger.Fee = strconv.FormatUint(p.Amount, 10)
			case "pauseBurn":
				e.Emergency = p.Amount == 1
			default:
				e.Funds[p.Pool] -= p.Amount
				s.credit8(p.To, p.Amount)
			}
			status = "Executed"
		}
		e.record(fmt.Sprintf("%s #%d %s %d %s", status, p.Seq, p.Pool, p.Amount, p.To))
		e.Pending = nil
		e.Due = 0
	}
}

type Plan8 struct {
	Epoch    int
	Seq      uint64
	Pool, To string
	Amount   uint64
	Votes    []Ballot5
}

func (p Plan8) msg(net string) []byte { p.Votes = nil; return enc([]any{"MSL8/treasury", net, p}) }
func (e *Economy8) record(v string) {
	e.Log = append(append([]string{}, e.Log[max(0, len(e.Log)-49):]...), v)
}
func (s Snapshot5) plan8(p Plan8) (Snapshot5, *ab.ValidatorUpdate, error) {
	e := &s.Eco
	if e.Pending != nil || p.Seq != e.Sequence+1 || p.Epoch != s.Version || len(p.Votes) < quor(len(s.Members)) || len(p.Votes) > len(s.Members) || s.Reg.Now <= 0 || s.Height < s.WaitUntil {
		return s, nil, denied
	}
	switch p.Pool {
	case "fee":
		if s.Capacity != nil || s.poLive() && s.PoES.Policy.MaxKiB39 != 0 || s.PoES != nil && s.PoES.Pending != nil && s.PoES.Pending.Policy.MaxKiB39 != 0 || p.Amount < 100 || p.Amount > 100000 || p.Amount%100 != 0 || p.To != "-" {
			return s, nil, denied
		}
	case "pauseBurn":
		if p.Amount > 1 || p.To != "-" {
			return s, nil, denied
		}
	case "development", "emergency", "security", "community", "ecosystem", "treasury", "liquidity", "team":
		if _, ok := public(p.To); !ok || len(p.To) != 45 || p.To[:2] != "p5" || p.Amount == 0 || p.Amount > e.Funds[p.Pool] || p.Amount > 1000000*unit8 {
			return s, nil, denied
		}
	default:
		return s, nil, denied
	}
	allowed := map[string]Founder{}
	for _, m := range s.Members {
		allowed[string(m.Admin)] = m
	}
	for _, v := range p.Votes {
		m, ok := allowed[string(v.Key)]
		if !ok || !m.auth(p.msg(s.Network), v.Signature) {
			return s, nil, denied
		}
		delete(allowed, string(v.Key))
	}
	p.Votes = nil
	e.Pending = &p
	e.Sequence = p.Seq
	e.Due = s.Reg.Now + 172800
	e.record(fmt.Sprintf("Queued #%d %s %d %s", p.Seq, p.Pool, p.Amount, p.To))
	return s, nil, nil
}
func econCLI(dir string) {
	f := load5(dir)
	args := os.Args
	if args[1] == "budget8" {
		if len(args) != 9 {
			panic("budget8 HOME EPOCH SEQ POOL AMOUNT_BASE_UNITS DESTINATION_OR_DASH OUTPUT")
		}
		epoch, err := strconv.Atoi(args[3])
		must(err)
		seq, err := strconv.ParseUint(args[4], 10, 64)
		must(err)
		n, err := strconv.ParseUint(args[6], 10, 64)
		must(err)
		p := Plan8{Epoch: epoch, Seq: seq, Pool: args[5], Amount: n, To: args[7]}
		var k Secret5
		must(read(filepath.Join(dir, "operator.key"), &k))
		p.Votes = []Ballot5{{k.Admin.Public().(ed25519.PublicKey), (VotingKey{Ed: k.Admin, Seed: k.Seed}).sign(p.msg(f.net()))}}
		must(persist(args[8], p))
		return
	}
	var out Plan8
	for i, path := range args[3:] {
		var p Plan8
		must(read(path, &p))
		if i == 0 {
			out = p
		} else {
			if !equalBytes(out.msg(f.net()), p.msg(f.net())) {
				panic("different proposals")
			}
			out.Votes = append(out.Votes, p.Votes...)
		}
	}
	fmt.Println(string(enc(Item5{Budget: &out})))
}

//go:embed economy.html
var html8 []byte

func (a *App5) show8(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/economy" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		w.Write(html8)
		return
	}
	a.mu.RLock()
	s := a.state
	a.mu.RUnlock()
	liq, ok := s.audit8()
	funds := map[string]string{}
	for k, v := range s.Eco.Funds {
		funds[k] = strconv.FormatUint(v, 10)
	}
	json.NewEncoder(w).Encode(map[string]any{"signals": s.signals8(), "network": s.Network, "height": s.Height, "epoch": s.Version, "seq": s.Eco.Sequence, "liquid": fmt.Sprint(liq), "cap": fmt.Sprint(cap8), "burned": fmt.Sprint(s.Ledger.Burn), "verified": ok, "funds": funds, "fee": s.Ledger.Fee, "rate": s.Eco.BurnRate, "pending": s.Eco.Pending, "due": s.Eco.Due, "events": s.Eco.Log, "today": s.Eco.Volume, "released": fmt.Sprint(s.Eco.Released), "vested": fmt.Sprint(s.Eco.Vested), "active": len(s.Members), "emergency": s.Eco.Emergency})
}

func (s Snapshot5) signals8() map[string]any {
	type edge struct{ From, To, Value string }
	seen := map[edge]int{}
	senders := map[string]int{}
	hot, reversals := 0, 0
	for _, tx := range s.History {
		k := edge{tx.From, tx.To, tx.Amount}
		rev := edge{tx.To, tx.From, tx.Amount}
		if seen[rev] > 0 {
			seen[rev]--
			reversals++
		} else {
			seen[k]++
		}
		senders[tx.From]++
		hot = max(hot, senders[tx.From])
	}
	size := len(s.History)
	risk := 0
	if size >= 10 {
		risk = min(100, 120*reversals/size+40*hot/size)
	}
	if s.Eco.Emergency {
		risk = max(80, risk)
	}
	return map[string]any{"modelScore": modelScore81(reversals, hot, size), "sample": size, "pairs": reversals, "largest": hot, "score": risk, "fees": fmt.Sprint(s.Reg.Fees), "paid": fmt.Sprint(s.Reg.Active + s.Reg.Standby), "post100": fmt.Sprint(s.Eco.Draw), "elapsed": s.Eco.Last - s.Eco.Start}
}
func valid8(s Snapshot5) bool { _, ok := s.audit8(); return ok }
