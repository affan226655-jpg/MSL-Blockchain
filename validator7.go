package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	ab "github.com/cometbft/cometbft/abci/types"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

type Pulse7 struct {
	Member    Founder
	Height    int64
	Signature []byte
}

func (p Pulse7) message(net string) []byte {
	return enc([]any{"MSL7/heartbeat", net, p.Member, p.Height})
}

type Candidate7 struct {
	Member                     Founder
	Start, Last, Height, Count int64
	Review                     string
}
type Record7 struct {
	Signed, Total, Missed, Since int64
	Earned                       uint64
	Evidence                     bool
}
type Registry7 struct {
	Lab                                                                    bool
	Now                                                                    int64
	Queue                                                                  map[string]Candidate7
	Stats                                                                  map[string]Record7
	Owners                                                                 map[string]string
	Fees, Active, Standby, Development, Security, Reserve, Burned, Pending uint64
	Events                                                                 []string
}

func (s *Snapshot5) event7(text string) {
	s.Reg.Events = append(append([]string{}, s.Reg.Events[max(0, len(s.Reg.Events)-19):]...), fmt.Sprintf("#%d  %s", s.Height+1, text))
}
func (s Snapshot5) period7() int64 {
	if s.Reg.Lab {
		return 2
	}
	return 21600
}
func (s Snapshot5) age7() int64 {
	if s.Reg.Lab {
		return 4
	}
	return 604800
}
func (s Snapshot5) fresh7(c Candidate7) bool {
	return c.Count > 0 && s.Reg.Now-c.Last <= max(120, 2*s.period7())
}
func (s Snapshot5) qualified7(c Candidate7) bool {
	return s.fresh7(c) && c.Last-c.Start >= s.age7() && c.Count >= s.age7()/s.period7()+1
}
func (s Snapshot5) pulse7(p Pulse7, h int64) (Snapshot5, *ab.ValidatorUpdate, error) {
	f := p.Member
	if p.Height < 1 || p.Height >= h || h-p.Height > 30 || !f.valid() || !f.auth(p.message(s.Network), p.Signature) {
		return s, nil, denied
	}
	id := hash(f)
	c := s.Reg.Queue[id]
	if c.Height >= p.Height || c.Count > 0 && s.Reg.Now-c.Last < s.period7() {
		return s, nil, denied
	}
	if c.Count == 0 {
		if len(s.Reg.Queue) >= 64 {
			return s, nil, denied
		}
		for _, m := range s.Members {
			if collision7(m, f) {
				return s, nil, denied
			}
		}
		for _, v := range s.Reg.Queue {
			if collision7(v.Member, f) {
				return s, nil, denied
			}
		}
		s.event7("Registered " + id[:12])
	}
	if !s.fresh7(c) {
		c = Candidate7{Member: f, Start: s.Reg.Now}
	}
	c.Height = p.Height
	c.Last = s.Reg.Now
	c.Count++
	s.Reg.Queue = maps.Clone(s.Reg.Queue)
	if s.Reg.Queue == nil {
		s.Reg.Queue = map[string]Candidate7{}
	}
	s.Reg.Queue[id] = c
	return s, nil, nil
}
func collision7(a, b Founder) bool {
	return a.Account == b.Account || equalBytes(a.Admin, b.Admin) || equalBytes(a.Validator, b.Validator) || equalBytes(a.Admin, b.Validator) || equalBytes(a.Validator, b.Admin) || equalBytes(a.Exchange, b.Exchange) || equalBytes(a.PQ, b.PQ)
}
func (s Snapshot5) best7() string {
	best := ""
	var count int64
	for id, c := range s.Reg.Queue {
		if s.poLive() {
			o := s.PoES.Operators[c.Member.Account]
			if !s.poObserver(c) || o.Reserve < s.PoES.floor(o) || s.Reg.Now-o.Observed < 90*poDay {
				continue
			}
		}
		if c.Review == "" || !s.qualified7(c) || s.Reg.Stats[c.Member.Account].Evidence {
			continue
		}
		if c.Count > count || c.Count == count && id < best {
			best = id
			count = c.Count
		}
	}
	return best
}
func (s *Snapshot5) begin7(r *ab.RequestFinalizeBlock) {
	g := &s.Reg
	g.Now = max(g.Now, r.Time.Unix())
	g.Queue = maps.Clone(g.Queue)
	g.Stats = maps.Clone(g.Stats)
	if g.Stats == nil {
		g.Stats = map[string]Record7{}
	}
	for k, c := range g.Queue {
		if g.Now-c.Last > max(240, 4*s.period7()) {
			delete(g.Queue, k)
		}
	}
	for _, m := range s.Members {
		id := m.Account
		v := g.Stats[id]
		key := sha256.Sum256(m.Validator)
		for _, vote := range r.DecidedLastCommit.Votes {
			if !equalBytes(vote.Validator.Address, key[:20]) {
				continue
			}
			v.Total++
			if vote.BlockIdFlag == pb.BlockIDFlagCommit {
				v.Signed++
				v.Missed = 0
				v.Since = 0
			} else {
				v.Missed++
				if v.Missed == 1 {
					v.Since = g.Now
				}
			}
		}
		for _, ev := range r.Misbehavior {
			if equalBytes(ev.Validator.Address, key[:20]) {
				v.Evidence = true
				s.event7("Consensus evidence " + id)
			}
		}
		g.Stats[id] = v
	}
}
func (s Snapshot5) replace7(v Record7) bool {
	return v.Evidence || v.Missed >= 3 && v.Since > 0 && (s.Reg.Now-v.Since >= 900 || s.Reg.Lab && s.Reg.Now-v.Since >= 6)
}
func score7(v Record7) int64 {
	if v.Evidence {
		return 0
	}
	if v.Total == 0 {
		return -1
	}
	return 100 * v.Signed / v.Total
}
func pulseCLI(dir string) {
	var k Secret5
	var p Pulse7
	must(read(filepath.Join(dir, "operator.key"), &k))
	must(read(filepath.Join(dir, "public.json"), &p.Member))
	n, e := strconv.ParseInt(os.Args[3], 10, 64)
	must(e)
	p.Height = n
	p.Signature = (VotingKey{Ed: k.Admin, Seed: k.Seed}).sign(p.message(load5(dir).net()))
	fmt.Println(string(enc(Item5{Pulse: &p})))
}

//go:embed validators.html
var dashboard7 []byte

func (a *App5) dashboard7(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/validators" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		w.Write(dashboard7)
		return
	}
	a.mu.RLock()
	s := a.state
	a.mu.RUnlock()
	type row struct {
		ID, Account, Status   string
		Score, Checks, Missed int64
		Earned                uint64
	}
	rows := []row{}
	best := s.best7()
	for _, m := range s.Members {
		v := s.Reg.Stats[m.Account]
		status := "Active"
		if v.Missed > 0 {
			status = "Missed vote"
		}
		if s.replace7(v) {
			status = "Review exit"
		}
		rows = append(rows, row{hash(m), m.Account, status, score7(v), v.Total, v.Missed, v.Earned})
	}
	for id, c := range s.Reg.Queue {
		status := "Candidate"
		if s.qualified7(c) {
			status = "Review ready"
			if c.Review != "" {
				status = "Standby"
			}
		}
		if id == best {
			status = "Next standby"
		}
		if !s.fresh7(c) {
			status = "Stale"
		}
		rows = append(rows, row{id, c.Member.Account, status, -1, c.Count, 0, s.Reg.Stats[c.Member.Account].Earned})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	g := s.Reg
	g.Queue = nil
	g.Stats = nil
	g.Owners = nil
	json.NewEncoder(w).Encode(map[string]any{"network": s.Network, "height": s.Height, "epoch": s.Version, "active": len(s.Members), "quorum": quor(len(s.Members)), "rows": rows, "ledger": g, "risk": a.guard.stats(), "best": best, "time": time.Now().UTC()})
}
func validReview7(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == id
}
