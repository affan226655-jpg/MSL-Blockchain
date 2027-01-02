package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	srv "github.com/cometbft/cometbft/abci/server"
	ab "github.com/cometbft/cometbft/abci/types"
	bolt "go.etcd.io/bbolt"
	"io"
	"maps"
	"msl.local/executor/light6"
	"msl.local/executor/mslvm"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Ballot5 struct{ Key, Signature []byte }
type Change5 struct {
	Recovery42   *Recovery42  `json:",omitempty"`
	Admission    *Admission38 `json:",omitempty"`
	Review, Swap string
	Epoch        int
	Add          bool
	Member       Founder
	Votes        []Ballot5
}

func (c Change5) message(net string) []byte {
	c.Votes = nil
	return enc([]any{"MSL6/membership", net, c})
}

type Item5 struct {
	VM                           *mslvm.Request `json:",omitempty"`
	PoES                         *PoProposal    `json:",omitempty"`
	P2P                          *Action22      `json:",omitempty"`
	Pay                          *Action15      `json:",omitempty"`
	Certificate                  *Cert11        `json:",omitempty"`
	Budget                       *Plan8
	Pulse                        *Pulse7
	Transfer                     *Transfer
	Release, Enroll, Bind, CoSig string
	CoKey                        []byte
	Change                       *Change5
}
type Payment5 = light6.Payment
type Snapshot5 struct {
	VM        *mslvm.State `json:",omitempty"`
	Capacity  *Capacity39  `json:",omitempty"`
	PoES      *PoState     `json:",omitempty"`
	People    *People22    `json:",omitempty"`
	Pay       *Book15      `json:",omitempty"`
	Plan      *Plan11      `json:",omitempty"`
	Eco       Economy8
	Reg       Registry7
	Network   string
	Height    int64
	Version   int
	WaitUntil int64
	Members   []Founder
	Ledger    State
	History   []Payment5
	Day       int64
	Limits    map[string]light6.Limit
}
type App5 struct {
	// Ephemeral cache, owned by mu. No consensus fields or on-disk format change.
	finalizeTree *light6.Tree
	pool         pool39
	included39   [][32]byte
	detector     detector38
	records211   map[string][]byte
	lastBlock211 time.Time
	peerClient14 *http.Client
	duty         ed25519.PrivateKey
	peers11      []string
	quarantine   quarantine12
	rocks        *store9
	ab.BaseApplication
	mu                       sync.RWMutex
	state, pending, previous Snapshot5
	db                       *bolt.DB
	guard                    Guard
	file, rpc                string
}

func start5(f Founding) Snapshot5 {
	var g Genesis
	for _, m := range f.Members {
		g.Wallets = append(g.Wallets, m.Account)
	}
	s := Snapshot5{Reg: Registry7{Lab: f.Lab}, Network: f.net(), Members: f.Members, Ledger: initial(g)}
	s.Ledger.Tip = s.Network
	s.init8()
	if len(f.Members) > 0 && len(f.Members[0].Duty) == 32 {
		s.Plan = &Plan11{Count: 2, Revision: 1}
	}
	return s
}
func (s Snapshot5) apply(raw []byte, h int64) (Snapshot5, *ab.ValidatorUpdate, error) {
	var m Item5
	if len(raw) > 256000 || json.Unmarshal(raw, &m) != nil {
		return s, nil, denied
	}
	if !s.check11(m) {
		return s, nil, denied
	}
	return s.applyBody11(m, h)
}
func (s Snapshot5) applyBody11(m Item5, h int64) (Snapshot5, *ab.ValidatorUpdate, error) {
	if m.VM != nil {
		if !bytes.Equal(enc(m), enc(Item5{VM: m.VM})) {
			return s, nil, denied
		}
		next, e := s.executeVM(*m.VM, h)
		return next, nil, e
	}
	if !s.window39(m, h) {
		return s, nil, denied
	}
	if m.PoES != nil {
		if !bytes.Equal(enc(m), enc(Item5{PoES: m.PoES})) {
			return s, nil, denied
		}
		return s.proposePo(*m.PoES)
	}
	if s.restrictPo(m) {
		return s, nil, denied
	}
	if m.P2P != nil {
		v, e := s.apply22(m, h)
		return v, nil, e
	}
	if m.Pay != nil {
		next, err := s.pay15(m, h)
		return next, nil, err
	}
	if m.Budget != nil {
		if m.Transfer != nil || m.Pulse != nil || m.Change != nil {
			return s, nil, denied
		}
		return s.plan8(*m.Budget)
	}
	if m.Pulse != nil {
		if m.Transfer != nil || m.Change != nil {
			return s, nil, denied
		}
		return s.pulse7(*m.Pulse, h)
	}
	if (m.Transfer == nil) == (m.Change == nil) {
		return s, nil, denied
	}
	if m.Transfer != nil {
		t := *m.Transfer
		if s.managed22(t.From) || t.From == governanceAddress || t.Fee != s.price39(t.From) {
			return s, nil, denied
		}
		priced := s.Ledger
		priced.Fee = t.Fee
		next, _, e := execute(s.Network, priced, []Transfer{t})
		if e != nil {
			return s, nil, e
		}
		allowed, e := s.authorize6(m, h)
		if e != nil || !allowed {
			return s, nil, e
		}
		if s.Plan != nil {
			next.Shards = s.Plan.Count
			next.Quiet = 0
		}
		next.Fee = s.Ledger.Fee
		s.Ledger = next
		history := append([]Payment5{}, s.History[max(0, len(s.History)-999):]...)
		s.History = append(history, Payment5{Height: h, ID: hash(t), From: t.From, To: t.To, Amount: t.Value, Fee: t.Fee})
		return s, nil, nil
	}
	if m.Change == nil {
		return s, nil, denied
	}
	return s.change42(*m.Change, h, false)
}
func (s Snapshot5) change42(c Change5, h int64, execute bool) (Snapshot5, *ab.ValidatorUpdate, error) {
	if execute && c.Recovery42 == nil {
		return s, nil, denied
	}
	if c.Recovery42 != nil {
		if !s.authorize42(c, h, execute) {
			return s, nil, denied
		}
	} else if s.enabled42() && c.Swap != "" {
		return s, nil, denied
	}
	if h < s.WaitUntil || c.Epoch != s.Version || !c.Member.valid() || len(c.Votes) > len(s.Members) {
		return s, nil, denied
	}
	allowed := map[string]Founder{}
	var list []Founder
	for _, v := range s.Members {
		allowed[string(v.Admin)] = v
		if c.Add || hash(v) != hash(c.Member) {
			list = append(list, v)
		}
	}
	power := int64(0)
	id := hash(c.Member)
	if c.Swap != "" {
		if c.Add || c.Review != "" || len(list) == len(s.Members) || s.best7() != c.Swap || (execute || c.Recovery42 == nil) && !s.replace7(s.Reg.Stats[c.Member.Account]) {
			return s, nil, denied
		}
		list = append(list, s.Reg.Queue[c.Swap].Member)
	} else if c.Add {
		if !s.qualified7(s.Reg.Queue[id]) || s.Reg.Stats[c.Member.Account].Evidence {
			return s, nil, denied
		}
		if c.Review == "" && s.best7() != id {
			return s, nil, denied
		}
		power = 1
		list = append(list, c.Member)
	} else if len(list) == len(s.Members) {
		return s, nil, denied
	}
	if !roster5(list) {
		return s, nil, denied
	}
	msg := c.message(s.Network)
	for _, v := range c.Votes {
		if !allowed[string(v.Key)].auth(msg, v.Signature) {
			return s, nil, denied
		}
		delete(allowed, string(v.Key))
	}
	if len(c.Votes) < quor(len(s.Members)) {
		return s, nil, denied
	}
	if c.Recovery42 != nil && !execute {
		if !s.admit38(c, h) || !s.admit38(c, c.Recovery42.At) {
			return s, nil, denied
		}
		if _, ok := s.membershipPo(c, c.Recovery42.At); !ok {
			return s, nil, denied
		}
		s.PoES = s.PoES.copy()
		s.PoES.Recovery42 = &c
		s.event7(fmt.Sprintf("Recovery authorized for %d", c.Recovery42.At))
		return s, nil, nil
	}
	if !s.admit38(c, h) {
		return s, nil, denied
	}
	nextPo, ok := s.membershipPo(c, h)
	if !ok {
		return s, nil, denied
	}
	if c.Admission != nil {
		account := s.Reg.Queue[c.Admission.Candidate].Member.Account
		nextPo.Operators[account].Identity = c.Admission.Identity
	}
	if c.Review != "" {
		v := s.Reg.Queue[id]
		if !c.Add || !validReview7(c.Review) || v.Review != "" || s.Reg.Owners[c.Review] != "" && s.Reg.Owners[c.Review] != id {
			return s, nil, denied
		}
		s.PoES = nextPo
		s.Reg.Owners = maps.Clone(s.Reg.Owners)
		if s.Reg.Owners == nil {
			s.Reg.Owners = map[string]string{}
		}
		s.Reg.Owners[c.Review] = id
		v.Review = c.Review
		s.Reg.Queue = maps.Clone(s.Reg.Queue)
		s.Reg.Queue[id] = v
		s.Version++
		s.WaitUntil = h + 3
		s.event7("Standby approved " + id[:12])
		return s, nil, nil
	}
	s.Reg.Queue = maps.Clone(s.Reg.Queue)
	if c.Add {
		delete(s.Reg.Queue, id)
		s.event7("Admission " + id[:12])
	} else {
		s.event7("Exit " + id[:12])
		if c.Swap != "" {
			delete(s.Reg.Queue, c.Swap)
			s.event7("Replacement " + c.Swap[:12])
		}
	}
	s.PoES = nextPo
	s.Members = list
	s.Version++
	s.WaitUntil = h + 3
	u := ab.Ed25519ValidatorUpdate(c.Member.Validator, power)
	return s, &u, nil
}
func (a *App5) Info(context.Context, *ab.RequestInfo) (*ab.ResponseInfo, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	r := &ab.ResponseInfo{LastBlockHeight: a.state.Height}
	if a.state.Height > 0 {
		r.LastBlockAppHash = digest5(a.state)
	}
	return r, nil
}
func (a *App5) InitChain(_ context.Context, r *ab.RequestInitChain) (*ab.ResponseInitChain, error) {
	var f Founding
	if json.Unmarshal(r.AppStateBytes, &f) != nil || !f.verify() || f.net() != a.state.Network || r.ChainId != "msl6-"+f.net()[:32] || len(r.Validators) != len(f.Members) {
		return nil, denied
	}
	want := map[string]bool{}
	for _, m := range f.Members {
		want[string(m.Validator)] = true
	}
	for _, v := range r.Validators {
		key := string(v.PubKey.GetEd25519())
		if v.Power != 1 || !want[key] {
			return nil, denied
		}
		delete(want, key)
	}
	return &ab.ResponseInitChain{}, nil
}
func (a *App5) CheckTx(_ context.Context, r *ab.RequestCheckTx) (*ab.ResponseCheckTx, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.pool.check(a.state, r.Tx, true, r.Type == ab.CheckTxType_Recheck) {
		return &ab.ResponseCheckTx{Code: 1, Log: "invalid or expired"}, nil
	}
	return &ab.ResponseCheckTx{}, nil
}
func (a *App5) FinalizeBlock(_ context.Context, r *ab.RequestFinalizeBlock) (*ab.ResponseFinalizeBlock, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.Height != a.state.Height+1 {
		return nil, denied
	}
	s := a.state
	budget, txs, ids, err := s.checkBlock39(r.Txs, r.Height)
	if err != nil {
		return nil, err
	}
	request := *r
	request.Txs = txs
	r = &request
	out := new(ab.ResponseFinalizeBlock)
	a.records211 = map[string][]byte{}
	s.begin7(r)
	s.beginPo(r)
	s.Day = max(s.Day, r.Time.Unix()/86400)
	for i := 0; i < len(r.Txs); {
		if next, n, _ := s.batchVM(r.Txs[i:], r.Height); n > 0 {
			s = next
			i += n
			for range n {
				out.TxResults = append(out.TxResults, new(ab.ExecTxResult))
			}
			continue
		}
		if next, n := s.batch6(r.Txs[i:], r.Height); n > 0 {
			s = next
			i += n
			for range n {
				out.TxResults = append(out.TxResults, new(ab.ExecTxResult))
			}
			continue
		}
		tx := r.Txs[i]
		i++
		v := new(ab.ExecTxResult)
		next, u, e := s.apply(tx, r.Height)
		if e != nil {
			if a.state.Capacity != nil {
				return nil, denied
			}
			v.Code = 1
		} else {
			if u != nil && len(s.Members) == len(next.Members) {
				for _, m := range next.Members {
					if _, ok := s.Reg.Queue[hash(m)]; ok {
						out.ValidatorUpdates = append(out.ValidatorUpdates, ab.Ed25519ValidatorUpdate(m.Validator, 1))
					}
				}
			}
			s = next
			if s.Pay != nil && s.Pay != a.state.Pay {
				var item Item5
				if json.Unmarshal(tx, &item) == nil && item.Pay != nil {
					x := item.Pay.Terms
					if o, ok := s.Pay.Orders[x.Merchant+"/"+x.ID]; ok && o.Height == r.Height && isOrder211(item.Pay.Kind) {
						s.event211(o, a.records211)
					}
				}
			}
			if u != nil {
				out.ValidatorUpdates = append(out.ValidatorUpdates, *u)
			}
		}
		out.TxResults = append(out.TxResults, v)
	}
	s.tick22(r.Height)
	s.close211(r.Height, a.records211)
	s.pay8(a.state, r)
	s.closePo()
	out.ValidatorUpdates = append(out.ValidatorUpdates, s.finish42(r.Height)...)
	s.advance11(a.state, r.Height)
	if e := s.finish39(budget); e != nil {
		return nil, e
	}
	if _, ok := s.audit8(); !ok {
		return nil, denied
	}
	s.Height = r.Height
	a.included39 = ids
	a.pending = s
	meta, tree := commitmentFrom(s, a.finalizeTree)
	a.finalizeTree = tree
	out.AppHash = light6.Root(meta, tree.Nodes[1])
	return out, nil
}
func (a *App5) Commit(context.Context, *ab.RequestCommit) (*ab.ResponseCommit, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending.Height != a.state.Height+1 {
		return nil, denied
	}
	raw, e := encode9(a.pending, 3)
	if e != nil {
		return nil, e
	}
	if e = a.rocks.commit211(a.pending, raw, a.pending.Height%64 == 0, a.records211); e != nil {
		return nil, e
	}
	a.records211 = nil
	a.lastBlock211 = time.Now()
	a.detector.observe(a.state, a.pending)
	a.previous = a.state
	a.state = a.pending
	a.pool.prune(a.state, a.included39)
	if a.state.Height%64 == 0 {
		if e := archive6(filepath.Dir(a.file), a.state); e != nil {
			a.guard.log.record("Archive write failed", -1)
		} else if e := a.rocks.prune(a.state); e != nil {
			a.guard.log.record("Prune held "+e.Error(), -1)
		}
	}
	return &ab.ResponseCommit{}, nil
}
func (a *App5) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && r.URL.Path == "/v39/capacity" {
		a.status39(w)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v43/readiness" {
		a.report43(w)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v42/consensus" {
		a.report42(w)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v38/monitor" {
		a.report38(w)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v37/poes" {
		s := a.view11()
		w.Header().Set("Content-Type", "application/json")
		w.Write(enc(s.reportPo()))
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v23/") {
		a.api23(w, r)
		return
	}
	if r.URL.Path == "/security14" || r.URL.Path == "/v14/security" {
		a.monitor14(w, r)
		return
	}
	if r.Method == "POST" && a.restricted14() {
		w.WriteHeader(503)
		return
	}
	if o := r.Header.Get("Origin"); o == "https://wallet.msl.invalid" || o == "null" {
		w.Header().Set("Access-Control-Allow-Origin", o)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
		if r.Method == "OPTIONS" {
			w.WriteHeader(204)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "GET" && r.URL.Path == "/v11/network" {
		w.Write(enc(networkIdentity(a.view11())))
		return
	}
	if r.Method == "POST" && r.URL.Path == "/v12/delta" {
		a.delta12(w, r)
		return
	}
	if a.http22(w, r) {
		return
	}
	if a.gateway16(w, r) {
		return
	}
	if a.http11(w, r) {
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v9/storage" && a.rocks != nil {
		a.mu.RLock()
		status := a.rocks.info9()
		a.mu.RUnlock()
		w.Write(enc(status))
		return
	}
	if r.Method == "GET" && (r.URL.Path == "/economy" || r.URL.Path == "/v8/economy") {
		a.show8(w, r)
		return
	}
	if r.Method == "GET" && (r.URL.Path == "/validators" || r.URL.Path == "/v7/status") {
		a.dashboard7(w, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v6/proof" {
		id := r.URL.Query().Get("id")
		if _, ok := public(id); !ok || len(id) != 45 {
			w.WriteHeader(400)
			return
		}
		p, _, e := a.proof(id)
		if e != nil {
			w.WriteHeader(503)
			return
		}
		w.Write(enc(p))
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v5/account" {
		id := r.URL.Query().Get("id")
		if _, ok := public(id); !ok {
			w.WriteHeader(400)
			return
		}
		a.mu.RLock()
		s := a.state
		a.mu.RUnlock()
		ac := account(s.Ledger, id)
		history := []Payment5{}
		for i := len(s.History) - 1; i >= 0; i-- {
			p := s.History[i]
			if p.From == id || p.To == id {
				history = append(history, p)
			}
		}
		w.Write(enc(map[string]any{"net": s.Network, "height": s.Height, "balance": ac.Balance, "nonce": *ac.Nonce, "fee": s.Ledger.Fee, "history": history, "validators": len(s.Members), "epoch": s.Version}))
		return
	}
	if r.Method != "POST" || r.URL.Path != "/v5/submit" || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(403)
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 256000))
	if e != nil {
		w.WriteHeader(400)
		return
	}
	raw, e = a.collect11(raw)
	if e != nil {
		w.WriteHeader(409)
		return
	}
	wire, e := a.view11().wire39(raw)
	if e != nil {
		w.WriteHeader(400)
		return
	}
	check := a.precheck39(wire)
	if check.Code != 0 {
		if out, ok := w.(*watched); ok {
			out.bad = true
		}
		w.WriteHeader(409)
		return
	}
	var tx Item5
	if json.Unmarshal(raw, &tx) == nil && tx.Transfer != nil {
		a.guard.transfer(*tx.Transfer)
	}
	b := enc(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "broadcast_tx_sync", "params": map[string]any{"tx": wire}})
	client := http.Client{Timeout: 5 * time.Second}
	res, e := client.Post(a.rpc, "application/json", bytes.NewReader(b))
	if e != nil {
		w.WriteHeader(503)
		return
	}
	defer res.Body.Close()
	var ack struct {
		Result *struct {
			Code int
			Hash string
		}
	}
	if json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&ack) != nil || ack.Result == nil || ack.Result.Code != 0 || len(ack.Result.Hash) != 64 {
		w.WriteHeader(409)
		return
	}
	w.WriteHeader(202)
	w.Write(enc(map[string]string{"queued": ack.Result.Hash}))
}
func chainCLI(dir string) {
	args := os.Args
	f := load5(dir)
	if args[1] == "endorse" {
		var k Secret5
		must(read(filepath.Join(dir, "operator.key"), &k))
		var c Change5
		must(read(args[3], &c.Member))
		if !c.Member.valid() || hash(c.Member) != args[4] || args[5] != "add" && args[5] != "remove" && args[5] != "review" && args[5] != "swap" {
			panic("review candidate hash")
		}
		c.Add = args[5] == "add" || args[5] == "review"
		if args[5] == "review" || args[5] == "swap" {
			if (len(args) != 9 && len(args) != 10) || !validReview7(args[8]) {
				panic("missing reviewed digest")
			}
			if args[5] == "review" {
				c.Review = args[8]
			} else {
				c.Swap = args[8]
			}
		}
		epoch, e := strconv.Atoi(args[6])
		must(e)
		offset := 8
		if c.Review != "" || c.Swap != "" {
			offset++
		}
		if len(args) == offset+1 {
			c.Admission = new(Admission38)
			must(read(args[offset], c.Admission))
		} else if len(args) != offset {
			panic("unexpected arguments")
		}
		c.Epoch = epoch
		c.Votes = []Ballot5{{k.Admin.Public().(ed25519.PublicKey), (VotingKey{Ed: k.Admin, Seed: k.Seed}).sign(c.message(f.net()))}}
		must(persist(args[7], c))
		return
	}
	if args[1] == "motion" {
		var out Change5
		for i, file := range args[3:] {
			var c Change5
			must(read(file, &c))
			if i == 0 {
				out = c
			} else {
				if !bytes.Equal(c.message(f.net()), out.message(f.net())) {
					panic("different proposals")
				}
				out.Votes = append(out.Votes, c.Votes...)
			}
		}
		fmt.Println(string(enc(Item5{Change: &out})))
		return
	}
	if args[1] == "pin" {
		fmt.Println(pin6(f))
		return
	}
	if args[1] == "network-id" {
		fmt.Println(f.net())
		return
	}
	fd, e := os.Open(dir)
	must(e)
	defer fd.Close()
	must(syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	base, e := strconv.Atoi(args[3])
	must(e)
	if base < 1024 || base > 65000 {
		panic("port")
	}
	addr := func(i int) string { return fmt.Sprintf("127.0.0.1:%d", base+i) }
	a := &App5{file: filepath.Join(dir, "state9.rocks"), rpc: "http://" + addr(1)}
	a.rocks, a.state, e = attach9(dir, f)
	must(e)
	defer a.rocks.close()
	a.setup11(dir)
	must(a.configure14(dir))
	a.guard.watch(dir, filepath.Join(dir, "founding.json"), filepath.Join(dir, "config/genesis.json"))
	service, e := srv.NewServer("tcp://"+addr(2), "socket", a)
	must(e)
	must(service.Start())
	stop23 := a.start23()
	defer stop23()
	stopHooks := a.startHooks211()
	defer stopHooks()
	label := "MSL9"
	if a.state.Plan != nil {
		label = "MSL11"
	}
	fmt.Println(label, a.state.Network, "wallet", addr(3))
	must(listen(server(addr(3), a.guard.wrap(a, nil))))
}
func candidateID(path string) string {
	var c Founder
	must(read(path, &c))
	if !c.valid() {
		panic("invalid candidate")
	}
	return hash(c)
}
