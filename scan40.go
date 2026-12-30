package main

/*
#include <stdint.h>
#include <stddef.h>
int scan_total40(const uint8_t*,size_t,uint64_t);
*/
import "C"

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"io"
	"math/big"
	sc "msl.local/executor/scan40"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var dispute40 = errors.New("finalized checkpoint conflict")
var lag40 = errors.New("observer lag")

func anchor40(r Record111, c config12) (tip string, err error) {
	defer func() {
		if recover() != nil {
			err = denied
		}
	}()
	var h cm.SignedHeader
	if r.verify(c.Network, c.Pin) != nil || cjson.Unmarshal(r.Header, &h) != nil || len(h.LastBlockID.Hash) != 32 {
		return "", denied
	}
	return hex.EncodeToString(h.LastBlockID.Hash), nil
}
func build40(r Record111, c config12, old *sc.Snapshot, archive bool, next func(int64) ([]byte, error)) (out *sc.Snapshot, err error) {
	defer func() {
		if recover() != nil {
			out = nil
			err = denied
		}
	}()
	tip, e := anchor40(r, c)
	if e != nil {
		return nil, e
	}
	s := r.State
	x := &sc.Snapshot{Network: c.Network, Pin: c.Pin, Root: root11(s), Archive: archive}
	if s.VM != nil {
		for _, t := range s.VM.List() {
			x.Registry = append(x.Registry, sc.Asset{Contract: t.Address.Hex(), Standard: t.Standard, Name: t.Name, Symbol: t.Symbol, Owner: t.Owner.Hex(), Reviewer: t.Reviewer.Hex(), Logo: t.Logo.Hex(), Initial: t.Initial, Cap: t.Cap, Warnings: strings.Join(t.Warnings, " "), Height: t.Height, Decimals: t.Decimals, Flags: t.Flags, FeeBps: t.FeeBps})
		}
		x.Runtimes = map[string]string{}
		for a, c := range s.VM.Accounts {
			if len(c.Code) > 0 {
				x.Runtimes[strings.ToLower(a.Hex())] = "0x" + hex.EncodeToString(c.Code)
			}
		}
	}
	x.Supply = strconv.FormatUint(cap8-s.Ledger.Burn, 10)
	if old != nil {
		if old.Network != x.Network || old.Pin != x.Pin || old.Archive != archive || old.Tip().Height > s.Height {
			return nil, lag40
		}
		if old.Tip().Height == s.Height {
			if old.Root != x.Root || old.Tip().Hash != tip {
				return nil, dispute40
			}
			return old, nil
		}
		x.Blocks = append(x.Blocks, old.Blocks...)
		x.Transactions = append(x.Transactions, old.Transactions...)
	}
	var units []byte
	for id, a := range s.Ledger.Accounts {
		if len(units) > 0 {
			units = append(units, 10)
		}
		units = append(units, a.Balance...)
		x.Accounts = append(x.Accounts, sc.Address{Address: id, Balance: a.Balance, Shard: lane11(id, s.Plan.Count)})
	}
	liquid, ok := s.audit8()
	if !ok || len(units) == 0 || C.scan_total40((*C.uint8_t)(&units[0]), C.size_t(len(units)), C.uint64_t(liquid)) != 1 {
		return nil, denied
	}
	sort.Slice(x.Accounts, func(i, j int) bool { return x.Accounts[i].Address < x.Accounts[j].Address })
	hx := hex.EncodeToString
	prev := ""
	if old != nil {
		prev = old.Tip().Hash
	}
	for h := int64(len(x.Blocks)) + 1; h <= s.Height; h++ {
		raw, e := next(h)
		if e != nil {
			return nil, e
		}
		var b cm.Block
		if len(raw) > maxLine39 || cjson.Unmarshal(raw, &b) != nil || b.Height != h || b.ChainID != "msl6-"+s.Network[:32] || b.ValidateBasic() != nil || !bytes.Equal(b.DataHash, b.Txs.Hash()) {
			return nil, denied
		}
		if hx(b.LastBlockID.Hash) != prev || old != nil && h == old.Tip().Height+1 && hx(b.AppHash) != old.Root {
			return nil, dispute40
		}
		p, e := b.ToProto()
		if e != nil {
			return nil, e
		}
		z := sc.Block{Height: h, Hash: hx(b.Hash()), Parent: prev, PreviousStateRoot: hx(b.AppHash), DataHash: hx(b.DataHash), Proposer: hx(b.ProposerAddress), Time: b.Time.UTC(), Bytes: p.Size(), Count: len(b.Txs)}
		x.Blocks = append(x.Blocks, z)
		prev = z.Hash
		for _, raw := range b.Txs {
			t := sc.Tx{Hash: hx(raw.Hash()), Height: h, Result: "included · execution unknown"}
			var m Item5
			if bytes.HasPrefix(raw, magic39) {
				if !s.decode39(raw, &m) {
					return nil, denied
				}
			} else if json.Unmarshal(raw, &m) != nil {
				return nil, denied
			}
			if m.VM != nil {
				tx, _, err := m.VM.Decode(s.Network)
				if err != nil {
					return nil, denied
				}
				t.VMHash = tx.Hash().Hex()[2:]
				if s.VM != nil {
					for _, r := range s.VM.Receipts {
						if r.Tx == tx.Hash() && r.Height == uint64(h) {
							t.Result = "MSLVM reverted"
							if r.Status == 1 {
								t.Result = "MSLVM succeeded"
							}
							t.GasUsed = r.GasUsed
							t.Events = string(enc(r.Logs))
							t.VMFeeWei = new(big.Int).Mul(r.Price, new(big.Int).SetUint64(r.GasUsed)).String()
							if r.Contract != nil {
								t.Contract = r.Contract.Hex()
							}
							break
						}
					}
				}
			}
			if v := m.Transfer; v != nil {
				t.Payment = hash(*v)
				t.From = v.From
				t.To = v.To
				t.Amount = v.Value
				t.Fee = v.Fee
				if v.Nonce != nil {
					t.Nonce = strconv.FormatUint(*v.Nonce, 10)
				}
			}
			x.Transactions = append(x.Transactions, t)
		}
	}
	if prev != tip {
		return nil, dispute40
	}
	// Only a match in the signed receipt window can upgrade execution status.
	receipts := map[string]Payment5{}
	for _, v := range s.History {
		receipts[v.ID] = v
	}
	for n, t := range x.Transactions {
		if v, ok := receipts[t.Payment]; ok && v.Height == t.Height && v.From == t.From && v.To == t.To && v.Amount == t.Amount && v.Fee == t.Fee {
			x.Transactions[n].Result = "confirmed"
			delete(receipts, t.Payment)
		}
	}
	if len(receipts) != 0 {
		return nil, denied
	}
	i, e := sc.Build(x)
	if e != nil {
		return nil, e
	}
	for _, m := range s.Members {
		id := poKey(m)
		x.Validators = append(x.Validators, sc.Validator{ID: id, Proposed: i.Proposals[id]})
	}
	return x, nil
}
func archiveScan40(dir string) (*sc.Snapshot, error) {
	var r Record111
	if read(filepath.Join(dir, "block140.json"), &r) != nil || r.State.Height != 140 {
		return nil, denied
	}
	f, e := os.Open(filepath.Join(dir, "blocks.jsonl.gz"))
	if e != nil {
		return nil, e
	}
	defer f.Close()
	g, e := gzip.NewReader(f)
	if e != nil {
		return nil, e
	}
	defer g.Close()
	a := bufio.NewScanner(io.LimitReader(g, maxStream39))
	a.Buffer(nil, maxLine39)
	x, e := build40(r, pinned13(), nil, true, func(int64) ([]byte, error) {
		if !a.Scan() {
			return nil, denied
		}
		return a.Bytes(), nil
	})
	if e != nil {
		return nil, e
	}
	if a.Scan() || a.Err() != nil {
		return nil, denied
	}
	return x, nil
}

type watcher40 struct{ Network, Pin, MirrorA, MirrorB, RPC, HybridPin42, Approvals42 string }

func (w watcher40) poll(old *sc.Snapshot) (out *sc.Snapshot, err error) {
	defer func() {
		if recover() != nil {
			err = denied
		}
	}()
	c := config12{Network: w.Network, Pin: w.Pin}
	a, e := os.Stat(w.MirrorA)
	if e != nil {
		return nil, e
	}
	b, e := os.Stat(w.MirrorB)
	if e != nil || os.SameFile(a, b) || !validOrigin12(w.RPC) {
		return nil, denied
	}
	left, e := current12(w.MirrorA, c)
	if e != nil {
		return nil, e
	}
	right, e := current12(w.MirrorB, c)
	if e != nil {
		return nil, e
	}
	lh, e := anchor40(left, c)
	if e != nil {
		return nil, e
	}
	rh, e := anchor40(right, c)
	if e != nil {
		return nil, e
	}
	if left.State.Height != right.State.Height {
		return nil, lag40
	}
	if lh != rh || root11(left.State) != root11(right.State) {
		return nil, dispute40
	}
	if err := w.hybrid42(left.State); err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}
	return build40(left, c, old, false, func(h int64) ([]byte, error) {
		res, e := client.Get(fmt.Sprintf("%s/block?height=%d", w.RPC, h))
		if e != nil {
			return nil, e
		}
		defer res.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(res.Body, maxLine39+1))
		var v struct {
			Result struct{ Block json.RawMessage }
		}
		if e != nil || len(raw) > maxLine39 || res.StatusCode != 200 || json.Unmarshal(raw, &v) != nil {
			return nil, denied
		}
		return v.Result.Block, nil
	})
}
func publish40(dir string, x *sc.Snapshot) error {
	path := filepath.Join(dir, "index.json")
	if old, e := sc.Read(path); e == nil {
		if !x.Extends(old.Snapshot) {
			return dispute40
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	if dsn := os.Getenv("SCAN40_PG"); dsn != "" {
		if e := saveSQL40(dsn, x); e != nil {
			return e
		}
	}
	return replaceSync(path, x)
}
func scanCLI40(args []string) {
	if len(args) != 4 {
		panic("scan-archive40 EVIDENCE OUT | scan-watch40 CONFIG OUT")
	}
	dir := args[3]
	must(os.MkdirAll(dir, 0700))
	lock, e := os.Open(dir)
	must(e)
	defer lock.Close()
	must(syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	if args[1] == "scan-archive40" {
		x, e := archiveScan40(args[2])
		must(e)
		must(publish40(dir, x))
		fmt.Println("signed archive", len(x.Blocks), len(x.Transactions))
		return
	}
	var w watcher40
	must(read(args[2], &w))
	var old *sc.Snapshot
	if i, e := sc.Read(dir + "/index.json"); e == nil {
		old = i.Snapshot
		if old.Archive || old.Network != w.Network || old.Pin != w.Pin {
			panic("separate output required")
		}
	} else if !os.IsNotExist(e) {
		must(e)
	}
	var status string
	if e := read(dir+"/status.json", &status); e == nil && status == "disputed" {
		panic("resolve finalized conflict first")
	} else if e != nil && !os.IsNotExist(e) {
		must(e)
	}
	delay := 2 * time.Second
	for {
		x, e := w.poll(old)
		if e == dispute40 {
			must(replaceSync(dir+"/status.json", "disputed"))
			panic(e)
		}
		if e != nil {
			must(replaceSync(dir+"/status.json", "stale"))
			delay = min(60*time.Second, delay*2)
			fmt.Println("observer unavailable or behind")
		} else {
			if old != x {
				must(publish40(dir, x))
				old = x
			}
			must(replaceSync(dir+"/status.json", "synced"))
			delay = 2 * time.Second
		}
		time.Sleep(delay)
	}
}

// Pin operator identities independently of the validator-set hash. After
// opt-in the local pins also require approvals if a later record drops PoES.
func operatorPin42(s Snapshot5) string {
	keys := []string{}
	for _, m := range s.Members {
		keys = append(keys, hash([]any{m.Validator, m.Admin, m.PQ}))
	}
	sort.Strings(keys)
	return hash([]any{"MSL/42/operators", s.Network, keys})
}
func (w watcher40) hybrid42(s Snapshot5) error {
	if w.HybridPin42 == "" && w.Approvals42 == "" && !s.enabled42() {
		return nil
	}
	if w.HybridPin42 != operatorPin42(s) || w.Approvals42 == "" {
		return denied
	}
	f, e := os.Open(filepath.Join(w.Approvals42, root11(s)+".json"))
	if e != nil {
		return e
	}
	defer f.Close()
	data, e := io.ReadAll(io.LimitReader(f, (512<<10)+1))
	var votes []Ballot5
	if e != nil || len(data) > 512<<10 || json.Unmarshal(data, &votes) != nil || !approved12(s, votes) {
		return denied
	}
	return nil
}
