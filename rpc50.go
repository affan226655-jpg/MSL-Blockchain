package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"io"
	"math/big"
	"msl.local/executor/mslvm"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

//go:embed studio50.html
var studio50 []byte

//go:embed mslvm/sample.json
var sample50 []byte

type request50 struct {
	JSONRPC, Method string
	ID              json.RawMessage
	Params          []json.RawMessage
}
type gateway50 struct {
	latest atomic.Pointer[Snapshot5]
	submit string
	limit  chan struct{}
}

func serveVM50(args []string) error {
	if len(args) != 5 {
		return denied
	}
	var w watcher40
	host, _, e := net.SplitHostPort(args[3])
	if e != nil || !net.ParseIP(host).IsLoopback() || !validOrigin12(args[4]) || read(args[2], &w) != nil {
		return denied
	}
	g := &gateway50{submit: args[4], limit: make(chan struct{}, 8)}
	go func() {
		var height int64
		var root string
		for {
			r, e := w.agree46()
			var head cm.SignedHeader
			var current *Snapshot5
			if e == nil && r.State.vmActive() && cjson.Unmarshal(r.Header, &head) == nil {
				age := time.Since(head.Time)
				if age >= -5*time.Second && age < 75*time.Second && (r.State.Height > height || r.State.Height == height && root11(r.State) == root) {
					current = &r.State
					height = current.Height
					root = root11(*current)
				}
			}
			g.latest.Store(current)
			time.Sleep(4 * time.Second)
		}
	}()
	srv := http.Server{Addr: args[3], Handler: g, ReadTimeout: 8 * time.Second, WriteTimeout: 16 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	return srv.ListenAndServe()
}
func (g *gateway50) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	if r.Method == "GET" && r.URL.Path == "/assets" {
		select {
		case g.limit <- struct{}{}:
			defer func() { <-g.limit }()
		default:
			w.WriteHeader(429)
			return
		}
		g.asset58(w, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(studio50)
		return
	}
	if r.URL.Path != "/" || r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
		http.NotFound(w, r)
		return
	}
	select {
	case g.limit <- struct{}{}:
		defer func() { <-g.limit }()
	default:
		w.WriteHeader(429)
		return
	}
	var q request50
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 135000))
	if e != nil || json.Unmarshal(b, &q) != nil || q.JSONRPC != "2.0" {
		w.WriteHeader(400)
		return
	}
	out := map[string]any{"jsonrpc": "2.0", "id": q.ID}
	s := g.latest.Load()
	if s == nil || !s.vmActive() || time.Now().Unix()-s.Reg.Now >= 90 {
		out["error"] = map[string]any{"code": -32000, "message": "No fresh verified VM checkpoint"}
	} else {
		v, e := g.handle(*s, q)
		if e != nil {
			out["error"] = map[string]any{"code": -32000, "message": e.Error()}
		} else {
			out["result"] = v
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(enc(out))
}
func (g *gateway50) handle(s Snapshot5, q request50) (any, error) {
	p := q.Params
	arg := func(i int, d any) bool { return i < len(p) && string(p[i]) != "null" && json.Unmarshal(p[i], d) == nil }
	hex := hexutil.EncodeUint64
	b := s.vmBlock(s.Height)
	v := s.vmState()
	var id common.Hash
	var a common.Address
	var tag string
	switch q.Method {
	case "msl_tokens", "msl_createToken", "msl_scanToken", "msl_tokenAction", "msl_plan", "msl_planData", "msl_approveAction":
		if !b.Native58 {
			return nil, denied
		}
		return s.action58(q)
	case "eth_chainId":
		return hex(mslvm.ID(s.Network)), nil
	case "net_version":
		return strconv.FormatUint(mslvm.ID(s.Network), 10), nil
	case "eth_accounts":
		return []string{}, nil
	case "eth_syncing":
		return false, nil
	case "eth_blockNumber":
		return hex(b.Height), nil
	case "eth_gasPrice", "eth_maxPriorityFeePerGas":
		return hex(b.Floor), nil
	case "msl_network":
		return map[string]any{"network": s.Network, "height": s.Height, "pay": mslvm.Pay, "chain": hex(mslvm.ID(s.Network)), "native58": b.Native58, "gasCurrency": "MSL", "gasPrice": hex(b.Floor)}, nil
	case "msl_order":
		if !arg(0, &a) || !arg(1, &id) {
			return nil, denied
		}
		status, payee, amount, end := v.Order(a, id)
		return map[string]any{"status": status, "merchant": payee, "amount": hexutil.EncodeBig(amount), "expiry": hex(end)}, nil
	case "msl_sample":
		return json.RawMessage(sample50), nil
	case "eth_getBlockByNumber":
		if !arg(0, &tag) || tag != "latest" && tag != "pending" && tag != hex(b.Height) {
			return nil, nil
		}
		var used uint64
		hashes := []common.Hash{}
		for _, r := range v.Receipts {
			if r.Height == b.Height {
				used += r.GasUsed
				hashes = append(hashes, r.Tx)
			}
		}
		parent := b
		parent.Height--
		return map[string]any{"number": hex(b.Height), "timestamp": hex(b.Time), "hash": b.Hash(), "parentHash": parent.Hash(), "gasUsed": hex(used), "gasLimit": hex(8192000), "transactions": hashes, "baseFeePerGas": "0x0", "extraData": "0x", "miner": mslvm.Fees, "difficulty": "0x0", "uncles": []string{}}, nil
	case "eth_getTransactionReceipt", "eth_getTransactionByHash":
		if !arg(0, &id) {
			return nil, denied
		}
		for _, r := range v.Receipts {
			if r.Tx != id {
				continue
			}
			var tx types.Transaction
			if tx.UnmarshalBinary(r.Raw) != nil {
				return nil, denied
			}
			block := mslvm.Block{Network: s.Network, Height: r.Height}
			info := map[string]any{"blockNumber": hex(r.Height), "blockHash": block.Hash(), "transactionIndex": hex(r.Index), "from": r.From, "to": r.To}
			if q.Method == "eth_getTransactionByHash" {
				if json.Unmarshal(enc(&tx), &info) != nil {
					return nil, denied
				}
				return info, nil
			}
			cumulative := uint64(0)
			for _, other := range v.Receipts {
				if other.Height == r.Height && other.Index <= r.Index {
					cumulative += other.GasUsed
				}
			}
			info["status"] = hex(r.Status)
			info["transactionHash"] = id
			info["gasUsed"] = hex(r.GasUsed)
			info["cumulativeGasUsed"] = hex(cumulative)
			info["effectiveGasPrice"] = hexutil.EncodeBig(r.Price)
			info["contractAddress"] = r.Contract
			info["logs"] = r.Logs
			info["type"] = hex(uint64(tx.Type()))
			info["logsBloom"] = types.CreateBloom(&types.Receipt{Logs: r.Logs})
			info["sponsor"] = r.Sponsor
			return info, nil
		}
		return nil, nil
	case "eth_sendRawTransaction", "msl_sendSponsored", "msl_sendWithPlan":
		var req mslvm.Request
		if (q.Method == "eth_sendRawTransaction" && len(q.Params) != 1) || (q.Method != "eth_sendRawTransaction" && len(q.Params) != 2) {
			return nil, denied
		}
		if q.Method == "msl_sendWithPlan" {
			var owner common.Address
			if !arg(1, &owner) {
				return nil, denied
			}
			req.Plan = &owner
		}
		if !arg(0, &req.Raw) || q.Method == "msl_sendSponsored" && !arg(1, &req.SponsorSig) {
			return nil, denied
		}
		tx, _, e := req.Decode(s.Network)
		if e != nil {
			return nil, e
		}
		if _, e = s.executeVM(req, s.Height+1); e != nil {
			return nil, e
		}
		client := http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}
		res, e := client.Post(g.submit+"/v5/submit", "application/json", bytes.NewReader(enc(Item5{VM: &req})))
		if e != nil {
			return nil, denied
		}
		defer res.Body.Close()
		if res.StatusCode != 202 {
			return nil, fmt.Errorf("submission not acknowledged, check receipt before retry")
		}
		return tx.Hash(), nil
	case "eth_estimateGas", "eth_call":
		var x struct {
			From        common.Address
			To          *common.Address
			Value       *hexutil.Big
			Data, Input hexutil.Bytes
			Gas         hexutil.Uint64
		}
		if !arg(0, &x) || len(x.Data) > 0 && len(x.Input) > 0 && !bytes.Equal(x.Data, x.Input) {
			return nil, denied
		}
		if len(x.Data) == 0 {
			x.Data = x.Input
		}
		amount := new(big.Int)
		if x.Value != nil {
			amount = x.Value.ToInt()
		}
		limit := uint64(x.Gas)
		if limit == 0 {
			limit = mslvm.Gas
		}
		funded, _, e := s.fundVM(x.From)
		if e != nil {
			return nil, e
		}
		b.Height++
		data, gas, e := funded.Call(b, x.From, x.To, x.Data, amount, limit)
		if e != nil {
			return nil, e
		}
		if q.Method == "eth_call" {
			return hexutil.Encode(data), nil
		}
		estimate := min(limit, gas+gas/5+1000)
		if _, _, e := funded.Call(b, x.From, x.To, x.Data, amount, estimate); e != nil {
			estimate = limit
		}
		return hex(estimate), nil
	case "eth_getCode", "eth_getBalance", "eth_getTransactionCount", "eth_getStorageAt", "msl_deposit", "msl_verify":
		if !arg(0, &a) {
			return nil, denied
		}
		switch q.Method {
		case "msl_deposit":
			if a == (common.Address{}) || a == mslvm.Pay || a == mslvm.Fees {
				return nil, denied
			}
			return s.depositVM(a), nil
		case "eth_getCode":
			return hexutil.Encode(v.Accounts[a].Code), nil
		case "eth_getTransactionCount":
			return hex(v.Accounts[a].Nonce), nil
		case "eth_getStorageAt":
			var k hexutil.Big
			if !arg(1, &k) || k.ToInt().BitLen() > 256 {
				return nil, denied
			}
			return v.Accounts[a].Slots[common.BigToHash(k.ToInt())], nil
		case "msl_verify":
			var code hexutil.Bytes
			if !arg(1, &code) || len(code) == 0 {
				return nil, denied
			}
			return map[string]any{"match": bytes.Equal(code, v.Accounts[a].Code), "runtimeHash": crypto.Keccak256Hash(v.Accounts[a].Code), "height": s.Height}, nil
		}
		funded, _, e := s.fundVM(a)
		if e != nil {
			return nil, e
		}
		return hexutil.EncodeBig(funded.Balance(a)), nil
	}
	return nil, fmt.Errorf("unsupported MSLVM method")
}
