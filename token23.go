package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Read-only adapter for an operator's local EVM test network. The operator
// trusts the local execution client for finalized logs and ERC-20 balances.
const erc23 = "LOCAL-USD"
const transfer23 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

type token23 struct {
	Port              int
	Genesis, Contract string
	Addresses         []string
}
type head23 struct{ Number, Hash string }
type log23 struct {
	Address, BlockNumber, BlockHash, TransactionHash, LogIndex, Data string
	Topics                                                           []string
	Removed                                                          bool
}

func hex23(v string, n int) bool {
	if len(v) != 2*n+2 || !strings.HasPrefix(v, "0x") || v != strings.ToLower(v) {
		return false
	}
	_, e := hex.DecodeString(v[2:])
	return e == nil
}
func addr23(v string) bool { return hex23(v, 20) && v != "0x"+strings.Repeat("0", 40) }
func quantity23(v string) int64 {
	if !strings.HasPrefix(v, "0x") {
		return -1
	}
	n, e := strconv.ParseInt(v[2:], 16, 64)
	if e != nil || fmt.Sprintf("0x%x", n) != v {
		return -1
	}
	return n
}
func (b *business23) enableToken(t token23) error {
	if b.Token != nil || t.Port < 1024 || t.Port > 65535 || !hex23(t.Genesis, 32) || !addr23(t.Contract) || len(t.Addresses) < 1 || len(t.Addresses) > 32 {
		return denied
	}
	for _, v := range t.Addresses {
		if !addr23(v) || v == t.Contract || b.Tiers[v] != "" {
			return denied
		}
		b.Tiers[v] = "hot"
	}
	b.Token = &t
	b.Rails[erc23] = rail23{}
	b.note("token", erc23, hash(t))
	return nil
}
func (b *business23) syncToken() error {
	t := b.Token
	if t == nil {
		return denied
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}
	call := func(method string, params []any, dst any) error {
		req, e := http.NewRequestWithContext(ctx, "POST", fmt.Sprintf("http://127.0.0.1:%d", t.Port), bytes.NewReader(enc(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})))
		if e != nil {
			return e
		}
		req.Header.Set("Content-Type", "application/json")
		res, e := client.Do(req)
		if e != nil {
			return e
		}
		defer res.Body.Close()
		var reply struct {
			ID            int
			Result, Error json.RawMessage
		}
		if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&reply) != nil || reply.ID != 1 || len(reply.Error) > 0 || string(reply.Result) == "null" || json.Unmarshal(reply.Result, dst) != nil {
			return denied
		}
		return nil
	}
	header := func(tag string) (head23, error) {
		var h head23
		if call("eth_getBlockByNumber", []any{tag, false}, &h) != nil || !hex23(h.Hash, 32) || quantity23(h.Number) < 0 {
			return h, denied
		}
		return h, nil
	}
	var chain string
	if call("eth_chainId", []any{}, &chain) != nil || chain != "0x7a69" {
		return denied
	}
	genesis, e := header("0x0")
	if e != nil || genesis.Hash != t.Genesis || genesis.Number != "0x0" {
		return denied
	}
	tip, e := header("finalized")
	h := quantity23(tip.Number)
	prev := b.Rails[erc23]
	if e != nil || h < 1 || h < prev.Height {
		return denied
	}
	if prev.Height > 0 {
		old, e := header(fmt.Sprintf("0x%x", prev.Height))
		if e != nil || old.Hash != prev.Root || quantity23(old.Number) != prev.Height {
			return denied
		}
		if prev.Height == h {
			if tip.Hash != prev.Root {
				return denied
			}
			return nil
		}
	}
	view := func(data string) (*big.Int, error) {
		var v string
		if call("eth_call", []any{map[string]string{"to": t.Contract, "data": data}, tip.Number}, &v) != nil || !hex23(v, 32) {
			return nil, denied
		}
		n, _ := new(big.Int).SetString(v[2:], 16)
		return n, nil
	}
	decimals, e := view("0x313ce567")
	if e != nil || decimals.Cmp(big.NewInt(6)) != 0 {
		return denied
	}
	var payments []Payment5
	if prev.Height > 0 {
		var logs []log23
		filter := map[string]any{"address": t.Contract, "fromBlock": fmt.Sprintf("0x%x", prev.Height+1), "toBlock": tip.Number, "topics": []string{transfer23}}
		if call("eth_getLogs", []any{filter}, &logs) != nil || len(logs) > 1024 {
			return denied
		}
		last, idx := prev.Height, int64(-1)
		for _, l := range logs {
			height, index := quantity23(l.BlockNumber), quantity23(l.LogIndex)
			if l.Removed || height <= prev.Height || height > h || height < last || index < 0 || height == last && index <= idx || !hex23(l.TransactionHash, 32) || !hex23(l.BlockHash, 32) || l.Address != t.Contract || len(l.Topics) != 3 || l.Topics[0] != transfer23 || !hex23(l.Data, 32) {
				return denied
			}
			last, idx = height, index
			for _, topic := range l.Topics[1:] {
				if !hex23(topic, 32) || !strings.HasPrefix(topic, "0x"+strings.Repeat("0", 24)) {
					return denied
				}
			}
			from, to := "0x"+l.Topics[1][26:], "0x"+l.Topics[2][26:]
			if b.Tiers[from] == "" && b.Tiers[to] == "" {
				continue
			}
			n, _ := new(big.Int).SetString(l.Data[2:], 16)
			if n.Sign() == 0 || from == to {
				continue
			}
			id := hash([]any{t.Genesis, t.Contract, l.TransactionHash, index})
			payments = append(payments, Payment5{ID: id, From: from, To: to, Amount: n.String(), Height: height, Fee: "0"})
		}
	}
	balances := map[string]string{}
	for _, addr := range t.Addresses {
		n, e := view("0x70a08231" + strings.Repeat("0", 24) + addr[2:])
		if e != nil {
			return e
		}
		if prev.Height > 0 {
			expected, ok := new(big.Int).SetString(prev.Balances[addr], 10)
			if !ok {
				return denied
			}
			for _, p := range payments {
				v, _ := new(big.Int).SetString(p.Amount, 10)
				if p.To == addr {
					expected.Add(expected, v)
				}
				if p.From == addr {
					expected.Sub(expected, v)
				}
			}
			if expected.Cmp(n) != 0 {
				return denied
			}
		}
		balances[addr] = n.String()
	}
	end, e := header(tip.Number)
	if e != nil || end != tip {
		return denied
	}
	return b.apply(erc23, h, tip.Hash, payments, balances)
}
