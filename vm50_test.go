package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/binary"
	"encoding/json"
	ab "github.com/cometbft/cometbft/abci/types"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"math/big"
	"msl.local/executor/mslvm"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func signVM(k *ecdsa.PrivateKey, net string, n uint64, to *common.Address, value int64, data []byte) mslvm.Request {
	limit := uint64(300000)
	if to == nil {
		limit = mslvm.Gas
	}
	tx, e := types.SignTx(types.NewTx(&types.LegacyTx{Nonce: n, Gas: limit, GasPrice: big.NewInt(mslvm.Price), To: to, Value: big.NewInt(value), Data: data}), types.LatestSignerForChainID(new(big.Int).SetUint64(mslvm.ID(net))), k)
	must(e)
	raw, e := tx.MarshalBinary()
	must(e)
	return mslvm.Request{Raw: raw}
}
func TestPayment50(t *testing.T) {
	k, _ := crypto.GenerateKey()
	a := crypto.PubkeyToAddress(k.PublicKey)
	k2, _ := crypto.GenerateKey()
	merchant := crypto.PubkeyToAddress(k2.PublicKey)
	b := mslvm.Block{Network: "net", Height: 11, Time: 1700000000}
	s, _ := mslvm.State{}.Credit(a, 1e8)
	s, _ = s.Credit(merchant, 1e8)
	amount := int64(20000000)
	input := append([]byte{2}, crypto.Keccak256([]byte("invoice"))...)
	input = append(input, merchant[:]...)
	input = binary.BigEndian.AppendUint64(input, 15)
	if _, _, e := s.Execute(b, mslvm.Request{Raw: []byte{1}}); e == nil {
		t.Fatal("invalid wire")
	}
	before := s.Balance(merchant)
	q := signVM(k, b.Network, 0, &mslvm.Pay, amount, input)
	tx, _, _ := q.Decode(b.Network)
	q.SponsorSig, _ = crypto.Sign(mslvm.SponsorDigest(tx).Bytes(), k2)
	v, r, e := s.Execute(b, q)
	if e != nil || r.Status != 1 || r.Sponsor == nil || v.Balance(mslvm.Pay).Int64() != amount || before.Cmp(v.Balance(merchant)) <= 0 {
		t.Fatal("hold", e, r.Status)
	}
	if state, payee, held, end := v.Order(a, common.BytesToHash(input[1:33])); state != 2 || payee != merchant || held.Int64() != amount || end != 15 {
		t.Fatal("escrow terms")
	}
	input[0] = 3
	intruder, _ := crypto.GenerateKey()
	v, _ = v.Credit(crypto.PubkeyToAddress(intruder.PublicKey), 1e8)
	w, r, e := v.Execute(b, signVM(intruder, b.Network, 0, &mslvm.Pay, 0, input))
	if e != nil || r.Status != 0 || w.Balance(crypto.PubkeyToAddress(intruder.PublicKey)).Cmp(v.Balance(crypto.PubkeyToAddress(intruder.PublicKey))) >= 0 || w.Balance(mslvm.Pay).Int64() != amount {
		t.Fatal("permission rollback", e)
	}
	x, r, e := w.Execute(b, signVM(k, b.Network, 1, &mslvm.Pay, 0, input))
	if e != nil || r.Status != 1 || x.Balance(mslvm.Pay).Sign() != 0 || len(r.Logs) != 1 {
		t.Fatal("release", e)
	}
	b.Height = 15
	input[0] = 4
	y, r, e := x.Execute(b, signVM(k, b.Network, 2, &mslvm.Pay, 0, input))
	if e != nil || r.Status != 0 || !y.Valid() {
		t.Fatal("duplicate", e)
	}
	z, r, e := w.Execute(b, signVM(k, b.Network, 1, &mslvm.Pay, 0, input))
	if e != nil || r.Status != 1 || z.Balance(mslvm.Pay).Sign() != 0 {
		t.Fatal("refund", e)
	}
	input[0] = 1
	input[1] ^= 1
	binary.BigEndian.PutUint64(input[53:], 0)
	_, r, e = z.Execute(b, signVM(k, b.Network, 2, &mslvm.Pay, amount, input))
	if e != nil || r.Status != 1 {
		t.Fatal("payment", e)
	}
}
func TestValidator50(t *testing.T) {
	s := adaptive39(t)
	k, _ := crypto.GenerateKey()
	a := crypto.PubkeyToAddress(k.PublicKey)
	var art struct{ Code string }
	must(json.Unmarshal(sample50, &art))
	q := signVM(k, s.Network, 0, nil, 0, common.FromHex(art.Code))
	if _, e := s.executeVM(q, s.Height+1); e == nil {
		t.Fatal("disabled")
	}
	s.PoES.Policy.VM50 = true
	if _, e := s.executeVM(q, s.Height+1); e == nil {
		t.Fatal("unfunded")
	}
	s.Eco.Funds["security"] -= unit8
	s.credit8(s.depositVM(a), unit8)
	s.Ledger.cache = nil
	if _, _, e := q.Decode("other"); e == nil {
		t.Fatal("wrong network")
	}
	raw := enc(Item5{VM: &q})
	h := s.Height + 1
	if _, ok := s.inspect39(raw, h); !ok {
		t.Fatal("budget")
	}
	run := func() Snapshot5 {
		node := App5{state: s}
		_, e := node.FinalizeBlock(context.Background(), &ab.RequestFinalizeBlock{Height: h, Time: time.Unix(s.Reg.Now+10, 0), Txs: [][]byte{raw}})
		if e != nil {
			t.Fatal(e)
		}
		return node.pending
	}
	v := run()
	if !valid8(v) || root11(run()) != root11(v) || v.VM == nil || v.VM.Backing != unit8 {
		t.Fatal("replay or supply")
	}
	r := v.VM.Receipts[0]
	if r.Status != 1 || len(r.Logs) != 1 || len(v.VM.Accounts[*r.Contract].Code) == 0 {
		t.Fatal("deploy")
	}
	if _, e := v.executeVM(q, h+1); e == nil {
		t.Fatal("nonce replay")
	}
	data, e := encode9(v, 3)
	must(e)
	dir := t.TempDir() + "/db"
	db, e := open9(dir, true)
	must(e)
	must(db.commit(v, data, true))
	db.close()
	db, e = open9(dir, false)
	must(e)
	defer db.close()
	restored, e := db.load(v.Network)
	must(e)
	if root11(v) != root11(restored) {
		t.Fatal("restart")
	}
	input := append(common.FromHex("0x70a08231"), common.LeftPadBytes(a[:], 32)...)
	result, _, e := restored.VM.Call(v.vmBlock(h), a, r.Contract, input, new(big.Int), mslvm.Gas)
	if e != nil || new(big.Int).SetBytes(result).Uint64() != 100000000000 {
		t.Fatal("balanceOf", e, common.Bytes2Hex(result))
	}
	gateway := gateway50{limit: make(chan struct{}, 1)}
	call := func(method string, params ...any) map[string]any {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/", bytes.NewReader(enc(map[string]any{"jsonrpc": "2.0", "method": method, "params": params, "id": 1})))
		req.Header.Set("Content-Type", "application/json")
		gateway.ServeHTTP(rr, req)
		var m map[string]any
		must(json.Unmarshal(rr.Body.Bytes(), &m))
		return m
	}
	if call("eth_chainId")["error"] == nil {
		t.Fatal("offline")
	}
	v.Reg.Now = time.Now().Unix()
	gateway.latest.Store(&v)
	if call("eth_getTransactionReceipt", r.Tx)["result"].(map[string]any)["status"] != "0x1" {
		t.Fatal("receipt")
	}
	if call("msl_verify", r.Contract, v.VM.Accounts[*r.Contract].Code)["result"].(map[string]any)["match"] != true {
		t.Fatal("verify")
	}
	if call("eth_estimateGas", map[string]any{"from": a, "to": r.Contract, "data": "0x70a08231" + common.Bytes2Hex(common.LeftPadBytes(a[:], 32))})["result"] == nil {
		t.Fatal("gas")
	}
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var item Item5
		if req.URL.Path != "/v5/submit" || json.NewDecoder(req.Body).Decode(&item) != nil || item.VM == nil {
			t.Error("route")
		}
		w.WriteHeader(202)
	}))
	defer endpoint.Close()
	gateway.submit = endpoint.URL
	tx := signVM(k, v.Network, 1, &a, 0, nil)
	if call("eth_sendRawTransaction", tx.Raw)["result"] == nil {
		t.Fatal("submit")
	}
}
func TestParallel50(t *testing.T) {
	s := adaptive39(t)
	s.PoES.Policy.VM50 = true
	k, _ := crypto.GenerateKey()
	k2, _ := crypto.GenerateKey()
	a := crypto.PubkeyToAddress(k.PublicKey)
	b := crypto.PubkeyToAddress(k2.PublicKey)
	v, _ := mslvm.State{}.Credit(a, 1e8)
	v, _ = v.Credit(b, 1e8)
	s.VM = &v
	x, y := common.HexToAddress("0x1001"), common.HexToAddress("0x1002")
	for _, same := range []bool{false, true} {
		if same {
			y = x
		}
		q := signVM(k, s.Network, 0, &x, 1, nil)
		p := signVM(k2, s.Network, 0, &y, 1, nil)
		block := [][]byte{enc(Item5{VM: &q}), enc(Item5{VM: &p})}
		actual, n, retries := s.batchVM(block, s.Height+1)
		expected, e := s.executeVM(q, s.Height+1)
		must(e)
		expected, e = expected.executeVM(p, s.Height+1)
		must(e)
		if n != 2 || root11(actual) != root11(expected) || same != (retries > 0) {
			t.Fatal("serial mismatch", n, retries, same)
		}
	}
}
