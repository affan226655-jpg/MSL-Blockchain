package mslvm

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"math/big"
	"testing"
)

var block58 = Block{Network: "vm58", Native58: true, Time: 200, Height: 44, Floor: Price}

func submit58(t *testing.T, s State, k *ecdsa.PrivateKey, to *Address, data []byte, value *big.Int, plan *Address, limit uint64) (State, Receipt, error) {
	t.Helper()
	a := crypto.PubkeyToAddress(k.PublicKey)
	tx, e := types.SignTx(types.NewTx(&types.LegacyTx{Nonce: s.Accounts[a].Nonce, Gas: limit, GasPrice: big.NewInt(Price), To: to, Value: value, Data: data}), types.LatestSignerForChainID(new(big.Int).SetUint64(ID(block58.Network))), k)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := tx.MarshalBinary()
	if e != nil {
		t.Fatal(e)
	}
	return s.Execute(block58, Request{Raw: raw, Plan: plan})
}
func funded58(t *testing.T) (State, *ecdsa.PrivateKey, Address) {
	k, _ := crypto.GenerateKey()
	a := crypto.PubkeyToAddress(k.PublicKey)
	s, e := State{}.Credit(a, 30e8)
	if e != nil {
		t.Fatal(e)
	}
	return s, k, a
}
func TestTemplates58(t *testing.T) {
	for kind := uint8(1); kind <= 6; kind++ {
		s, k, a := funded58(t)
		spec := Terms{Name: "Custom", Symbol: "CUS", Initial: big.NewInt(1), Cap: big.NewInt(10), Flags: 15, Kind: kind}
		code, fee, e := spec.Build()
		if e != nil {
			t.Fatal(e)
		}
		next, r, e := submit58(t, s, k, nil, code, fee, nil, Gas)
		if e != nil || r.Contract == nil || r.Status != 1 || len(next.Tokens) != 1 || next.Tokens[*r.Contract].Kind != kind {
			t.Fatal("registration", kind, e, r.GasUsed)
		}
		t.Log("profile", kind, "gas", r.GasUsed)
		contract := *r.Contract
		data, e := next.Action(contract, "send", a, common.HexToAddress("0x1234"), big.NewInt(1), big.NewInt(1))
		if e != nil {
			t.Fatal(e)
		}
		w, r, e := submit58(t, next, k, &contract, data, new(big.Int), nil, Gas)
		if e != nil || r.Status != 1 || !w.Valid() {
			t.Fatal("transfer", kind, e)
		}
		data, e = w.Action(contract, "mint", a, a, big.NewInt(0), big.NewInt(11))
		if e != nil {
			t.Fatal(e)
		}
		_, r, e = submit58(t, w, k, &contract, data, new(big.Int), nil, Gas)
		if e != nil || r.Status != 0 {
			t.Fatal("cap", kind, e)
		}
	}
}
func TestPlan58(t *testing.T) {
	s, k, owner := funded58(t)
	user, _ := crypto.GenerateKey()
	a := crypto.PubkeyToAddress(user.PublicKey)
	data, e := PlanData(a, 1e15, 1e15, 1)
	if e != nil {
		t.Fatal(e)
	}
	n, r, e := submit58(t, s, k, &PlanHub, data, new(big.Int), nil, 100000)
	if e != nil || r.Status != 1 {
		t.Fatal("open", e)
	}
	before, _ := json.Marshal(n)
	v, r, e := submit58(t, n, user, &owner, nil, new(big.Int), &owner, 30000)
	if e != nil || r.Status != 1 || v.Balance(a).Sign() != 0 || len(v.Plans) != 0 || v.Balance(owner).Cmp(n.Balance(owner)) >= 0 {
		t.Fatal("sponsor", e)
	}
	if _, _, e = submit58(t, v, user, &owner, nil, new(big.Int), &owner, 30000); e == nil {
		t.Fatal("limit")
	}
	after, _ := json.Marshal(n)
	if !bytes.Equal(before, after) {
		t.Fatal("mutated parent")
	}
}

func TestReviewer58(t *testing.T) {
	s, k, a := funded58(t)
	other, _ := crypto.GenerateKey()
	reviewer := crypto.PubkeyToAddress(other.PublicKey)
	s, _ = s.Credit(reviewer, 1e8)
	spec := Terms{Name: "Example", Symbol: "EX", Initial: big.NewInt(1), Cap: big.NewInt(20), Flags: 15, Kind: 1, Reviewer: reviewer}
	code, fee, e := spec.Build()
	if e != nil {
		t.Fatal(e)
	}
	s, r, e := submit58(t, s, k, nil, code, fee, nil, Gas)
	if e != nil || r.Contract == nil {
		t.Fatal(e)
	}
	c := *r.Contract
	call := func(key *ecdsa.PrivateKey, data []byte, status uint64) {
		t.Helper()
		n, r, e := submit58(t, s, key, &c, data, new(big.Int), nil, Gas)
		if e != nil || uint64(r.Status) != status {
			t.Fatal(status, r.Status, e)
		}
		s = n
	}
	action := func(op string) []byte {
		data, e := s.Action(c, op, a, reviewer, big.NewInt(0), big.NewInt(1))
		if e != nil {
			t.Fatal(e)
		}
		return data
	}
	for _, op := range []string{"mint", "freeze", "unfreeze", "pause", "resume"} {
		data := action(op)
		t.Log(op)
		call(k, data, 0)
		proof, e := s.Approval(block58, c, data)
		if e != nil {
			t.Fatal(e)
		}
		call(other, proof, 1)
		call(k, data, 1)
		call(k, data, 0)
		if op == "freeze" || op == "pause" {
			call(k, action("send"), 0)
		}
	}
}
