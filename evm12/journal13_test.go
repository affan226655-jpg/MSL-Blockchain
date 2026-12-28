package main

import (
	"fmt"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm/runtime"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

func TestJournal13(t *testing.T) {
	dir := t.TempDir()
	addr := "0x2222222222222222222222222222222222222222"
	for range 2 {
		if _, e := build(91938236).journal13(dir, addr, "17"); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := build(91938236).journal13(dir, addr, "999999999999999"); e == nil {
		t.Fatal("overdraft")
	}
	s := build(91938236)
	h, e := s.journal13(dir)
	if e != nil || len(h) != 2 || h[1].Previous != h[0].ID || h[1].ExecutionGas == 0 {
		t.Fatal(h, e)
	}
	val, _, e := runtime.Call(s.addr, common.FromHex(fmt.Sprintf("0x70a08231%064x", common.HexToAddress(addr).Big())), &s.cfg)
	if e != nil || new(big.Int).SetBytes(val).Uint64() != 34 {
		t.Fatal("wrong balance")
	}
	os.WriteFile(filepath.Join(dir, "demo.json"), []byte("[{}]"), 0600)
	if _, e := build(91938236).journal13(dir); e == nil {
		t.Fatal("corrupt journal")
	}
}
