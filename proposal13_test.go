package main

import (
	"bytes"
	"context"
	ab "github.com/cometbft/cometbft/abci/types"
	"testing"
)

func TestPack13(t *testing.T) {
	t.Setenv("MSL13_PACK", "yes")
	tx := func(from, value string) []byte {
		return enc(Item5{Transfer: &Transfer{From: from, Value: value, Nonce: new(uint64)}})
	}
	a, b := tx("a", "1"), tx("b", "2")
	r := &ab.RequestPrepareProposal{MaxTxBytes: int64(len(a) + len(b)), Txs: [][]byte{a, a, tx("a", "3"), bytes.Repeat([]byte("x"), 50000), b}}
	p, e := new(App5).PrepareProposal(context.Background(), r)
	if e != nil || len(p.Txs) != 2 || !bytes.Equal(p.Txs[0], a) || !bytes.Equal(p.Txs[1], b) {
		t.Fatal("packing")
	}
}
