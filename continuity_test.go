package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"os"
	"reflect"
	"testing"
)

const network111 = "891403c3ba9438ab0b930019b60e2cc6fe152c1a2bba8d6839348611801d2ad5"
const pin111 = "d647a1dc1bfada262ea54faba80644360cb99138c68ec06fc7d57f3293b579f4"

func TestExistingLedger111(t *testing.T) {
	var a, b Record111
	must(read("evidence/block131.json", &a))
	must(read("evidence/block140.json", &b))
	for _, r := range []Record111{a, b} {
		must(r.verify(network111, pin111))
		if r.verify(network111, hash("wrong")) == nil || r.verify(hash("wrong"), pin111) == nil {
			t.Fatal("pin mismatch accepted")
		}
		r.State.Height--
		if r.verify(network111, pin111) == nil {
			t.Fatal("altered height accepted")
		}
	}
	if a.State.Height != 131 || b.State.Height != 140 || len(a.State.History) != 5 || !reflect.DeepEqual(a.State.History, b.State.History) {
		t.Fatal("history mismatch")
	}
	if len(a.State.Ledger.Accounts) != 12 || len(b.State.Ledger.Accounts) != 12 {
		t.Fatal("accounts")
	}
	for id, v := range a.State.Ledger.Accounts {
		w, ok := b.State.Ledger.Accounts[id]
		if !ok || *v.Nonce != *w.Nonce {
			t.Fatal("missing account or changed nonce")
		}
		x, _ := money(v.Balance)
		y, _ := money(w.Balance)
		if y < x {
			t.Fatal("balance decreased")
		}
	}
	file, e := os.Open("evidence/blocks.jsonl.gz")
	must(e)
	defer file.Close()
	reader, e := gzip.NewReader(file)
	must(e)
	defer reader.Close()
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 1024), 8<<20)
	var previous []byte
	index := 0
	var height int64
	extracted, e := os.Open("evidence/transfers.jsonl")
	must(e)
	defer extracted.Close()
	lines := bufio.NewScanner(extracted)
	for scanner.Scan() {
		var block cm.Block
		must(cjson.Unmarshal(scanner.Bytes(), &block))
		must(block.ValidateBasic())
		height++
		if block.Height != height || block.ChainID != "msl6-"+network111[:32] || !bytes.Equal(block.LastBlockID.Hash, previous) {
			t.Fatal("invalid block link", height)
		}
		previous = block.Hash()
		if height == 132 && !bytes.Equal(block.AppHash, digest5(a.State)) {
			t.Fatal("upgrade boundary")
		}
		for _, raw := range block.Txs {
			var msg Item5
			must(json.Unmarshal(raw, &msg))
			if msg.Transfer == nil {
				continue
			}
			var tx Transfer
			if !lines.Scan() {
				t.Fatal("missing transfer")
			}
			must(json.Unmarshal(lines.Bytes(), &tx))
			if index >= len(b.State.History) || hash(tx) != hash(*msg.Transfer) || b.State.History[index].ID != hash(tx) || b.State.History[index].Height != height {
				t.Fatal("payment mismatch")
			}
			index++
		}
	}
	must(scanner.Err())
	must(lines.Err())
	var end cm.SignedHeader
	must(cjson.Unmarshal(b.Header, &end))
	if height != 140 || !bytes.Equal(end.LastBlockID.Hash, previous) || index != 5 || lines.Scan() {
		t.Fatal("history incomplete")
	}
	t.Log("Verified 140 linked blocks, 5 original payments, 12 accounts and both signed state roots")
}
