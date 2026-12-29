package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalERC23(t *testing.T) {
	_, b := env23(t, idKey22(random(65)))
	buyer, addr, contract := "0x"+strings.Repeat("1", 40), "0x"+strings.Repeat("2", 40), "0x"+strings.Repeat("3", 40)
	word := func(n int) string { return fmt.Sprintf("0x%064x", n) }
	topic := func(a string) string { return "0x" + strings.Repeat("0", 24) + a[2:] }
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params []json.RawMessage
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(400)
			return
		}
		m := mode.Load()
		var result any
		switch req.Method {
		case "eth_chainId":
			result = "0x7a69"
			if m == 1 {
				result = "0x1"
			}
		case "eth_getBlockByNumber":
			var tag string
			json.Unmarshal(req.Params[0], &tag)
			if tag == "finalized" {
				tag = "0x1"
				if m >= 2 {
					tag = "0x2"
				}
			}
			result = head23{tag, word(int(quantity23(tag) + 10))}
		case "eth_call":
			if strings.Contains(string(req.Params[0]), "0x313ce567") {
				result = word(6)
			} else if m >= 2 {
				result = word(500)
			} else {
				result = word(0)
			}
		case "eth_getLogs":
			l := log23{Address: contract, BlockNumber: "0x2", BlockHash: word(12), TransactionHash: word(99), LogIndex: "0x0", Data: word(500), Topics: []string{transfer23, topic(buyer), topic(addr)}}
			if m == 3 {
				l.Removed = true
			}
			if m == 4 {
				l.Address = buyer
			}
			result = []log23{l}
			if m == 2 {
				result = []log23{}
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"id": 1, "result": result})
	}))
	defer srv.Close()
	if e := b.enableToken(token23{Port: srv.Listener.Addr().(*net.TCPAddr).Port, Genesis: word(10), Contract: contract, Addresses: []string{addr}}); e != nil {
		t.Fatal(e)
	}
	if e := b.syncToken(); e != nil {
		t.Fatal(e)
	}
	q := req23(2)
	q.Asset = erc23
	q.Payer = buyer
	o, e := b.create(q)
	if e != nil {
		t.Fatal(e)
	}
	for i := 1; i <= 4; i++ {
		mode.Store(int32(i))
		if b.syncToken() == nil || o.Received != 0 {
			t.Fatal("accepted invalid evidence", i)
		}
	}
	mode.Store(5)
	if e := b.syncToken(); e != nil || o.Status != "settled" || o.Received != 500 {
		t.Fatal(o, e)
	}
	if b.syncToken() != nil || len(b.Journal) != 2 {
		t.Fatal("duplicate")
	}
}
