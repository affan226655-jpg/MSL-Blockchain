package main

import (
	"context"
	"encoding/json"
	"fmt"
	ab "github.com/cometbft/cometbft/abci/types"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestProofEnvelope211(t *testing.T) {
	var r Record111
	must(read("evidence/block140.json", &r))
	var js any
	must(json.Unmarshal(enc(envelope211(r)), &js))
	path := filepath.Join(t.TempDir(), "roundtrip.json")
	must(replaceSync(path, js))
	var restored Record111
	must(readProof211(path, &restored))
	must(restored.verify(network111, pin111))
	if hash(r) != hash(restored) {
		t.Fatal("precision lost")
	}
	must(readProof211("evidence/block140.json", &restored))
	must(restored.verify(network111, pin111))
}
func TestReady211(t *testing.T) {
	s := newLab15().s
	s.Height = 100
	a := App5{state: s, rocks: &store9{}}
	ctx := context.Background()
	if a.ready211(ctx) {
		t.Fatal("startup")
	}
	a.lastBlock211 = time.Now()
	for _, v := range []struct {
		sync   bool
		height int
		want   bool
	}{{true, 100, false}, {false, 70, false}, {false, 100, true}} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"result":{"node_info":{"network":"msl6-%s"},"sync_info":{"catching_up":%t,"latest_block_height":"%d"}}}`, network15[:32], v.sync, v.height)
		}))
		a.rpc = server.URL
		if a.ready211(ctx) != v.want {
			t.Fatal(v)
		}
		server.Close()
	}
}
func TestRetryRestart211(t *testing.T) {
	l := newLab15()
	l.merchant(t, 0)
	m := l.w[0].ID
	x := Terms15{Merchant: m, Payer: l.w[1].ID, ID: "s21.1", Amount: 500000, Expiry: 15, CloseAt: 100}
	l.run(t, 0, Action15{Kind: "create", Terms: x}, true)
	path := t.TempDir()
	cursor := filepath.Join(path, "ack")
	db, e := open9(filepath.Join(path, "rocks"), true)
	must(e)
	a := App5{state: l.s, rocks: db}
	item := l.item(1, Action15{Kind: "pay", Terms: x})
	_, e = a.FinalizeBlock(context.Background(), &ab.RequestFinalizeBlock{Height: l.s.Height + 1, Time: time.Unix(1000000, 0), Txs: [][]byte{enc(item)}})
	must(e)
	_, e = a.Commit(context.Background(), &ab.RequestCommit{})
	must(e)
	if a.state.Pay.Events[m] != 1 {
		t.Fatal("missing event")
	}
	calls := 0
	send := func(o Order15) error {
		calls++
		if o.Status != "settled" || o.Terms.ID != x.ID {
			t.Fatal("event")
		}
		if calls == 1 {
			return denied
		}
		return nil
	}
	must(a.step211(m, cursor, time.Unix(10, 0), send))
	db.close()
	db, e = open9(filepath.Join(path, "rocks"), false)
	must(e)
	defer db.close()
	restored, e := db.load(network15)
	must(e)
	b := App5{state: restored, rocks: db}
	must(b.step211(m, cursor, time.Unix(11, 0), send))
	if calls != 1 {
		t.Fatal("retry too soon")
	}
	for i := int64(12); i <= 14; i++ {
		must(b.step211(m, cursor, time.Unix(i, 0), send))
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}
func TestRollingOrders211(t *testing.T) {
	l := newLab15()
	l.merchant(t, 0)
	m := l.w[0].ID
	x := Terms15{Merchant: m, Payer: l.w[1].ID, ID: "s21.1", Expiry: 20, CloseAt: 100, Amount: 400000, Sponsor: true, HoldUntil: 30}
	l.run(t, 0, Action15{Kind: "create", Terms: x}, true)
	before := l.balance(1)
	l.run(t, 1, Action15{Kind: "pay", Terms: x}, true)
	for i := 2; i <= 4096; i++ {
		y := x
		y.ID = fmt.Sprintf("s21.%d", i)
		y.Sponsor = false
		l.s.Pay.Orders[m+"/"+y.ID] = Order15{Terms: y, Status: "open"}
	}
	l.s.Pay.Sequence[m] = 4096
	y := x
	y.ID = "s21.4097"
	l.run(t, 0, Action15{Kind: "create", Terms: y}, true)
	alt := l.s
	writes := map[string][]byte{}
	l.s.close211(100, writes)
	alt.close211(100, map[string][]byte{})
	if len(l.s.Pay.Orders) != 0 || l.balance(1) != before || !valid8(l.s) || hash(l.s) != hash(alt) || l.s.Pay.Events[m] != 4097 {
		t.Fatal("archive consistency")
	}
	l.s.Height = 100
	d, e := open9(filepath.Join(t.TempDir(), "rocks"), true)
	must(e)
	defer d.close()
	raw, e := encode9(l.s, 3)
	must(e)
	must(d.commit211(l.s, raw, false, writes))
	a := App5{rocks: d, state: l.s}
	if o, ok := a.archived211(m + "/s21.4097"); !ok || o.Status != "cancelled" {
		t.Fatal("archive lookup")
	}
	x.Expiry = 120
	x.HoldUntil = 130
	x.CloseAt = 200
	l.run(t, 0, Action15{Kind: "create", Terms: x}, false)
	x.ID = "s21.4098"
	l.run(t, 0, Action15{Kind: "create", Terms: x}, true)
}
