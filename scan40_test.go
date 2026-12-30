package main

import (
	"bufio"
	"compress/gzip"
	"database/sql"
	"fmt"
	sc "msl.local/executor/scan40"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestExplorer40(t *testing.T) {
	x, e := archiveScan40("evidence")
	if e != nil {
		t.Fatal(e)
	}
	if len(x.Blocks) != 140 || len(x.Accounts) != 12 || len(x.Validators) != 8 || len(x.Transactions) != 5 || x.Transactions[0].Result != "confirmed" || x.Transactions[0].Amount != "101" {
		t.Fatal("projection")
	}
	dir := t.TempDir()
	for range 2 {
		if e = publish40(dir, x); e != nil {
			t.Fatal(e)
		}
	}
	if dsn := os.Getenv("SCAN40_PG"); dsn != "" {
		db, e := sql.Open("postgres", dsn)
		if e != nil {
			t.Fatal(e)
		}
		defer db.Close()
		var a, b, c int
		e = db.QueryRow("SELECT (SELECT count(*) FROM scan40.blocks),(SELECT count(*) FROM scan40.transactions),(SELECT count(*) FROM scan40.checkpoints)").Scan(&a, &b, &c)
		if e != nil || a != 140 || b != 5 || c != 1 {
			t.Fatal(a, b, c, e)
		}
	}
	wrong := *x
	wrong.Root = hash("conflict")
	if publish40(dir, &wrong) != dispute40 {
		t.Fatal("accepted finalized conflict")
	}
	wrong.Blocks = x.Blocks[:131]
	if publish40(dir, &wrong) != dispute40 {
		t.Fatal("rollback")
	}
	got, e := sc.Read(dir + "/index.json")
	if e != nil || got.Root != x.Root {
		t.Fatal("lost verified index")
	}
}
func TestMirrors40(t *testing.T) {
	c := pinned13()
	f, e := os.Open("evidence/blocks.jsonl.gz")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	g, e := gzip.NewReader(f)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	var blocks []string
	scan := bufio.NewScanner(g)
	for scan.Scan() {
		blocks = append(blocks, scan.Text())
	}
	var calls atomic.Int64
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		h, _ := strconv.Atoi(r.URL.Query().Get("height"))
		fmt.Fprintf(w, `{"result":{"block":%s}}`, blocks[h-1])
	}))
	defer rpc.Close()
	w := watcher40{Network: c.Network, Pin: c.Pin, MirrorA: t.TempDir(), MirrorB: t.TempDir(), RPC: rpc.URL}
	push := func(dir string, n int) {
		var r Record111
		if read(fmt.Sprintf("evidence/block%d.json", n), &r) != nil || publish12(dir, c, r) != nil {
			t.Fatal("mirror", n)
		}
	}
	push(w.MirrorA, 131)
	push(w.MirrorB, 131)
	old, e := w.poll(nil)
	if e != nil {
		t.Fatal(e)
	}
	push(w.MirrorA, 140)
	if _, e = w.poll(old); e != lag40 {
		t.Fatal("lag", e)
	}
	push(w.MirrorB, 140)
	x, e := w.poll(old)
	if e != nil || x.Tip().Height != 140 || calls.Load() != 140 {
		t.Fatal("incremental", calls.Load(), e)
	}
	if _, e = w.poll(x); e != nil || calls.Load() != 140 {
		t.Fatal("duplicate traffic")
	}
	bad := *old
	bad.Blocks = append([]sc.Block{}, old.Blocks...)
	bad.Blocks[130].Hash = hash("fork")
	if _, e = w.poll(&bad); e != dispute40 {
		t.Fatal("fork", e)
	}
	rpc.Close()
	if _, e = w.poll(x); e != nil {
		t.Fatal("same height needs no block RPC")
	}
}
