package main

import (
	"os"
	"testing"
)

func TestRecoveryAndEvidence(t *testing.T) {
	a, b := newWallet("classic"), newWallet("q2")
	g := Genesis{Protocol: protocol, Wallets: []string{a.ID, b.ID}}
	var keys []VotingKey
	for range 6 {
		g.Transport = append(g.Transport, random(32))
		keys = append(keys, addKey(&g, false))
	}
	drawKeys := drawSetup(&g)
	dir := t.TempDir()
	fresh := func() *Node {
		n := &Node{dir: dir, id: 1, G: g, key: keys[1], drawKey: drawKeys[1]}
		if e := n.recover(); e != nil {
			t.Fatal(e)
		}
		return n
	}
	n := fresh()
	build := func(value string, r int) Block {
		ts := []Transfer{a.send(n.net, b.ID, value, "100", 0)}
		_, h, e := execute(n.net, n.S, ts)
		if e != nil {
			t.Fatal(e)
		}
		block := Block{Header: h, Txs: ts, Round: r, Prepared: map[int][]byte{}, Votes: map[int][]byte{}}
		for i, k := range keys {
			block.Prepared[i] = k.sign(msg("prepare", h, r))
			block.Votes[i] = k.sign(msg("commit", h, r))
		}
		parts := map[int][]byte{}
		for i, k := range drawKeys {
			parts[i] = drawShare(i, k, h)
		}
		block.Beacon, e = combine(g, h, parts)
		if e != nil {
			t.Fatal(e)
		}
		return block
	}
	reports := func(v View, l *Lock) map[int]Report {
		m := map[int]Report{}
		for i := range 4 {
			var prev *Lock
			if i == 1 {
				prev = l
			}
			m[i] = Report{prev, keys[i].sign(reportMsg(v, prev))}
		}
		return m
	}
	x, y := build("300", 0), build("301", 0)
	v := n.view(0)
	q := RequestRound{v, "prepare", x, reports(v, nil)}
	if n.answer(q) == nil {
		t.Fatal("initial prepare")
	}
	n = fresh()
	q.Block = y
	if n.answer(q) != nil {
		t.Fatal("double sign")
	}
	q.Phase = "commit"
	q.Block = x
	if n.answer(q) == nil {
		t.Fatal("lock")
	}
	n = fresh()
	if n.J.Lock == nil {
		t.Fatal("lost lock")
	}
	v = n.view(1)
	if n.answer(RequestRound{View: v, Phase: "promise"}) == nil {
		t.Fatal("new promise")
	}
	if n.answer(q) != nil {
		t.Fatal("old round")
	}
	q = RequestRound{v, "prepare", build("301", 1), reports(v, n.J.Lock)}
	if n.answer(q) != nil {
		t.Fatal("ignored highest certificate")
	}
	q.Block = build("300", 1)
	if n.answer(q) == nil {
		t.Fatal("safe reproposal")
	}
	for _, i := range []int{2, 3} {
		for _, b := range []Block{x, y} {
			if !n.observe(Signed{i, "prepare", 0, b.Header, b.Prepared[i]}) {
				t.Fatal("valid vote")
			}
		}
	}
	if n.observe(Signed{4, "prepare", 0, y.Header, x.Prepared[4]}) {
		t.Fatal("forged vote")
	}
	n = fresh()
	if len(n.status().(map[string]any)["suspectedCoordination"].(map[string][]int)) != 1 {
		t.Fatal("missing evidence")
	}
	if !n.blocked(2) || !n.blocked(3) {
		t.Fatal("isolation lost")
	}
	minority := x
	minority.Votes = map[int][]byte{0: x.Votes[0], 1: x.Votes[1], 2: x.Votes[2]}
	if n.commit(minority, false) == nil {
		t.Fatal("minority commit")
	}
	minority.Votes = x.Prepared
	if n.commit(minority, false) == nil {
		t.Fatal("phase confusion")
	}
	minority.Votes = x.Votes
	minority.Prepared = nil
	if n.commit(minority, false) == nil {
		t.Fatal("missing prepare")
	}
	if e := n.commit(x, false); e != nil {
		t.Fatal(e)
	}
	if n.commit(x, false) == nil {
		t.Fatal("block replay")
	}
	if _, _, e := execute(n.net, n.S, x.Txs); e == nil {
		t.Fatal("transfer replay")
	}
	x.Header.Root = hash("tamper")
	if e := os.WriteFile(path(dir, 1), enc(x), 0600); e != nil {
		t.Fatal(e)
	}
	if n.recover() == nil {
		t.Fatal("accepted corrupt ledger")
	}
}
