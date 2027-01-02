package main

import (
	"net/http/httptest"
	"testing"
)

func TestWallet22GovernedOptIn(t *testing.T) {
	l := newLab22()
	l.s.Network = hash("isolated-unified-wallet22")
	l.s.Reg.Now = l.now
	before := hash(l.s)
	reg := Action22{Kind: "register", Name: "qa_wallet@msl"}
	m := l.build(0, 0, 0, reg)
	if l.s.wallet22Active() {
		t.Fatal("ungoverned feature active")
	}
	if _, _, e := l.s.apply(enc(m), l.s.Height+1); e == nil || hash(l.s) != before {
		t.Fatal("ungoverned registration or mutation")
	}
	a := App5{state: l.s}
	w := httptest.NewRecorder()
	if !a.http22(w, httptest.NewRequest("GET", "/v22/resolve?id=qa_wallet@msl", nil)) || w.Code != 404 {
		t.Fatal("ungoverned read")
	}
	// Exercise the already-existing signed-policy schedule with the new flag.
	q := poPlan(l.s, l.admins)
	q.Policy.Wallet22 = true
	q.Votes = nil
	for i := range quor(len(l.s.Members)) {
		q.Votes = append(q.Votes, Ballot5{l.s.Members[i].Admin, l.admins[i].sign(q.message(l.s.Network))})
	}
	n, _, e := l.s.apply(enc(Item5{PoES: &q}), l.s.Height+1)
	if e != nil || n.wallet22Active() {
		t.Fatal("activation before committed height", e)
	}
	for h := n.Height + 1; h <= q.At; h++ {
		n = step8(t, n, h*86400)
	}
	if !n.wallet22Active() {
		t.Fatal("approved activation absent")
	}
	l.s = n
	l.now = n.Reg.Now
	original := l.s.Network
	tx := l.build(0, 0, 0, reg)
	v, _, e := l.s.apply(enc(tx), l.s.Height+1)
	if e != nil || v.People.Names[reg.Name] != l.ids[0] || v.Network != original {
		t.Fatal("valid registration, original chain identity", e)
	}
	l.s = v
	if _, _, e := l.s.apply(enc(l.build(1, 1, 0, reg)), l.s.Height+1); e == nil {
		t.Fatal("duplicate name accepted")
	}
	if _, _, e := l.s.apply(enc(l.build(1, 0, unit8, Action22{Kind: "pay", Name: reg.Name})), l.s.Height+1); e != nil {
		t.Fatal("governed alias payment", e)
	}
	if l.s.wallet22Kind("hold") || l.s.wallet22Kind("recover") {
		t.Fatal("unreviewed action enabled")
	}
	a = App5{state: l.s}
	w = httptest.NewRecorder()
	a.http22(w, httptest.NewRequest("GET", "/v22/resolve?id=qa_wallet@msl", nil))
	if w.Code != 200 {
		t.Fatal("resolve")
	}
	w = httptest.NewRecorder()
	a.http22(w, httptest.NewRequest("GET", "/v22/quote?amount=100000000", nil))
	if w.Code != 404 {
		t.Fatal("legacy quote not enabled")
	}
}
