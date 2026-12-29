package main

import (
	"strings"
	"testing"
	"time"
)

func TestClaimLimits(t *testing.T) {
	a := "p5" + strings.Repeat("A", 43)
	if !addr(a) || addr(a+"=") || addr(a[:44]+"B") {
		t.Fatal("address encoding")
	}
	old := claims
	defer func() { claims = old }()
	claims = []claim{{To: a, Client: "connection1", Start: time.Now().Unix(), Done: true}}
	for _, p := range [][2]string{{a, "connection2"}, {"p5B" + a[3:], "connection1"}} {
		if status, _ := fund(p[0], p[1]); status != 429 {
			t.Fatal(status)
		}
	}
}
func TestUnsupportedJobs(t *testing.T) {
	for _, v := range []task{{Path: "/admin"}, {Path: "/v6/proof", ID: "../"}, {Path: "/v5/submit", Body: `{"Transfer":{},"Admin":{}}`}} {
		if r := handle(job{Req: string(encode(v))}); r.Status != 400 {
			t.Fatal(r)
		}
	}
}
