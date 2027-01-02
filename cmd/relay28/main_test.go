package main

import (
	"io"
	"net/http"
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

type relayRoundTrip func(*http.Request) (*http.Response, error)

func (f relayRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGatewayRejectsUnverifiedNode(t *testing.T) {
	old := local
	defer func() { local = old }()
	a := "p5" + strings.Repeat("A", 43)
	var forwards int
	local = &http.Client{Transport: relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.Path {
		case "/v6/proof":
			body = `{"Meta":{"Network":"` + netID + `","Height":123},"Keys":[],"Signed":{}}`
		case "/v22/resolve":
			body = `{"address":"` + a + `","network":"` + netID + `"}`
		default:
			forwards++
			body = `{}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
	packet := `{"Transfer":{"from":"` + a + `","signature":"test-signature"}}`
	if code, _ := submit([]byte(packet)); code != 503 {
		t.Fatalf("submit %d", code)
	}
	for _, v := range []task{{Path: "/v6/proof", ID: a}, {Path: "/v5/account", ID: a}, {Path: "/v22/resolve", ID: "test_user@msl"}, {Path: "/v22/risk", ID: a, To: a}, {Path: "/v5/submit", Body: packet}} {
		if r := handle(job{Req: string(encode(v))}); r.Status != 503 {
			t.Fatalf("%s: %d", v.Path, r.Status)
		}
	}
	if forwards != 0 {
		t.Fatal("unverified request forwarded", forwards)
	}
}

func TestReadinessOffline(t *testing.T) {
	oldLocal, oldRemote := local, remote
	defer func() { local, remote = oldLocal, oldRemote }()
	local = &http.Client{Transport: relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/v6/proof" {
			t.Fatalf("unexpected local request: %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("{}")), Header: make(http.Header)}, nil
	})}
	remote = &http.Client{Transport: relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/status" || r.Header.Get("Authorization") != "" {
			t.Fatal("readiness must be read-only without credentials")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"network":"` + netID + `","pin":"` + pin + `","live":false,"height":311}`)), Header: make(http.Header)}, nil
	})}
	if checkReadiness() {
		t.Fatal("offline relay reported ready")
	}
}
