package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRoles(t *testing.T) {
	netID, pin := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, role := range []string{"scan", "proof", "submit"} {
		var hits atomic.Int32
		node := func(code int) *httptest.Server {
			return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/status" || r.URL.Path == "/v11/network" {
					fmt.Fprintf(w, `{"network":"%s","pin":"%s","status":"synced","active":{"networkId":"%s","pin":"%s"}}`, netID, pin, netID, pin)
					return
				}
				if r.Header.Get("Cookie") != "" {
					t.Error("cookie leaked")
				}
				hits.Add(1)
				w.WriteHeader(code)
			}))
		}
		a, b := node(503), node(200)
		defer a.Close()
		defer b.Close()
		p, e := setup(config{role, "127.0.0.1:9700", netID, pin, []string{a.URL, b.URL}, ""})
		if e != nil {
			t.Fatal(e)
		}
		for _, q := range p.peers {
			q.ready.Store(p.probe(q))
		}
		p.Network = pin
		if p.probe(p.peers[1]) {
			t.Fatal("wrong network")
		}
		p.Network = netID
		call := func(method, path, body string) int {
			r := httptest.NewRequest(method, path, strings.NewReader(body))
			r.Header.Set("Cookie", "private")
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)
			return w.Code
		}
		if call("GET", "/v11/network", "") != 404 || call("POST", "/v12/delta", "{}") != 404 {
			t.Fatal("unexpected route")
		}
		proof := "/v6/proof?id=p5" + strings.Repeat("X", 43)
		if role == "submit" {
			if call("GET", proof, "") != 404 || call("POST", "/v5/submit", "{}") != 400 || call("POST", "/v5/submit", `{"Transfer":{"signature":"fixture"}}`) != 503 || hits.Load() != 1 {
				t.Fatal("unsafe retry")
			}
		} else {
			path, wrong := proof, "/v1/search?q=10"
			if role == "scan" {
				path, wrong = wrong, path
			}
			if call("GET", wrong, "") != 404 || call("GET", path, "") != 200 || hits.Load() != 2 {
				t.Fatal("failover", role, hits.Load())
			}
			b.Close()
			if call("GET", path, "") != 503 {
				t.Fatal("must fail closed")
			}
		}
	}
}
