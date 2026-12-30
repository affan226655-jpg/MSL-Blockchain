package main

import (
	"encoding/json"
	"msl.local/executor/internal/guard"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGuard46(t *testing.T) {
	dir := t.TempDir()
	p := pool{config: config{Role: "submit", GuardDir: dir, Network: "n", Pin: "p"}}
	r := httptest.NewRequest("POST", "/v5/submit", nil)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatal("missing guard")
	}
	n := time.Now().Unix()
	l := guard.Lease{Network: "n", Pin: "p", Height: 1, Root: strings.Repeat("1", 64), Open: true, Checked: n, BlockTime: n}
	b, _ := json.Marshal(l)
	if os.WriteFile(dir+"/lease.json", b, 0600) != nil || !p.permit46() {
		t.Fatal("open")
	}
	p.Pin = "wrong"
	if p.permit46() {
		t.Fatal("wrong pin")
	}
	p.Pin = "p"
	if os.WriteFile(dir+"/PAUSE", nil, 0600) != nil || p.permit46() {
		t.Fatal("manual pause")
	}
}
func TestUpstreamPin46(t *testing.T) {
	n, pin := strings.Repeat("a", 64), strings.Repeat("b", 64)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"active": map[string]string{"networkId": n, "pin": pin}})
	}))
	defer node.Close()
	p, e := setup(config{Role: "submit", GuardDir: t.TempDir(), Network: n, Pin: n, Listen: "127.0.0.1:9703", Origins: []string{node.URL, "https://example.invalid"}})
	if e != nil || p.probe(p.peers[0]) {
		t.Fatal("wrong upstream pin", e)
	}
	p.Pin = pin
	if !p.probe(p.peers[0]) {
		t.Fatal("correct pin")
	}
}
