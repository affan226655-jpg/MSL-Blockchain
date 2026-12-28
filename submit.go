package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (n *Node) acceptSigned(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "" {
		w.WriteHeader(403)
		return
	}
	var t Transfer
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 70000))
	if e != nil || json.Unmarshal(raw, &t) != nil {
		w.WriteHeader(400)
		return
	}
	if paused(n.dir) {
		w.WriteHeader(503)
		return
	}
	if n.submit(t) != nil {
		w.WriteHeader(409)
		return
	}
	w.WriteHeader(202)
	w.Write(enc(hash(t)))
}

// The wallet reads only a loopback API. The signing key never travels to a server.
func sendCLI(dir string) {
	if len(os.Args) != 7 {
		panic("msl send WALLET_DIR NODE_INDEX FROM_INDEX TO_INDEX UNITS")
	}
	var g Genesis
	must(read(filepath.Join(dir, "network.json"), &g))
	index := func(arg string) int {
		i, e := strconv.Atoi(arg)
		must(e)
		if i < 0 || i >= 6 {
			panic("invalid index")
		}
		return i
	}
	node := index(os.Args[3])
	from, to := g.Wallets[index(os.Args[4])], g.Wallets[index(os.Args[5])]
	_, p, e := net.SplitHostPort(g.Peers[node])
	must(e)
	port, e := strconv.Atoi(p)
	must(e)
	base := fmt.Sprintf("http://127.0.0.1:%d", port+1000)
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := client.Get(base + "/status")
	must(e)
	defer r.Body.Close()
	var state State
	must(json.NewDecoder(io.LimitReader(r.Body, snapshotLimit)).Decode(&state))
	if r.StatusCode != 200 || state.Accounts[from].Nonce == nil {
		panic("cannot load sender")
	}
	var vault Vault
	must(read(filepath.Join(dir, from+".wallet"), &vault))
	pass, e := os.ReadFile(os.Getenv("MSL_PASS_FILE"))
	must(e)
	k, e := vault.open(from, strings.TrimSpace(string(pass)))
	must(e)
	if len(k.Phone) > 0 {
		if _, ok := money(os.Args[6]); !ok {
			panic("invalid amount")
		}
		must(confirmPhone(k.Phone, "MSL31-SEND", hash(g), from, to, os.Args[6], state.Fee, strconv.FormatUint(*state.Accounts[from].Nonce, 10)))
	}
	tx := k.send(hash(g), to, os.Args[6], state.Fee, *state.Accounts[from].Nonce)
	if _, _, e := execute(hash(g), state, []Transfer{tx}); e != nil {
		panic(e)
	}
	res, e := client.Post(base+"/submit", "application/json", bytes.NewReader(enc(tx)))
	must(e)
	defer res.Body.Close()
	if res.StatusCode != 202 {
		panic(res.Status)
	}
	fmt.Println("queued", hash(tx), "check finality before retrying")
}
