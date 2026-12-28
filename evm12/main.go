// Loopback, read-only EVM call simulator. No block production or signing.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/vm/runtime"
	"github.com/ethereum/go-ethereum/params"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"
)

//go:embed connect.html
var page []byte

//go:embed connect.js
var script []byte

//go:embed preview.json
var artifact []byte

type simulator struct {
	addr    common.Address
	cfg     runtime.Config
	gate    chan struct{}
	history []receipt13
}

func build(id uint64) *simulator {
	var a struct{ Code string }
	if json.Unmarshal(artifact, &a) != nil || a.Code == "" {
		panic("missing Solidity artifact")
	}
	rules := *params.AllDevChainProtocolChanges
	rules.ChainID = new(big.Int).SetUint64(id)
	sim := &simulator{gate: make(chan struct{}, 1), cfg: runtime.Config{ChainConfig: &rules, Origin: common.HexToAddress("0x1111111111111111111111111111111111111111"), GasLimit: 3000000}}
	_, addr, _, err := runtime.Create(common.FromHex(a.Code), &sim.cfg)
	if err != nil {
		panic(err)
	}
	sim.addr = addr
	return sim
}
func (s *simulator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && (r.Host == "127.0.0.1:18645" || r.Host == "localhost:18645") {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
		case "/connect.js":
			w.Header().Set("Content-Type", "text/javascript")
			w.Write(script)
		default:
			w.WriteHeader(404)
		}
		return
	}
	if r.Method != "POST" || r.Header.Get("Origin") != "" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		w.WriteHeader(403)
		return
	}
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	default:
		w.WriteHeader(429)
		return
	}
	var q struct {
		ID              json.RawMessage
		Method, JSONRPC string
		Params          []json.RawMessage
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-MSL-Mode", "simulation-only")
	reply := func(v any) { json.NewEncoder(w).Encode(map[string]any{"id": q.ID, "jsonrpc": "2.0", "result": v}) }
	fail := func(c int, m string) {
		json.NewEncoder(w).Encode(map[string]any{"id": q.ID, "jsonrpc": "2.0", "error": map[string]any{"code": c, "message": m}})
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&q) != nil || q.JSONRPC != "2.0" {
		fail(-32600, "Invalid request")
		return
	}
	switch q.Method {
	case "eth_chainId":
		reply(hexutil.EncodeBig(s.cfg.ChainConfig.ChainID))
	case "net_version":
		reply(s.cfg.ChainConfig.ChainID.String())
	case "web3_clientVersion":
		reply("MSL/SimulationOnly")
	case "msl_demoReceipts":
		reply(s.history)
	case "msl_preview":
		reply(map[string]any{"active": false, "contract": s.addr, "demoHolder": s.cfg.Origin})
	case "eth_getCode":
		var addr common.Address
		if len(q.Params) != 2 || json.Unmarshal(q.Params[0], &addr) != nil || !bytes.Equal(q.Params[1], []byte(`"latest"`)) {
			fail(-32602, "latest only")
			return
		}
		reply(hexutil.Encode(s.cfg.State.Copy().GetCode(addr)))
	case "eth_call":
		var call struct {
			From, To common.Address
			Data     hexutil.Bytes
		}
		if len(q.Params) != 2 || json.Unmarshal(q.Params[0], &call) != nil || call.To != s.addr || string(q.Params[1]) != "\"latest\"" {
			fail(-32602, "Preview contract only")
			return
		}
		cfg := s.cfg
		cfg.Origin = call.From
		cfg.State = s.cfg.State.Copy()
		data, _, e := runtime.Call(s.addr, call.Data, &cfg)
		if e != nil {
			fail(3, "execution reverted")
			return
		}
		reply(hexutil.Encode(data))
	default:
		fail(-32601, "Unsupported in read-only simulation")
	}
}
func main() {
	if len(os.Args) != 2 && len(os.Args) != 3 && len(os.Args) != 5 {
		log.Fatal("pass networks/msl-mainnet.json")
	}
	b, err := os.ReadFile(os.Args[1])
	var meta struct {
		NumericID uint64
		Active    bool
		Status    string
	}
	if err != nil || json.Unmarshal(b, &meta) != nil || meta.NumericID != 91938236 || meta.Active || meta.Status != "planned" {
		log.Fatal("expected planned MSL metadata")
	}
	s := build(meta.NumericID)
	if len(os.Args) > 2 {
		s.history, err = s.journal13(os.Args[2], os.Args[3:]...)
		if err != nil {
			log.Fatal(err)
		}
		if len(os.Args) == 5 {
			json.NewEncoder(os.Stdout).Encode(s.history[len(s.history)-1])
			return
		}
	}
	fmt.Println("Simulation only. No connected chain.", s.addr)
	log.Fatal((&http.Server{Addr: "127.0.0.1:18645", Handler: s, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second}).ListenAndServe())
}
