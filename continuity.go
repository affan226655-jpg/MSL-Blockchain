package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"msl.local/executor/light6"
	"os"
	"path/filepath"
	"syscall"
)

// No operator or wallet private keys are part of the consensus snapshot.
type Record111 struct {
	Founding Founding
	State    Snapshot5
	Header   json.RawMessage
}

func audit111(s Snapshot5) map[string]any {
	liquid, ok := s.audit8()
	if !ok || s.Plan == nil || s.Height < 1 || !roster5(s.Members) {
		panic("expected a valid unified ledger")
	}
	return map[string]any{"network": s.Network, "height": s.Height, "appHash": root11(s), "balancesHash": hash(s.Ledger.Accounts), "historyHash": hash(s.History), "accounts": len(s.Ledger.Accounts), "recentPayments": len(s.History), "payments": s.Plan.Payments, "crossShard": s.Plan.Cross, "liquid": fmt.Sprint(liquid), "supply": fmt.Sprint(cap8), "verified": true}
}

// Historical evidence is checked against an independently pinned validator set.
// It cannot be used as a fresh wallet proof.
func (r Record111) verify(net, pin string) error {
	s := r.State
	if !r.Founding.verify() || r.Founding.net() != net || s.Network != net || s.Plan == nil || s.Height < 1 || !valid8(s) || !roster5(s.Members) {
		return denied
	}
	var keys [][]byte
	for _, v := range s.Members {
		keys = append(keys, v.Validator)
	}
	vals := light6.Set(keys)
	if vals == nil || hex.EncodeToString(vals.Hash()) != pin {
		return denied
	}
	var h cm.SignedHeader
	chain := "msl6-" + net[:32]
	if cjson.Unmarshal(r.Header, &h) != nil || h.ValidateBasic(chain) != nil || h.Height != s.Height+1 || !bytes.Equal(h.ValidatorsHash, vals.Hash()) || !bytes.Equal(h.AppHash, digest5(s)) {
		return denied
	}
	return vals.VerifyCommitLightAllSignatures(chain, h.Commit.BlockID, h.Height, h.Commit)
}
func continuity111(args []string) {
	cmd, path := args[1], args[2]
	if cmd == "inspect11" {
		if len(args) != 5 {
			panic("inspect11 STOPPED_HOME NETWORK_ID NEW_RECORD")
		}
		lock, e := os.Open(path)
		must(e)
		defer lock.Close()
		must(syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
		f := load5(path)
		if f.net() != args[3] {
			panic("wrong network")
		}
		var marker string
		must(read(filepath.Join(path, "STORAGE9"), &marker))
		if marker != args[3] {
			panic("wrong storage marker")
		}
		db, e := open9(filepath.Join(path, "state9.rocks"), false)
		must(e)
		defer db.close()
		s, e := db.load(marker)
		must(e)
		out := audit111(s)
		must(persist(args[4], Record111{Founding: f, State: s}))
		fmt.Println(string(enc(out)))
		return
	}
	var r Record111
	must(read(path, &r))
	if cmd == "certify11" {
		if len(args) != 7 {
			panic("certify11 RECORD NETWORK_ID VALIDATOR_PIN SIGNED_HEADER OUTPUT")
		}
		r.Header = nil
		must(read(args[5], &r.Header))
	} else if len(args) != 5 {
		panic("verify11 FILE NETWORK_ID VALIDATOR_PIN")
	}
	must(r.verify(args[3], args[4]))
	if cmd == "certify11" {
		must(persist(args[6], r))
	}
	fmt.Println(string(enc(audit111(r.State))))
}
