package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"

	"msl.local/executor/light6"
	"os"
	"path/filepath"
	"strconv"
)

func ops6(dir string) {
	f := load5(dir)
	db, e := open9(filepath.Join(dir, "state9.rocks"), false)
	must(e)
	defer db.close()
	s, e := db.load(f.net())
	must(e)
	if s.Height < s.WaitUntil {
		panic("wait for validator activation")
	}
	var keys [][]byte
	for _, v := range s.Members {
		keys = append(keys, v.Validator)
	}
	pin := hex.EncodeToString(light6.Set(keys).Hash())
	if os.Args[1] == "current-pin" {
		fmt.Println(s.Network, pin, s.Height, hex.EncodeToString(digest5(s)))
		return
	}
	args := os.Args
	epoch, e := strconv.Atoi(args[3])
	must(e)
	digest := artifact(args[4])
	path := filepath.Join(dir, "release6.json")
	var prev int
	if e := read(path, &prev); e != nil && !os.IsNotExist(e) {
		panic(e)
	}
	if epoch <= prev || paused(dir) {
		panic("rollback or halted")
	}
	msg := enc([]any{"MSL6/release-vote", s.Network, s.Version, pin, epoch, digest})
	if args[1] == "vote6" {
		if len(args) != 7 || args[5] != digest {
			panic("need matching independent binary hash")
		}
		var k Secret5
		must(read(filepath.Join(dir, "operator.key"), &k))
		vote := Ballot5{k.Admin.Public().(ed25519.PublicKey), (VotingKey{Ed: k.Admin, Seed: k.Seed}).sign(msg)}
		for _, v := range s.Members {
			if v.auth(msg, vote.Signature) {
				must(persist(args[6], vote))
				return
			}
		}
		panic("inactive voter")
	}
	approved := map[string]bool{}
	for _, file := range args[5:] {
		var vote Ballot5
		must(read(file, &vote))
		for _, v := range s.Members {
			if equalBytes(v.Admin, vote.Key) && v.auth(msg, vote.Signature) {
				approved[string(v.Admin)] = true
			}
		}
	}
	if len(approved) < quor(len(s.Members)) {
		panic("missing release quorum")
	}
	must(replaceSync(path, epoch))
	fmt.Println("Approved", epoch, digest)
}
