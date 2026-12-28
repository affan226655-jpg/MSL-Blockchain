package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

// Optional operator endorsements. These never substitute for a Comet commit.
func endorsement12(s Snapshot5) []byte {
	return enc([]any{"MSL12/checkpoint", s.Network, s.Height, root11(s)})
}
func approved12(s Snapshot5, votes []Ballot5) bool {
	if len(votes) < quor(len(s.Members)) || len(votes) > len(s.Members) {
		return false
	}
	members := map[string]Founder{}
	for _, m := range s.Members {
		members[string(m.Admin)] = m
	}
	msg := endorsement12(s)
	for _, v := range votes {
		key := string(v.Key)
		m, ok := members[key]
		if !ok || !m.auth(msg, v.Signature) {
			return false
		}
		delete(members, key)
	}
	return true
}
func endorse12(s Snapshot5, home string, k VotingKey) (Ballot5, error) {
	var b Ballot5
	if len(k.Ed) != 64 {
		return b, denied
	}
	msg := endorsement12(s)
	b = Ballot5{k.Ed[32:], k.sign(msg)}
	for _, m := range s.Members {
		if bytes.Equal(m.Admin, b.Key) && m.auth(msg, b.Signature) {
			lock := filepath.Join(home, fmt.Sprintf("endorsement-%s-%d.lock", s.Network, s.Height))
			if e := persist(lock, root11(s)); e != nil {
				var old string
				if !os.IsExist(e) || read(lock, &old) != nil || old != root11(s) {
					return Ballot5{}, denied
				}
			}
			return b, nil
		}
	}
	return Ballot5{}, denied
}
func attestCLI12(args []string) {
	if len(args) < 6 {
		panic("endorse12 RECORD NETWORK PIN HOME OUTPUT or approvals12 RECORD NETWORK PIN VOTES...")
	}
	var r Record111
	must(read(args[2], &r))
	must(r.verify(args[3], args[4]))
	if args[1] == "endorse12" {
		if len(args) != 7 {
			panic("expected HOME OUTPUT")
		}
		var secret Secret5
		must(read(filepath.Join(args[5], "operator.key"), &secret))
		b, e := endorse12(r.State, args[5], VotingKey{Ed: secret.Admin, Seed: secret.Seed})
		must(e)
		must(persist(args[6], b))
		return
	}
	var votes []Ballot5
	for _, path := range args[5:] {
		var b Ballot5
		must(read(path, &b))
		votes = append(votes, b)
	}
	if !approved12(r.State, votes) {
		panic("missing or invalid operator quorum")
	}
	fmt.Println("verified hybrid approvals", r.State.Height, root11(r.State))
}
