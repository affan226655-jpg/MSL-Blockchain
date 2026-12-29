package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
)

// Reviewers are governance-pinned public keys. No raw identity data is stored.
type Reviewers38 struct {
	Keys     [][]byte
	Required int
}

func (p *Reviewers38) valid() bool {
	if p == nil {
		return true
	}
	if len(p.Keys) < 3 || len(p.Keys) > 16 || p.Required < quor(len(p.Keys)) || p.Required > len(p.Keys) {
		return false
	}
	for i, k := range p.Keys {
		if len(k) != 32 || bytes.Equal(k, make([]byte, 32)) || i > 0 && bytes.Compare(k, p.Keys[i-1]) <= 0 {
			return false
		}
	}
	return true
}

type Admission38 struct {
	Sequence                   uint64
	Candidate, Owner, Identity string
	From, Until                int64
	Votes                      []Ballot5
}

func (a Admission38) message(net string) []byte {
	a.Votes = nil
	return enc([]any{"MSL/38/admit", net, a})
}
func (s Snapshot5) admit38(c Change5, h int64) bool {
	a := c.Admission
	if !s.poLive() || s.PoES.Policy.Reviewers == nil || !c.Add && c.Swap == "" {
		return a == nil
	}
	r := s.PoES.Policy.Reviewers
	if a == nil || !r.valid() || len(a.Votes) < r.Required || len(a.Votes) > len(r.Keys) || a.Sequence != s.PoES.Sequence || a.From < 1 || a.From > h || a.Until < h || a.Until-a.From > 4096 || !validReview7(a.Identity) {
		return false
	}
	id := hash(c.Member)
	if c.Swap != "" {
		id = c.Swap
	}
	v, ok := s.Reg.Queue[id]
	owner := v.Review
	if c.Review != "" {
		owner = c.Review
	}
	if !ok || id != a.Candidate || a.Owner != owner || !validReview7(owner) {
		return false
	}
	for addr, o := range s.PoES.Operators {
		if addr == v.Member.Account {
			if o.Identity != "" && o.Identity != a.Identity {
				return false
			}
		} else if o.Identity == a.Identity || o.Owner == owner {
			return false
		}
	}
	keys := map[string]bool{}
	for _, k := range r.Keys {
		if bytes.Equal(k, v.Member.Admin) || bytes.Equal(k, v.Member.Validator) || bytes.Equal(k, v.Member.Duty) {
			return false
		}
		keys[string(k)] = true
	}
	msg := a.message(s.Network)
	for _, b := range a.Votes {
		if !keys[string(b.Key)] || !ed25519.Verify(b.Key, msg, b.Signature) {
			return false
		}
		delete(keys, string(b.Key))
	}
	return true
}
func admissionCLI38(args []string) {
	if len(args) != 4 || !validReview7(args[3]) {
		panic("admission-message FILE NETWORK")
	}
	var a Admission38
	must(read(args[2], &a))
	fmt.Println(hex.EncodeToString(a.message(args[3])))
}
