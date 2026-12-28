package main

import (
	"crypto/sha256"
	"sort"
)

// Immutable copy-on-write bucket tree. A speculative proposal shares untouched
// buckets with its parent. A failed shard never publishes a bucket.
type accountTree struct {
	buckets [256]map[string]Account
	nodes   [512][32]byte
}

func prefix(id string) byte {
	b, ok := public(id)
	if ok {
		return b[0]
	}
	return sha256.Sum256([]byte(id))[0]
}
func (t *accountTree) leaf(i int) {
	ids := make([]string, 0, len(t.buckets[i]))
	for k := range t.buckets[i] {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	h := sha256.New()
	h.Write([]byte{0, byte(i)})
	for _, id := range ids {
		h.Write(enc([]any{id, t.buckets[i][id]}))
	}
	copy(t.nodes[256+i][:], h.Sum(nil))
}
func (t *accountTree) pair(i int) {
	var input [65]byte
	input[0] = 1
	copy(input[1:], t.nodes[2*i][:])
	copy(input[33:], t.nodes[2*i+1][:])
	t.nodes[i] = sha256.Sum256(input[:])
}
func buildTree(a map[string]Account) *accountTree {
	t := new(accountTree)
	for id, v := range a {
		i := prefix(id)
		if t.buckets[i] == nil {
			t.buckets[i] = map[string]Account{}
		}
		t.buckets[i][id] = v
	}
	for i := range 256 {
		t.leaf(i)
	}
	for i := 255; i > 0; i-- {
		t.pair(i)
	}
	return t
}
func updateTree(s State, w map[string]Account) *accountTree {
	parent := s.cache
	if parent == nil {
		parent = buildTree(s.Accounts)
	}
	t := *parent
	var dirty [512]bool
	for k, v := range w {
		i := int(prefix(k))
		if !dirty[256+i] {
			bucket := make(map[string]Account, len(t.buckets[i])+1)
			for key, value := range t.buckets[i] {
				bucket[key] = value
			}
			t.buckets[i] = bucket
			dirty[256+i] = true
		}
		t.buckets[i][k] = v
	}
	var flags [256]byte
	for i := range 256 {
		if dirty[256+i] {
			t.leaf(i)
			flags[i] = 1
		}
	}
	if rehash(&t.nodes, &flags) < 0 {
		panic("tree update failed")
	}
	return &t
}
