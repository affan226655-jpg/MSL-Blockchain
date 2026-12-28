package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"strconv"
	"sync"
	"sync/atomic"
)

type Genesis struct {
	Protocol      string
	Draw          [][]byte
	PQ, Transport [][]byte
	Remote        []string
	CA            []byte
	Keys          [][]byte
	Wallets       []string
	Peers         []string
}
type State struct {
	active        *Genesis
	Changes       []Change
	Registry      string
	Shards, Quiet int
	cache         *accountTree
	Height        int
	Tip, Fee      string
	Burn          uint64
	Accounts      map[string]Account
}
type Header struct {
	Admission                           string
	Network, Parent, Root, Transactions string
	Height                              int
}
type Block struct {
	Header   Header
	Beacon   []byte
	Txs      []Transfer
	Votes    map[int][]byte
	Round    int
	Prepared map[int][]byte
}
type Node struct {
	lastReply [6]atomic.Int64
	transport *tls.Config
	snap      *Checkpoint
	mu        sync.Mutex
	G         Genesis
	S         State
	id        int
	dir, net  string
	key       VotingKey
	drawKey   []byte
	isolated  atomic.Uint32
	remote    *http.Client
	guard     Guard
	mesh      *Mesh
	clients   []*http.Client
	pool      []Transfer
	Consensus
}

func path(dir string, h int) string { return filepath.Join(dir, fmt.Sprintf("%012d.block", h)) }
func read(file string, obj any) error {
	b, e := os.ReadFile(file)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, obj)
}

// Link only after sync. Never overwrite an existing vote or block.
func persist(file string, v any) error {
	dir := filepath.Dir(file)
	f, e := os.CreateTemp(dir, ".write-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(enc(v))
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Link(f.Name(), file); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func merkle(leaves []string) string {
	for len(leaves) > 1 {
		var next []string
		for i := 0; i < len(leaves); i += 2 {
			j := i + 1
			if j == len(leaves) {
				j = i
			}
			next = append(next, hash([]string{"pair", leaves[i], leaves[j]}))
		}
		leaves = next
	}
	if len(leaves) == 0 {
		return hash(nil)
	}
	return leaves[0]
}
func root(s State) string {
	tree := s.cache
	if tree == nil {
		tree = buildTree(s.Accounts)
	}
	return hash([]any{"MSL3/state", s.Fee, s.Burn, s.Shards, s.Quiet, tree.nodes[1], s.Registry})
}
func initial(g Genesis) State {
	s := State{active: &g, Shards: 2, Tip: hash(g), Fee: "100", Accounts: map[string]Account{}}
	for _, id := range g.Wallets {
		s.Accounts[id] = Account{"10000000000", new(uint64)}
	}
	return s
}
func account(s State, id string) Account {
	a, ok := s.Accounts[id]
	if !ok {
		return Account{"0", new(uint64)}
	}
	return a
}
func execute(net string, s State, txs []Transfer) (State, Header, error) {
	if len(txs) > 0 && txs[0].From == governanceAddress {
		return admission(net, s, txs)
	}
	a := map[string]Account{}
	var hashes []string
	for _, t := range txs {
		a[t.From] = account(s, t.From)
		a[t.To] = account(s, t.To)
		hashes = append(hashes, hash(t))
	}
	out := runShards(Request{net, s.Fee, a, txs}, s.Shards)
	if out.Error != "" {
		return s, Header{}, errors.New(out.Error)
	}
	next := State{Changes: s.Changes, Registry: s.Registry, active: s.active, Height: s.Height + 1, Accounts: map[string]Account{}}
	for k, v := range s.Accounts {
		next.Accounts[k] = v
	}
	for k, v := range out.Writes {
		next.Accounts[k] = v
	}
	next.Shards, next.Quiet = layout(s.Shards, s.Quiet, len(txs))
	next.cache = updateTree(s, out.Writes)
	burn, _ := strconv.ParseUint(out.Burn, 10, 64)
	next.Burn = s.Burn + burn
	fee, _ := strconv.Atoi(s.Fee)
	if len(txs) > 16 {
		fee += 1 + fee/8
	} else if len(txs) < 8 {
		fee -= 1 + fee/8
	}
	next.Fee = strconv.Itoa(min(100000, max(100, fee)))
	h := Header{"", net, s.Tip, root(next), merkle(hashes), next.Height}
	next.Tip = hash(h)
	return next, h, nil
}
func (n *Node) verify(b Block) (State, error) {
	if !cert(n.active(), b.Header, b.Round, b.Prepared, "prepare") || !cert(n.active(), b.Header, b.Round, b.Votes, "commit") {
		return n.S, errors.New("invalid quorum")
	}
	next, h, e := execute(n.net, n.S, b.Txs)
	if e != nil || h != b.Header {
		return n.S, errors.New("invalid transition")
	}
	if !beaconOK(n.G, b) {
		return n.S, errors.New("invalid next committee beacon")
	}
	n.activate(&next, b)
	next.Tip = tip(b)
	return next, nil
}
func (n *Node) commit(b Block, restore bool) error {
	next, e := n.verify(b)
	if e != nil {
		return e
	}
	if !restore {
		if e = persist(path(n.dir, b.Header.Height), b); e != nil {
			return e
		}
	}
	n.S = next
	if b.Header.Admission != "" && !restore {
		n.isolated.And(^(uint32(1) << next.Changes[len(next.Changes)-1].Candidate.Seat))
		n.refreshSigner()
	}
	n.reset()
	kept := []Transfer{}
	for _, t := range n.pool {
		if _, _, e := execute(n.net, next, []Transfer{t}); e == nil {
			kept = append(kept, t)
		}
	}
	n.pool = kept
	if !restore && next.Height%interval == 0 {
		if e := n.writeCheckpoint(checkpoint(next, b)); e != nil {
			n.guard.log.record("Checkpoint maintenance failed", -1)
			log.Print(e)
		} else if e = n.prune(); e != nil {
			n.guard.log.record("Checkpoint maintenance failed", -1)
			log.Print(e)
		}
	}
	return nil
}
func (n *Node) recover() error {
	n.S = initial(n.G)
	n.net = n.S.Tip
	if e := n.repair(); e != nil {
		return e
	}
	if e := n.loadCheckpoint(); e != nil {
		return e
	}
	for {
		var b Block
		e := read(path(n.dir, n.S.Height+1), &b)
		if os.IsNotExist(e) {
			break
		}
		if e != nil {
			return e
		}
		if e = n.commit(b, true); e != nil {
			return e
		}
	}
	entries, e := filepath.Glob(filepath.Join(n.dir, "*.block"))
	if e != nil {
		return e
	}
	for _, f := range entries {
		var h int
		if _, e := fmt.Sscanf(filepath.Base(f), "%d.block", &h); e != nil || h > n.S.Height || h < 1 {
			return errors.New("ledger gap")
		}
	}
	return n.restore()
}
