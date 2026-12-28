package main

import (
	"encoding/json"
	"log"
	"time"
)

// Freeze the outbound request before collecting replies into its vote maps.
func (n *Node) collect(q RequestRound) map[int]Reply {
	raw := json.RawMessage(enc(q))
	type response struct {
		id    int
		reply Reply
	}
	ch := make(chan response, 5)
	for i := range 6 {
		if i != n.id {
			go func() { var x Reply; n.call(i, "/round", raw, &x); ch <- response{i, x} }()
		}
	}
	replies := map[int]Reply{}
	for range 5 {
		x := <-ch
		replies[x.id] = x.reply
	}
	return replies
}
func (n *Node) local(q RequestRound) (Reply, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	a, ok := n.answer(q).(Reply)
	return a, ok
}
func (n *Node) candidate(v View, replies map[int]Reply, reports map[int]Report) (Block, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if v != n.view(v.Round) {
		return Block{}, false
	}
	best, ok := highest(n.active(), v, reports)
	if !ok {
		return Block{}, false
	}
	var txs []Transfer
	if best != nil {
		for i, r := range reports {
			if r.Lock != nil && r.Lock.Header == best.Header && n.transition(best.Header, replies[i].Txs) {
				txs = replies[i].Txs
				break
			}
		}
	} else if n.J.View == v && n.J.Choice != nil {
		txs = n.J.Txs
	} else {
		txs = n.batch()
		if len(txs) == 0 {
			txs = n.J.LockedTxs
		}
	}
	_, h, e := execute(n.net, n.S, txs)
	return Block{Header: h, Txs: txs, Round: v.Round, Prepared: map[int][]byte{}, Votes: map[int][]byte{}}, e == nil
}
func (n *Node) propose(v View) {
	n.mu.Lock()
	activeRoster := n.active()
	n.mu.Unlock()
	q := RequestRound{View: v, Phase: "promise"}
	own, ok := n.local(q)
	if !ok {
		return
	}
	answers := n.collect(q)
	answers[n.id] = own
	reports := map[int]Report{}
	for i, a := range answers {
		if validReport(activeRoster, v, i, a.Report) {
			reports[i] = a.Report
		}
	}
	b, ok := n.candidate(v, answers, reports)
	if !ok {
		return
	}
	for _, phase := range []string{"prepare", "commit"} {
		q = RequestRound{View: v, Phase: phase, Block: b, Reports: reports}
		own, ok = n.local(q)
		if !ok {
			return
		}
		votes := b.Prepared
		if phase == "commit" {
			votes = b.Votes
		}
		shares := map[int][]byte{n.id: own.Share}
		votes[n.id] = own.Signature
		for i, a := range n.collect(q) {
			if validSig(activeRoster, i, msg(phase, b.Header, v.Round), a.Signature) {
				votes[i] = a.Signature
				shares[i] = a.Share
			}
		}
		if phase == "commit" {
			var e error
			b.Beacon, e = combine(n.G, b.Header, shares)
			if e != nil {
				return
			}
		}
		if !cert(activeRoster, b.Header, v.Round, votes, phase) {
			return
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if e := n.commit(b, false); e != nil {
		log.Print(e)
	}
}
func (n *Node) tick() {
	for i := 0; ; i++ {
		time.Sleep(120 * time.Millisecond)
		n.mu.Lock()
		if n.started.IsZero() && (len(n.pool) > 0 || n.J.Choice != nil || n.J.Lock != nil) {
			n.started = time.Now()
			n.base = n.J.View.Round
		}
		v := n.view(n.round())
		active := !n.started.IsZero() && !paused(n.dir)
		// A newly returned leader may have missed the original broadcast.
		if active && len(n.pool) > 0 && v.leader() != n.id && i%5 == 0 {
			go n.call(v.leader(), "/tx", n.pool[(i/5)%len(n.pool)], new(bool))
		}
		n.mu.Unlock()
		if n.mesh == nil {
			source := v.leader()
			if i%2 == 0 || source == n.id {
				source = (n.id + 1 + (i/2)%5) % 6
			}
			if i%5 == 0 && source != n.id {
				var hint SyncReply
				if n.call(source, "/sync", v, &hint) && hint.CheckpointHeight >= v.Height+interval-1 && hint.CheckpointHeight < hint.Next.Height {
					n.trySnapshot(source, hint.CheckpointHeight)
					continue
				}
			}
			var b Block
			if source != n.id && n.call(source, "/next", v.Height, &b) {
				n.mu.Lock()
				e := n.commit(b, false)
				n.mu.Unlock()
				if e == nil {
					continue
				}
			}
		}
		if active && v.leader() == n.id {
			n.propose(v)
		}
	}
}
