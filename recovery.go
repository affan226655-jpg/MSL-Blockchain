package main

import (
	"sort"
	"time"
)

type SyncReply struct {
	CheckpointHeight int
	source           int
	Next             View
	Blocks           []Block
}

// Only the local next height is requested. No peer can overwrite a finalized prefix.
func (n *Node) rangeAfter(v View) SyncReply {
	reply := SyncReply{Next: n.view(n.round())}
	if v.Network != n.net || v.Height <= 0 || v.Height > n.S.Height {
		return reply
	}
	if n.snap != nil && n.snap.State.Height >= v.Height+interval-1 {
		reply.CheckpointHeight = n.snap.State.Height
		return reply
	}
	size := 1024
	for h := v.Height; h <= n.S.Height && len(reply.Blocks) < 8; h++ {
		var b Block
		if read(path(n.dir, h), &b) != nil || h == v.Height && b.Header.Parent != v.Parent {
			break
		}
		size += len(enc(b)) + 1
		if size > maxBytes {
			break
		}
		reply.Blocks = append(reply.Blocks, b)
	}
	return reply
}
func (n *Node) syncPeers() {
	for {
		time.Sleep(650 * time.Millisecond)
		n.mu.Lock()
		v := n.view(n.round())
		n.mu.Unlock()
		ch := make(chan SyncReply, 5)
		for i := range 6 {
			if i != n.id {
				go func() {
					var r SyncReply
					if !n.call(i, "/sync", v, &r) {
						r = SyncReply{}
					}
					r.source = i
					ch <- r
				}()
			}
		}
		var ahead []int
		for range 5 {
			r := <-ch
			if !r.Next.valid() || r.Next.Network != v.Network || len(r.Blocks) > 8 {
				continue
			}
			if r.CheckpointHeight >= v.Height+interval-1 && r.CheckpointHeight < r.Next.Height && r.CheckpointHeight%interval == 0 {
				n.mu.Lock()
				needed := r.CheckpointHeight > n.S.Height
				n.mu.Unlock()
				if needed {
					n.trySnapshot(r.source, r.CheckpointHeight)
				}
			}
			if r.Next.Height == v.Height && r.Next.Parent == v.Parent && r.Next.Round > v.Round {
				ahead = append(ahead, r.Next.Round)
			}
			for _, b := range r.Blocks {
				n.mu.Lock()
				if b.Header.Height <= n.S.Height {
					n.mu.Unlock()
					continue
				}
				e := n.commit(b, false)
				n.mu.Unlock()
				if e != nil {
					break
				}
				n.mesh.recovered.Add(1)
			}
		}
		// Two distinct authenticated peers must be ahead to advance the timer.
		// No timer hint can remove a promise or sign a vote.
		if len(ahead) >= 2 {
			sort.Ints(ahead)
			target := ahead[len(ahead)-2]
			n.mu.Lock()
			if n.S.Tip == v.Parent && target > n.round() {
				n.base = target
				n.started = time.Now()
			}
			n.mu.Unlock()
		}
	}
}
