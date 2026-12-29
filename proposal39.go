package main

import (
	"context"
	ab "github.com/cometbft/cometbft/abci/types"
	"sort"
)

// Priority is local. Acceptance never consults the local pool or wall clock.
func (s Snapshot5) pack39(ctx context.Context, r *ab.RequestPrepareProposal) (*ab.ResponsePrepareProposal, error) {
	if r.Height != s.Height+1 {
		return nil, denied
	}
	type candidate struct {
		index    int
		priority int
	}
	var queue []candidate
	limit := min(int64(s.Capacity.KiB*1024), r.MaxTxBytes)
	out := new(ab.ResponsePrepareProposal)
	if limit <= 0 {
		return out, nil
	}
	for i, b := range r.Txs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if t, ok := s.inspect39(b, r.Height); ok {
			queue = append(queue, candidate{i, t.priority})
		}
	}
	sort.SliceStable(queue, func(i, j int) bool { return queue[i].priority < queue[j].priority })
	f := &ab.RequestFinalizeBlock{Height: r.Height, Time: r.Time, Misbehavior: r.Misbehavior}
	for _, v := range r.LocalLastCommit.Votes {
		f.DecidedLastCommit.Votes = append(f.DecidedLastCommit.Votes, ab.VoteInfo{Validator: v.Validator, BlockIdFlag: v.BlockIdFlag})
	}
	next := s
	next.begin7(f)
	next.beginPo(f)
	next.Day = max(next.Day, r.Time.Unix()/86400)
	var b budget39
	seen := map[[32]byte]bool{}
	for _, q := range queue {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		raw := r.Txs[q.index]
		t, _ := s.inspect39(raw, r.Height)
		if seen[t.id] {
			continue
		}
		seen[t.id] = true
		proposed, ok := b.add(t, int(limit))
		if !ok {
			continue
		}
		n, _, e := next.apply(enc(t.m), r.Height)
		if e != nil {
			continue
		}
		next = n
		b = proposed
		out.Txs = append(out.Txs, raw)
	}
	return out, nil
}
func (a *App5) ProcessProposal(ctx context.Context, r *ab.RequestProcessProposal) (*ab.ResponseProcessProposal, error) {
	s := a.view11()
	if s.Capacity == nil {
		return a.BaseApplication.ProcessProposal(ctx, r)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	tmp := App5{state: s}
	_, err := tmp.FinalizeBlock(ctx, &ab.RequestFinalizeBlock{Height: r.Height, Time: r.Time, Txs: r.Txs, Misbehavior: r.Misbehavior, DecidedLastCommit: r.ProposedLastCommit})
	if err != nil {
		return &ab.ResponseProcessProposal{Status: ab.ResponseProcessProposal_REJECT}, nil
	}
	return &ab.ResponseProcessProposal{Status: ab.ResponseProcessProposal_ACCEPT}, nil
}
