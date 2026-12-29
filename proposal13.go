package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	ab "github.com/cometbft/cometbft/abci/types"
	"os"
)

// Proposer-local scheduling only. Preserve mempool order and ABCI verification.
func (a *App5) PrepareProposal(ctx context.Context, r *ab.RequestPrepareProposal) (*ab.ResponsePrepareProposal, error) {
	if s := a.view11(); s.Capacity != nil {
		return s.pack39(ctx, r)
	}
	if os.Getenv("MSL13_PACK") != "yes" {
		return a.BaseApplication.PrepareProposal(ctx, r)
	}
	out := new(ab.ResponsePrepareProposal)
	left := r.MaxTxBytes
	type slot struct {
		sender string
		nonce  uint64
	}
	used := map[slot]bool{}
	seen := map[[32]byte]bool{}
	for _, raw := range r.Txs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(raw) == 0 || len(raw) > 256000 || int64(len(raw)) > left {
			continue
		}
		id := sha256.Sum256(raw)
		if seen[id] {
			continue
		}
		var m Item5
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		if t := m.Transfer; t != nil {
			if t.Nonce == nil {
				continue
			}
			key := slot{t.From, *t.Nonce}
			if used[key] {
				continue
			}
			used[key] = true
		}
		seen[id] = true
		out.Txs = append(out.Txs, raw)
		left -= int64(len(raw))
		if left == 0 {
			break
		}
	}
	return out, nil
}
