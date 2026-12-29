package main

import (
	"math"
	"math/bits"
	"net/http"
)

// Node-local, never serialized into Snapshot5 or consulted by consensus.
type detector38 struct {
	Height  int64
	Version int
	Samples int
	Windows map[string]uint64
}
type finding38 struct {
	Kind     string
	Accounts []string
	Score    float64
	Events   int
}

func (d *detector38) observe(before, after Snapshot5) {
	if before.Version != after.Version || after.Height != before.Height+1 {
		*d = detector38{}
		return
	}
	if d.Height != before.Height || d.Windows == nil || d.Version != after.Version {
		*d = detector38{Version: after.Version, Windows: map[string]uint64{}}
	}
	for _, m := range after.Members {
		a, b := before.Reg.Stats[m.Account], after.Reg.Stats[m.Account]
		if b.Total != a.Total+1 {
			*d = detector38{}
			return
		}
	}
	for _, m := range after.Members {
		id := m.Account
		v := d.Windows[id] << 1
		if before.Reg.Stats[id].Signed == after.Reg.Stats[id].Signed {
			v++
		}
		d.Windows[id] = v
	}
	d.Height = after.Height
	d.Samples = min(64, d.Samples+1)
}

// Beta(1,1) prior, updated on past observations only. Predictive upper tail for the latest eight.
func missTail38(history, n, k int) float64 {
	a, b := float64(history+1), float64(n-history+1)
	prob := 1.0
	for i := 0.; i < 8; i++ {
		prob *= (b + i) / (a + b + i)
	}
	tail := 0.
	for i := 0; i <= 8; i++ {
		if i >= k {
			tail += prob
		}
		prob *= float64(8-i) * (a + float64(i)) / (float64(i+1) * (b + float64(7-i)))
	}
	return min(1., tail)
}
func (d detector38) findings(members []Founder) []finding38 {
	out := []finding38{}
	if d.Samples < 32 {
		return out
	}
	count := bits.OnesCount64
	for i, m := range members {
		x := d.Windows[m.Account]
		k := count(x & 255)
		if p := missTail38(count(x>>8), d.Samples-8, k); k >= 3 && p < 0.01 {
			out = append(out, finding38{"unexpected_misses", []string{m.Account}, p, k})
		}
		for _, other := range members[:i] {
			y := d.Windows[other.Account]
			both, a, b, n := count(x&y), count(x), count(y), d.Samples
			if both < 4 || a == n || b == n {
				continue
			}
			phi := float64(n*both-a*b) / math.Sqrt(float64(a*b*(n-a)*(n-b)))
			if phi >= .8 {
				out = append(out, finding38{"correlated_misses", []string{other.Account, m.Account}, phi, both})
			}
		}
	}
	return out
}
func (a *App5) report38(w http.ResponseWriter) {
	a.mu.RLock()
	d := a.detector
	rows := d.findings(a.state.Members)
	height := a.state.Height
	active := a.state.poLive() && a.state.PoES.Policy.Reviewers != nil
	a.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(enc(map[string]any{"height": height, "samples": d.Samples, "warmingUp": d.Samples < 32, "advisoryOnly": true, "reviewersRequired": active, "findings": rows}))
}
