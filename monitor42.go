package main

/*
#include <stdint.h>
uint32_t miss_model42(uint64_t,uint32_t);
*/
import "C"
import (
	"math/bits"
	"net/http"
)

func (d *detector38) patterns42(members []Founder) []finding38 {
	rows := []finding38{}
	if d.Samples < 32 {
		return rows
	}
	for _, m := range members {
		x := d.Windows[m.Account]
		if k := bits.OnesCount8(uint8(x)); k >= 3 {
			score := uint32(C.miss_model42(C.uint64_t(x), C.uint32_t(d.Samples)))
			if score >= 990000 {
				rows = append(rows, finding38{"miss_pattern_shift", []string{m.Account}, float64(score) / 1e6, k})
			}
		}
	}
	return rows
}
func (a *App5) report42(w http.ResponseWriter) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	m := a.state.report42()
	m["samples"] = a.detector.Samples
	m["warmingUp"] = a.detector.Samples < 32
	m["model"] = "Markov vote transitions, eight held-out blocks"
	m["alerts"] = append(a.detector.findings(a.state.Members), a.detector.patterns42(a.state.Members)...)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(enc(m))
}
