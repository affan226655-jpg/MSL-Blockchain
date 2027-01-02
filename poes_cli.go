package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// Local advisory input only. Use opaque, independently collected commitments.
type PoSignal struct{ Owner, Device, Router, ISP, Hosting, Correlation string }
type PoAlert struct {
	Signal string
	Owners []string
}

func poAlerts(rows []PoSignal) ([]PoAlert, error) {
	out := []PoAlert{}
	groups := map[string][]string{}
	known := map[string]bool{}
	if len(rows) > 4096 {
		return nil, denied
	}
	for _, r := range rows {
		if !validReview7(r.Owner) || known[r.Owner] {
			return nil, denied
		}
		known[r.Owner] = true
		for kind, v := range map[string]string{"device": r.Device, "router": r.Router, "isp": r.ISP, "hosting": r.Hosting, "correlation": r.Correlation} {
			if v == "" {
				continue
			}
			if !validReview7(v) {
				return nil, denied
			}
			key := kind + v
			groups[key] = append(groups[key], r.Owner)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(groups)) {
		ids := groups[k]
		if len(ids) > 1 {
			slices.Sort(ids)
			out = append(out, PoAlert{k[:len(k)-64], ids})
		}
	}
	return out, nil
}
func poCLI(args []string) {
	switch args[1] {
	case "poes-preflight", "poes-economic-gate":
		if len(args) != 5 {
			panic("poes-preflight|poes-economic-gate RECORD NETWORK PIN")
		}
		var r Record111
		must(read(args[2], &r))
		if len(r.Header) == 0 || string(r.Header) == "null" {
			must(errors.New("missing signed header"))
		}
		if r.verify(args[3], args[4]) != nil {
			must(errors.New("checkpoint, network or validator pin verification failed"))
		}
		if args[1] == "poes-economic-gate" {
			gate := r.State.economicAdvisoryPo()
			fmt.Println(string(enc(map[string]any{"network": r.State.Network, "height": r.State.Height, "historicalOnly": true, "economicAdvisory": gate})))
			if !gate.LocalEconomicGatePassed {
				must(errors.New("local economic prerequisites failed"))
			}
			return
		}
		a := audit111(r.State)
		a["foundingDigest"] = hash(r.Founding)
		a["membersDigest"] = hash(r.State.Members)
		a["headerDigest"] = hash(r.Header)
		a["poes"] = r.State.reportPo()
		a["historicalOnly"] = true
		fmt.Println(string(enc(a)))
	case "poes-message":
		if len(args) != 4 || !validReview7(args[3]) {
			panic("poes-message PROPOSAL NETWORK")
		}
		var q PoProposal
		must(read(args[2], &q))
		if q.Appeal43 == nil && !q.Policy.valid() || q.Appeal43 != nil && (!validReview7(q.Appeal43.CaseID) || !validReview7(q.Appeal43.EvidenceHash) || q.Policy != (PoPolicy{}) || q.At != 0 || q.Tiers != nil || q.Owners != nil) {
			panic("invalid policy")
		}
		fmt.Println(hex.EncodeToString(q.message(args[3])))
	case "poes-signals":
		if len(args) != 3 {
			panic("poes-signals SIGNALS")
		}
		var rows []PoSignal
		must(read(args[2], &rows))
		alerts, e := poAlerts(rows)
		must(e)
		fmt.Println(string(enc(map[string]any{"advisoryOnly": true, "alerts": alerts})))
	}
}
