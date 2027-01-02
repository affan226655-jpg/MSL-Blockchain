package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Test-only signing of a policy for a freshly generated disposable lab.
// Never run against a previously existing network or validator directory.
func TestQAPaymentCapacityProposal(t *testing.T) {
	root := os.Getenv("MSL_QA_CAPACITY_NODES")
	if root == "" {
		t.Skip("explicit disposable payment QA only")
	}
	root, e := filepath.Abs(root)
	if e != nil || filepath.Base(root) != "nodes" || (!strings.Contains(root, "TestPaymentAPIIsolated") && !strings.Contains(root, "p0-app-sandbox-")) {
		t.Fatal("disposable QA root required")
	}
	network := os.Getenv("MSL_QA_CAPACITY_NETWORK")
	if network == "" || network == "891403c3ba9438ab0b930019b60e2cc6fe152c1a2bba8d6839348611801d2ad5" || network == "da772e68752bafc3dc248fc5dc889a288ab20bc27b2219fbb361e3b715185e3b" {
		t.Fatal("unsafe network")
	}
	marker, e := os.ReadFile(filepath.Join(filepath.Dir(root), "disposable-payment-qa.txt"))
	if e != nil || string(marker) != network {
		t.Fatal("missing disposable QA marker")
	}
	var f Founding
	if read(filepath.Join(root, "v0", "founding.json"), &f) != nil || !f.verify() || f.net() != network || len(f.Members) != 8 {
		t.Fatal("unverified QA founding")
	}
	h, e := strconv.ParseInt(os.Getenv("MSL_QA_CAPACITY_HEIGHT"), 10, 64)
	if e != nil || h < 1 {
		t.Fatal("height")
	}
	ep, e := strconv.Atoi(os.Getenv("MSL_QA_CAPACITY_EPOCH"))
	if e != nil {
		t.Fatal("epoch")
	}
	code := os.Getenv("MSL_QA_CAPACITY_CODEHASH")
	if !validReview7(code) {
		t.Fatal("code hash")
	}
	// Use the existing quorum-governed policy and activation window, not a
	// runtime feature flag or a consensus bypass.
	q := PoProposal{Sequence: 1, Epoch: ep, At: ((h + 160 + 63) / 64) * 64, Owners: map[string]string{}, Tiers: map[string]uint32{},
		Policy: PoPolicy{FullRosterPrepare11: true, MaxKiB39: 2048, Floor: 1000, Exposure: 1, Enforcement: 9000, Value: 10000, Slash: 5000, Manifest: hash("disposable payment capacity QA"), CodeHash: code}}
	for _, m := range f.Members {
		q.Owners[m.Account] = hash(m.Account)
		q.Tiers[m.Account] = 2
	}
	used := map[string]bool{}
	for i := range len(f.Members) {
		var sec Secret5
		if read(filepath.Join(root, fmt.Sprintf("v%d", i), "operator.key"), &sec) != nil || len(sec.Admin) != 64 {
			t.Fatal("generated QA operator unavailable")
		}
		found := false
		for _, m := range f.Members {
			if bytes.Equal(sec.Admin[32:], m.Admin) && !used[string(m.Admin)] {
				sig := (VotingKey{Ed: sec.Admin, Seed: sec.Seed}).sign(q.message(network))
				if !m.auth(q.message(network), sig) {
					t.Fatal("operator signature rejected")
				}
				q.Votes = append(q.Votes, Ballot5{m.Admin, sig})
				used[string(m.Admin)] = true
				found = true
				break
			}
		}
		if !found {
			t.Fatal("unexpected generated operator")
		}
	}
	if len(q.Votes) < quor(len(f.Members)) {
		t.Fatal("insufficient QA quorum")
	}
	raw, e := json.Marshal(Item5{PoES: &q})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(filepath.Dir(root), "capacity-proposal.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
}
