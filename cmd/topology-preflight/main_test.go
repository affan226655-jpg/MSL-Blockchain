package main

import (
	"fmt"
	"strings"
	"testing"
)

func fixture() Manifest {
	m := Manifest{Network: strings.Repeat("a", 64), ValidatorPin: strings.Repeat("b", 64)}
	for i := 0; i < 4; i++ {
		r, p := fmt.Sprint("region", i), fmt.Sprint("provider", i)
		m.Nodes = append(m.Nodes,
			Node{ID: fmt.Sprint("validator", i), Host: fmt.Sprint("vh", i), Region: r, Provider: p, Role: "validator", RPC: "127.0.0.1:26657", P2P: fmt.Sprintf("10.10.0.%d:26656", i+1), SignerEndpoint: "127.0.0.1:26659", Signer: fmt.Sprint("signer", i), Sentries: []string{"sentry0", "sentry1"}, TunnelMTLS: true},
			Node{ID: fmt.Sprint("signer", i), Host: fmt.Sprint("sh", i), Region: r, Provider: p, Role: "signer", SignerEndpoint: "127.0.0.1:26659", TunnelMTLS: true, PersistentVoteLock: true, HSMRequired: true})
	}
	for i := 0; i < 2; i++ {
		m.Nodes = append(m.Nodes, Node{ID: fmt.Sprint("sentry", i), Host: fmt.Sprint("edge", i), Region: fmt.Sprint("region", i), Provider: fmt.Sprint("provider", i), Role: "sentry", RPC: "127.0.0.1:26657", P2P: fmt.Sprintf("192.0.2.%d:26656", i+1)})
	}
	return m
}
func TestTopologyIndependentDeclaredFailureDomains(t *testing.T) {
	r := evaluate(fixture())
	if r.Status != "configuration_valid_not_deployment_verified" || r.Validators != 4 || r.MinimumSurvivors != 3 {
		t.Fatalf("%+v", r)
	}
}
func TestTopologyRejectsUnsafeInventory(t *testing.T) {
	for _, mutate := range []func(*Manifest){
		func(m *Manifest) { m.Nodes[0].RPC = "0.0.0.0:26657" },
		func(m *Manifest) { m.Nodes[0].P2P = "192.0.2.10:26656" },
		func(m *Manifest) { m.Nodes[2].P2P = "10.10.0.1:9999" },
		func(m *Manifest) { m.Nodes[0].SignerEndpoint = "0.0.0.0:26659" },
		func(m *Manifest) { m.Nodes[1].PersistentVoteLock = false },
		func(m *Manifest) { m.Nodes[1].HSMRequired = false },
		func(m *Manifest) { m.Nodes[1].Host = m.Nodes[0].Host },
		func(m *Manifest) { m.Nodes[2].Region = m.Nodes[0].Region },
		func(m *Manifest) { m.Nodes[2].Provider = m.Nodes[0].Provider },
		func(m *Manifest) { m.Nodes[2].Signer = m.Nodes[0].Signer },
		func(m *Manifest) { m.Nodes[0].Sentries = []string{"sentry0"} },
		func(m *Manifest) { m.Nodes[8].Provider = m.Nodes[9].Provider },
	} {
		m := fixture()
		mutate(&m)
		if r := evaluate(m); r.Status != "configuration_rejected" {
			t.Fatalf("unsafe inventory accepted: %+v", r)
		}
	}
	if _, e := decode(strings.NewReader(`{"Network":"a","secret":"never read secret fields"}`)); e == nil {
		t.Fatal("unexpected inventory field accepted")
	}
}
