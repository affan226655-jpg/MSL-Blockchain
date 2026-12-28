package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
)

func TestPlannedMainnetIdentity(t *testing.T) {
	var r Record111
	must(read("evidence/block140.json", &r))
	must(r.verify(network111, pin111))
	a := &App5{state: r.State}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/v11/network", nil))
	var info struct {
		Active struct {
			NetworkID, CometChainID, Environment string
			NumericID                            *uint64
		}
		PlannedMainnet struct {
			NumericID                                   uint64
			HexID, Status                               string
			Active, EVMCompatible, ExternallyRegistered bool
		}
	}
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	must(json.Unmarshal(w.Body.Bytes(), &info))
	active, p := info.Active, info.PlannedMainnet
	if active.NetworkID != network111 || active.CometChainID != "msl6-"+network111[:32] || active.Environment != "testnet" || active.NumericID != nil {
		t.Fatal(active)
	}
	if p.NumericID != 91938236 || p.HexID != fmt.Sprintf("0x%x", p.NumericID) || p.Active || p.Status != "planned" || p.EVMCompatible || p.ExternallyRegistered {
		t.Fatal(p)
	}
	html, e := os.ReadFile("wallet5/web/index.html")
	must(e)
	if !bytes.Contains(html, []byte(fmt.Sprintf("Planned MSL Mainnet ID <strong>%d</strong>", p.NumericID))) {
		t.Fatal("wallet ID mismatch")
	}
	if root11(a.state) != "35219b9ae3e9e9f4d5ae7481431c23b3408c2a2dffcda74f2d2bbaa1dc46bdbc" {
		t.Fatal("state changed")
	}
}
