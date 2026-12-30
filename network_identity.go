package main

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"msl.local/executor/light6"
)

// Project metadata only. Never include this file in the signed charter,
// consensus state, transaction sign bytes, or validator pin calculation.
//
//go:embed networks/msl-mainnet.json
var plannedMainnet json.RawMessage

func networkIdentity(s Snapshot5) map[string]any {
	var keys [][]byte
	for _, m := range s.Members {
		keys = append(keys, m.Validator)
	}
	pin := ""
	if vals := light6.Set(keys); vals != nil {
		pin = hex.EncodeToString(vals.Hash())
	}
	return map[string]any{
		"active": map[string]any{
			"pin": pin, "environment": "testnet", "networkId": s.Network,
			"cometChainId": "msl6-" + s.Network[:32], "numericId": nil,
		},
		"plannedMainnet": plannedMainnet,
	}
}
