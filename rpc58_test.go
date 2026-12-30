package main

import (
	"encoding/json"
	"testing"
)

func TestStudio58(t *testing.T) {
	s := adaptive39(t)
	s.PoES.Policy.VM50 = true
	s.PoES.Policy.Native58 = true
	data := map[string]any{"Name": "Example", "Symbol": "EX", "Kind": 1, "Initial": "100", "Cap": "100"}
	check := func(ok bool) {
		t.Helper()
		_, e := s.action58(request50{Method: "msl_createToken", Params: []json.RawMessage{enc(data)}})
		if (e == nil) != ok {
			t.Fatal(data, e)
		}
	}
	check(true)
	data["gasToken"] = "EX"
	check(false)
	data["gasToken"] = "MSL"
	check(true)
	data["Symbol"] = "MSL"
	check(false)
}
