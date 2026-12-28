package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPreview(t *testing.T) {
	s := build(91938236)
	rpc := func(method, p string) string {
		r := httptest.NewRequest("POST", "/", strings.NewReader(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}`, method, p)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		var x struct {
			Result string
			Error  struct{ Code int }
		}
		if json.Unmarshal(w.Body.Bytes(), &x) != nil {
			t.Fatal(w.Body.String())
		}
		if x.Error.Code != 0 {
			return fmt.Sprint(x.Error.Code)
		}
		return x.Result
	}
	call := func(data string) string {
		return rpc("eth_call", fmt.Sprintf(`[{"to":"%s","from":"%s","data":"0x%s"},"latest"]`, s.addr, s.cfg.Origin, data))
	}
	if rpc("eth_chainId", "[]") != "0x57addbc" || rpc("eth_sendRawTransaction", "[]") != "-32601" {
		t.Fatal("RPC policy")
	}
	b := "70a08231" + fmt.Sprintf("%064x", s.cfg.Origin.Big())
	expected := fmt.Sprintf("0x%064x", big.NewInt(100000000000))
	if call("18160ddd") != expected || call(b) != expected {
		t.Fatal("supply", call(b))
	}
	if call(fmt.Sprintf("a9059cbb%064x%064x", 1234, 10)) != fmt.Sprintf("0x%064x", 1) || call(b) != expected {
		t.Fatal("simulation changed balance")
	}
}
