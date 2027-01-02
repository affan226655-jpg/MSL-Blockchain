//go:build js && wasm

package main

import (
	"encoding/json"
	"msl.local/executor/internal/pinrotation"
	"msl.local/executor/light6"
	"syscall/js"
	"time"
)

func main() {
	js.Global().Set("verifyMSL", js.FuncOf(func(_ js.Value, a []js.Value) any {
		if len(a) != 5 {
			return ""
		}
		var p light6.Proof
		if json.Unmarshal([]byte(a[0].String()), &p) != nil {
			return ""
		}
		b, e := p.Verify(a[1].String(), a[2].String(), a[3].String(), int64(a[4].Float()), time.Now())
		if e != nil {
			return ""
		}
		return string(b)
	}))
	js.Global().Set("verifyRotationMSL", js.FuncOf(func(_ js.Value, a []js.Value) any {
		if len(a) != 2 || a[0].Type() != js.TypeString || a[1].Type() != js.TypeString {
			return ""
		}
		if pinrotation.VerifyJSON([]byte(a[0].String()), []byte(a[1].String()), time.Now()) != nil {
			return ""
		}
		return "verified"
	}))
	select {}
}
