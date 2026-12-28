package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Bounded TCP workload. No production keys, RPC, chain mutation or external destinations.
func TestSignedTCP12(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("MSL_TCP_COUNT"))
	if n == 0 {
		t.Skip("opt in with MSL_TCP_COUNT")
	}
	if n < 64 || n > 10000000 || n%64 != 0 {
		t.Fatal("expected a multiple of 64 up to 10000000")
	}
	var done atomic.Int64
	var wg sync.WaitGroup
	domain := hash([]any{"MSL12/benchmark", network111, random(16)})
	started := time.Now()
	for range 8 {
		ln, e := net.Listen("tcp", "127.0.0.1:0")
		must(e)
		defer ln.Close()
		state := map[string]Account{}
		var keys [8]ed25519.PrivateKey
		var rows [8]Transfer
		for i := range keys {
			pub, key, e := ed25519.GenerateKey(nil)
			must(e)
			keys[i] = key
			to := random(32)
			to[0] = pub[0] ^ 1
			rows[i] = Transfer{From: b64(pub), To: b64(to), Value: "100", Fee: "100", Nonce: new(uint64)}
			state[rows[i].From] = Account{"1000000000", new(uint64)}
			state[rows[i].To] = Account{"0", new(uint64)}
		}
		// Keep the sender and receiver independent.
		template := rows
		wg.Add(2)
		go func() {
			defer wg.Done()
			c, e := ln.Accept()
			must(e)
			defer c.Close()
			_ = c.SetDeadline(started.Add(90 * time.Minute))
			in := json.NewDecoder(c)
			out := json.NewEncoder(c)
			for k := 0; k < n/64; k++ {
				var batch []Transfer
				must(in.Decode(&batch))
				if len(batch) != 8 {
					t.Error("size")
					return
				}
				result := runShards(Request{domain, "100", state, batch}, 2)
				if result.Error != "" || result.Burn != "800" || len(result.Writes) != 16 {
					t.Error("transition", result.Error)
					return
				}
				state = result.Writes
				done.Add(8)
				if k%10000 == 9999 {
					fmt.Println("verified", done.Load(), time.Since(started))
				}
			}
			for _, r := range template {
				a, b := state[r.From], state[r.To]
				x, _ := money(a.Balance)
				y, _ := money(b.Balance)
				if *a.Nonce != uint64(n/64) || y != uint64(n/64)*100 || x+y+y != 1000000000 {
					t.Error("conservation")
					return
				}
			}
			must(out.Encode("ok"))
		}()
		go func() {
			defer wg.Done()
			c, e := net.Dial("tcp", ln.Addr().String())
			must(e)
			defer c.Close()
			_ = c.SetDeadline(started.Add(90 * time.Minute))
			out := json.NewEncoder(c)
			for k := 0; k < n/64; k++ {
				for i := range rows {
					x := uint64(k)
					rows[i].Nonce = &x
					rows[i].Signature = hex.EncodeToString(ed25519.Sign(keys[i], body(domain, rows[i])))
				}
				must(out.Encode(rows))
			}
			var ack string
			must(json.NewDecoder(c).Decode(&ack))
			if ack != "ok" {
				t.Error("missing ack")
			}
		}()
	}
	wg.Wait()
	s := time.Since(started).Seconds()
	if done.Load() != int64(n) {
		t.Fatal(done.Load())
	}
	fmt.Printf("loopback_signed_verified=%d seconds=%.2f execution_per_s=%.2f consensus=false\n", n, s, float64(n)/s)
}
