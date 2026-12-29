package main

import (
	"fmt"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestSignedStress(t *testing.T) {
	total, _ := strconv.Atoi(os.Getenv("MSL_STRESS"))
	if total == 0 {
		t.Skip("set MSL_STRESS to 100000, 1000000 or 10000000")
	}
	if total != 100000 && total != 1000000 && total != 10000000 {
		t.Fatal("unsupported size")
	}
	var keys []Wallet
	g := Genesis{Protocol: protocol}
	for range 64 {
		w := newWallet("classic")
		keys = append(keys, w)
		g.Wallets = append(g.Wallets, w.ID)
	}
	s := initial(g)
	net := s.Tip
	// Fund this isolated synthetic workload so fees at the ceiling cannot drain it.
	for id, v := range s.Accounts {
		v.Balance = "100000000000"
		s.Accounts[id] = v
	}
	begin := time.Now()
	var cross int
	var burned uint64
	for i := 0; i < total/32; i++ {
		txs := make([]Transfer, 32)
		var wg sync.WaitGroup
		for j := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for a := j; a < 32; a += 8 {
					txs[a] = keys[a].send(net, keys[a+32].ID, "100", s.Fee, uint64(i))
				}
			}()
		}
		wg.Wait()
		for _, tx := range txs {
			if shard(prefix(tx.From), s.Shards) != shard(prefix(tx.To), s.Shards) {
				cross++
			}
		}
		fee, _ := money(s.Fee)
		burned += 32 * fee
		next, h, e := execute(net, s, txs)
		if e != nil {
			t.Fatal(e)
		}
		if i%1000 == 0 || i == total/32-1 {
			copy := next
			copy.cache = nil
			if root(copy) != h.Root {
				t.Fatal("root mismatch")
			}
		}
		s = next
		if s.Height%10000 == 0 {
			fmt.Println("completed", s.Height*32, time.Since(begin))
		}
	}
	if s.Burn != burned {
		t.Fatal("burn mismatch")
	}
	for i := range 32 {
		a, b := s.Accounts[keys[i].ID], s.Accounts[keys[i+32].ID]
		x, _ := money(a.Balance)
		y, _ := money(b.Balance)
		if *a.Nonce != uint64(total/32) || x+y+burned/32 != 200000000000 || y != 100000000000+uint64(total/32)*100 {
			t.Fatal("balance or nonce mismatch")
		}
	}
	secs := time.Since(begin).Seconds()
	fmt.Printf("signed=%d batches=%d cross=%d lanes=%d seconds=%.3f tx_per_s=%.2f\n", total, s.Height, cross, s.Shards, secs, float64(total)/secs)
}
