package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"testing"
	"time"
)

// TestDifferentialP2 uses public, deterministic fixture seeds only, on an
// isolated synthetic domain. Never fund these addresses on any network.
func TestDifferentialP2(t *testing.T) {
	const batches = 128
	var wallets [64]Wallet
	accounts := make(map[string]Account, len(wallets))
	for i := range wallets {
		seed := sha256.Sum256([]byte(fmt.Sprintf("MSL public P2 fixture/%d", i)))
		w := Wallet{Kind: "classic", Seed: seed[:], ID: b64(ed25519.NewKeyFromSeed(seed[:])[32:])}
		wallets[i] = w
		accounts[w.ID] = Account{"100000000", new(uint64)}
	}
	domain := hash("MSL public P2 differential fixture")
	started := time.Now()
	var valid, rejected int
	for batch := range batches {
		req := Request{Network: domain, Minimum: "100", Accounts: accounts}
		for i := range 32 {
			to := wallets[32+(i+batch)%32].ID
			req.Transfers = append(req.Transfers, wallets[i].send(domain, to, strconv.Itoa(1+(i+batch)%999), "100", uint64(batch)))
		}
		oracle := serial(req)
		if oracle.Error != "" {
			t.Fatal(oracle.Error)
		}
		for _, lanes := range []int{1, 2, 4, 8} {
			result := runShards(req, lanes)
			if !bytes.Equal(enc(oracle), enc(result)) {
				t.Fatalf("batch %d lanes %d divergence: %s", batch, lanes, result.Error)
			}
			valid += len(req.Transfers)
		}
		// Distinct invalid inputs: wrong-domain signature, stale/early nonce,
		// underpriced fee, and overlap. Whole batch must reject without writes.
		for _, tx := range []Transfer{
			wallets[0].send(hash("incorrect domain"), req.Transfers[0].To, "1", "100", uint64(batch)),
			wallets[0].send(domain, req.Transfers[0].To, "1", "100", uint64(batch+1)),
			wallets[0].send(domain, req.Transfers[0].To, "1", "99", uint64(batch)),
			wallets[0].send(domain, req.Transfers[1].To, "1", "100", uint64(batch)),
		} {
			bad := req
			bad.Transfers = append([]Transfer(nil), req.Transfers...)
			bad.Transfers[0] = tx
			for _, run := range []func(Request) Output{serial,
				func(r Request) Output { return runShards(r, 1) },
				func(r Request) Output { return runShards(r, 2) },
				func(r Request) Output { return runShards(r, 4) },
				func(r Request) Output { return runShards(r, 8) },
			} {
				got := run(bad)
				if got.Error == "" || len(got.Writes) != 0 || got.Burn != "" {
					t.Fatal("invalid batch published partial changes")
				}
				rejected++
			}
		}
		accounts = oracle.Writes
	}
	var sum uint64
	for _, account := range accounts {
		v, ok := money(account.Balance)
		if !ok {
			t.Fatal("invalid result balance")
		}
		sum += v
	}
	if sum+32*batches*100 != 64*100000000 {
		t.Fatal("supply conservation")
	}
	t.Logf("unique signed transfers=%d lane transfer executions=%d invalid batch rejection checks=%d elapsed=%s", batches*32, valid, rejected, time.Since(started))
}

// TestPoESSensitivityP2 compares Rust probability/slash/value multiplication
// via the actual Go risk classifier against exact independent integer arithmetic.
func TestPoESSensitivityP2(t *testing.T) {
	for n := 4; n <= 32; n++ {
		for _, reserves := range []string{"equal", "concentrated", "weak", "zero"} {
			base := make([]uint64, n)
			for i := range base {
				switch reserves {
				case "equal":
					base[i] = 144000
				case "concentrated":
					base[i] = uint64(i) * 40000
				case "weak":
					base[i] = 10
				}
			}
			for _, p := range []PoPolicy{
				{Exposure: 300000, Slash: 10000, Enforcement: 10000, Value: 10000},
				{Exposure: 300000, Slash: 5000, Enforcement: 9000, Value: 10000},
				{Exposure: 300000, Slash: 5000, Enforcement: 5000, Value: 5000},
				{Exposure: 300000, Slash: 5000, Enforcement: 9000, Value: 0},
				{Exposure: 1000000, Slash: 5000, Enforcement: 0, Value: 10000},
			} {
				input := append([]uint64(nil), base...)
				got := poRisk(input, p)
				sort.Slice(input, func(i, j int) bool { return input[i] < input[j] })
				q := 2*n/3 + 1
				var loss uint64
				for _, v := range input[:2*q-n] {
					x := new(big.Int).SetUint64(v)
					for _, f := range []uint64{uint64(p.Slash), uint64(p.Enforcement), uint64(p.Value)} {
						x.Mul(x, new(big.Int).SetUint64(f))
					}
					x.Quo(x, big.NewInt(1000000000000))
					loss += x.Uint64()
				}
				if got.Quorum != q || got.Intersection != 2*q-n || got.Blocking != n-q+1 || got.MinLoss != loss || got.Target != 5*p.Exposure || got.BelowTarget != (loss < 5*p.Exposure) {
					t.Fatalf("n=%d reserves=%s policy=%+v got=%+v expected loss=%d", n, reserves, p, got, loss)
				}
				if n == 32 && reserves == "equal" {
					t.Logf("32 equal-reserve validators slash=%d enforcement=%d value=%d exposure=%d min_loss=%d target=%d below=%t", p.Slash, p.Enforcement, p.Value, p.Exposure, got.MinLoss, got.Target, got.BelowTarget)
				}
			}
		}
	}
}
