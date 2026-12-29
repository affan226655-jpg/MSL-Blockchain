package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"math/big"
	"msl.local/executor/light6"
)

// A private local draw for shadow measurements. Never decides finality.
func draw38(n, size int) ([]int, error) {
	if n < 4 || n > 32 || size < 3 || size >= n {
		return nil, denied
	}
	pool := make([]int, n)
	for i := range pool {
		pool[i] = i
	}
	for i := range size {
		k, e := rand.Int(rand.Reader, big.NewInt(int64(n-i)))
		if e != nil {
			return nil, e
		}
		j := i + int(k.Int64())
		pool[i], pool[j] = pool[j], pool[i]
	}
	return pool[:size], nil
}

type Shadow38 struct {
	Height                   int64
	Seats, Required          int
	ShadowOnly, SampleQuorum bool
}

func shadow38(r Record111, net, pin string) (Shadow38, error) {
	var out Shadow38
	if r.verify(net, pin) != nil {
		return out, denied
	}
	var h cm.SignedHeader
	if cjson.Unmarshal(r.Header, &h) != nil {
		return out, denied
	}
	var keys [][]byte
	for _, m := range r.State.Members {
		keys = append(keys, m.Validator)
	}
	vals := light6.Set(keys)
	if len(h.Commit.Signatures) != len(keys) {
		return out, denied
	}
	sample, e := draw38(len(keys), quor(len(keys)))
	if e != nil {
		return out, e
	}
	yes := 0
	for _, i := range sample {
		sig := h.Commit.Signatures[i]
		if sig.BlockIDFlag != cm.BlockIDFlagCommit {
			continue
		}
		v := vals.Validators[i]
		if !bytes.Equal(v.Address, sig.ValidatorAddress) || !v.PubKey.VerifySignature(h.Commit.VoteSignBytes(h.ChainID, int32(i)), sig.Signature) {
			return out, denied
		}
		yes++
	}
	return Shadow38{h.Height, len(sample), quor(len(sample)), true, yes >= quor(len(sample))}, nil
}
func shadowCLI38(args []string) {
	if len(args) != 5 {
		panic("shadow38 RECORD NETWORK PIN")
	}
	var r Record111
	must(read(args[2], &r))
	out, e := shadow38(r, args[3], args[4])
	must(e)
	fmt.Println(string(enc(out)))
}
