package main

/*
#cgo LDFLAGS: -lcrypto -lstdc++ -lsnappy -lz -lbz2 -llz4 -lzstd -lxxhash -lm
#include <stdint.h>
#include <stddef.h>
typedef struct {uint64_t prefix,before,nonce,requested,amount,fee,debit,after,next;} Entry;
extern int32_t msl_prepare(uint32_t,uint32_t,uint64_t,Entry*,size_t);
extern int32_t msl_merkle(uint8_t*,uint8_t*);
*/
import "C"
import (
	"crypto/ed25519"
	"encoding/hex"
	"strconv"
	"sync"
)

type stagedLane struct {
	ids     []string
	ops     []C.Entry
	verify  []Transfer
	failure string
}

func (l *stagedLane) prepare(network string, i, lanes int, minimum uint64) {
	for _, t := range l.verify {
		if len(t.From) == 43 {
			pk, _ := public(t.From)
			sig, e := hex.DecodeString(t.Signature)
			if len(t.Ed)+len(t.PQ)+len(t.Proof) != 0 || e != nil || !ed25519.Verify(pk, body(network, t), sig) {
				l.failure = "bad signature"
				return
			}
		} else if !hybridOK(network, t) {
			l.failure = "bad hybrid signature"
			return
		}
	}
	if C.msl_prepare(C.uint32_t(i), C.uint32_t(lanes), C.uint64_t(minimum), &l.ops[0], C.size_t(len(l.ops))) != 0 {
		l.failure = "rejected shard transition"
	}
}
func staged(req Request, count int) Output {
	net, e := hex.DecodeString(req.Network)
	minimum, ok := money(req.Minimum)
	if e != nil || len(net) != 32 || !ok || len(req.Transfers) == 0 || len(req.Transfers) > 32 || len(req.Accounts) > 64 || count != 1 && count != 2 && count != 4 && count != 8 {
		return fail("invalid batch")
	}
	var work [8]stagedLane
	seen := map[string]bool{}
	var burn uint64
	for _, t := range req.Transfers {
		amount, vok := money(t.Value)
		fee, fok := money(t.Fee)
		if !vok || !fok || t.Nonce == nil {
			return fail("invalid transfer")
		}
		for side, id := range []string{t.From, t.To} {
			pk, valid := public(id)
			a := req.Accounts[id]
			balance, bok := money(a.Balance)
			if !valid || !bok || seen[id] || a.Nonce == nil {
				return fail("invalid or overlapping accounts")
			}
			seen[id] = true
			op := C.Entry{prefix: C.uint64_t(pk[0]), before: C.uint64_t(balance), nonce: C.uint64_t(*a.Nonce), requested: C.uint64_t(*t.Nonce), amount: C.uint64_t(amount), fee: C.uint64_t(fee)}
			l := &work[shard(pk[0], count)]
			if side == 0 {
				op.debit = 1
				l.verify = append(l.verify, t)
			}
			l.ids = append(l.ids, id)
			l.ops = append(l.ops, op)
		}
		burn += fee
	}
	var group sync.WaitGroup
	for i := range count {
		l := &work[i]
		if len(l.ops) > 0 {
			group.Add(1)
			go func() { defer group.Done(); l.prepare(req.Network, i, count, minimum) }()
		}
	}
	group.Wait()
	for i := range count {
		if work[i].failure != "" {
			return fail(work[i].failure)
		}
	}
	// Atomic publication barrier. No writes or burned fees escape on failure.
	writes := make(map[string]Account, len(seen))
	for i := range count {
		for j, op := range work[i].ops {
			nonce := uint64(op.next)
			writes[work[i].ids[j]] = Account{strconv.FormatUint(uint64(op.after), 10), &nonce}
		}
	}
	return Output{Writes: writes, Burn: strconv.FormatUint(burn, 10)}
}
func rehash(nodes *[512][32]byte, changed *[256]byte) int {
	return int(C.msl_merkle((*C.uint8_t)(&nodes[0][0]), (*C.uint8_t)(&changed[0])))
}
