package main

import (
	"fmt"
	"os"
	"strconv"
)

// Output public signing bytes only. A wallet keeps the P-256 private key.
func cli15(args []string) error {
	switch args[1] {
	case "pay-bytes15":
		if len(args) != 6 {
			return fmt.Errorf("pay-bytes15 ACTION.json P5_ADDRESS NONCE FEE")
		}
		var p Action15
		if read(args[2], &p) != nil || len(p.Votes) != 0 || paths16[p.Kind] == "" || !id15.MatchString(p.Terms.ID) || len(args[3]) != 45 || args[3][:2] != "p5" {
			return denied
		}
		nonce, e := strconv.ParseUint(args[4], 10, 64)
		if e != nil || nonce >= maxNonce {
			return denied
		}
		t := Transfer{From: args[3], To: p.Terms.Merchant, Value: fmt.Sprint(p.Terms.Amount), Fee: args[5], Nonce: &nonce}
		fmt.Println(string(enc(map[string]any{"item": Item5{Transfer: &t, Pay: &p}, "message": body(p.domain(network15), t), "network": network15})))
	case "pay-review15":
		if len(args) != 5 {
			return fmt.Errorf("pay-review15 SIGNED_ITEM.json EPOCH OPERATOR.key")
		}
		var m Item5
		var sk Secret5
		epoch, e := strconv.Atoi(args[3])
		if e != nil || epoch < 0 || read(args[2], &m) != nil || m.Pay == nil || m.Transfer == nil || m.Transfer.Nonce == nil || len(m.Transfer.From) != 45 || m.Certificate != nil {
			return denied
		}
		p := m.Pay
		if p.Kind != "verify" && p.Kind != "freeze" && p.Kind != "unfreeze" || !hybridOK(p.domain(network15), *m.Transfer) {
			return denied
		}
		if read(args[4], &sk) != nil || len(sk.Admin) != 64 || len(sk.Seed) != scheme("q1").SeedSize() {
			return denied
		}
		key := VotingKey{Ed: sk.Admin, Seed: sk.Seed}
		msg := enc([]any{"MSL15/review", network15, epoch, p.domain(network15), *m.Transfer})
		fmt.Println(string(enc(Ballot5{key.Ed[32:], key.sign(msg)})))
	case "pay-proof15":
		if len(args) != 9 {
			return fmt.Errorf("pay-proof15 PROOF.json MERCHANT ORDER PAYER AMOUNT RECEIPT MIN_HEIGHT")
		}
		h, e := strconv.ParseInt(args[8], 10, 64)
		var r Record111
		if e != nil || h < 1 || readProof211(args[2], &r) != nil || r.State.Pay == nil || r.State.Height < h || r.verify(network15, pin15) != nil {
			return denied
		}
		o := r.State.Pay.Orders[args[3]+"/"+args[4]]
		if o.Status != "settled" || o.Terms.Merchant != args[3] || o.Terms.ID != args[4] || o.Terms.Payer != args[5] || fmt.Sprint(o.Terms.Amount) != args[6] || o.Receipt != args[7] {
			return denied
		}
		fmt.Println(string(enc(o)))
	default:
		return denied
	}
	return nil
}
func runPay15() {
	if cli15(os.Args) != nil {
		fmt.Fprintln(os.Stderr, "payment input or proof rejected")
		os.Exit(1)
	}
}
