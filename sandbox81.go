package main

import (
	"encoding/json"
	"fmt"
	bolt "go.etcd.io/bbolt"
	"msl.local/executor/light6"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type order81 struct {
	ID, Network, Pin, Sender, Receiver, Amount, Status, Payment string
	INRPaise, AEDFils, FeePaise                                 uint64
	After, Expiry, Confirmed                                    int64
}

func verify81(network, pin, to string, port int) (light6.Proof, error) {
	var p light6.Proof
	if port < 1024 || port > 65535 || getLocal(fmt.Sprintf("http://127.0.0.1:%d/v6/proof?id=%s", port, to), &p) != nil {
		return p, denied
	}
	_, e := p.Verify(network, pin, to, 1, time.Now())
	return p, e
}
func quote81(net, pin, from, to, amount string, height, now int64) (order81, error) {
	n, ok := money(amount)
	if !ok || n < unit8 || n > 24*unit8 || n%10000 != 0 || from == to || height < 1 || !validReview7(net) || !validReview7(pin) {
		return order81{}, denied
	}
	for _, id := range []string{from, to} {
		if _, ok := public(id); !ok || !strings.HasPrefix(id, "p5") {
			return order81{}, denied
		}
	}
	// Fictional test units only. 100 INR per MSL, 25 INR per AED, 1% service charge.
	gross := n / 10000
	fee := (gross + 99) / 100
	return order81{ID: hash(random(32)), Network: net, Pin: pin, Sender: from, Receiver: to, Amount: amount, Status: "AWAITING_TEST_MSL", INRPaise: gross, FeePaise: fee, AEDFils: (gross - fee) / 25, After: height, Expiry: now + 600}, nil
}
func store81(db *bolt.DB, q order81) error {
	return db.Update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists([]byte("orders81"))
		if e != nil {
			return e
		}
		if b.Get([]byte(q.ID)) != nil {
			return denied
		}
		return b.Put([]byte(q.ID), enc(q))
	})
}
func orderRead81(tx *bolt.Tx, id string) (order81, error) {
	var q order81
	b := tx.Bucket([]byte("orders81"))
	if !validReview7(id) || b == nil || json.Unmarshal(b.Get([]byte(id)), &q) != nil || q.ID != id {
		return q, denied
	}
	return q, nil
}
func settle81(db *bolt.DB, id string, proofs [2]light6.Proof, now time.Time) (order81, error) {
	var result order81
	err := db.Update(func(tx *bolt.Tx) error {
		q, e := orderRead81(tx, id)
		if e != nil {
			return e
		}
		if q.Status != "AWAITING_TEST_MSL" {
			result = q
			return nil
		}
		if now.Unix() >= q.Expiry {
			q.Status = "EXPIRED"
		} else {
			for _, p := range proofs {
				if _, e := p.Verify(q.Network, q.Pin, q.Receiver, q.After+1, now); e != nil {
					return e
				}
			}
			x, y := proofs[0], proofs[1]
			if x.Meta.Height-y.Meta.Height > 2 || y.Meta.Height-x.Meta.Height > 2 || x.Meta.Height == y.Meta.Height && !equalBytes(x.Root(q.Receiver), y.Root(q.Receiver)) {
				return denied
			}
			b := tx.Bucket([]byte("orders81"))
			matches := map[string]light6.Payment{}
			for _, m := range x.Rows[q.Receiver].History {
				if m.Height > q.After && m.From == q.Sender && m.To == q.Receiver && m.Amount == q.Amount && validReview7(m.ID) {
					matches[m.ID] = m
				}
			}
			for _, m := range y.Rows[q.Receiver].History {
				if a, ok := matches[m.ID]; !ok || a != m {
					continue
				}
				key := []byte("paid/" + q.Network + "/" + m.ID)
				if b.Get(key) != nil {
					continue
				}
				if e := b.Put(key, []byte(q.ID)); e != nil {
					return e
				}
				q.Status = "SIMULATED_PAYOUT"
				q.Payment = m.ID
				q.Confirmed = m.Height
				break
			}
		}
		result = q
		return tx.Bucket([]byte("orders81")).Put([]byte(id), enc(q))
	})
	return result, err
}
func sandbox81(dir string) {
	args := os.Args
	if len(args) < 5 {
		panic("sandbox81 DIR quote NET PIN FROM TO UNITS PORT1 PORT2 | check ID PORT1 PORT2 | receipt ID")
	}
	must(os.MkdirAll(dir, 0700))
	db, e := bolt.Open(filepath.Join(dir, "sandbox81.db"), 0600, &bolt.Options{Timeout: 3 * time.Second})
	must(e)
	defer db.Close()
	var q order81
	if args[3] != "quote" {
		must(db.View(func(tx *bolt.Tx) error { var e error; q, e = orderRead81(tx, args[4]); return e }))
	}
	if args[3] == "receipt" {
		fmt.Println(string(enc(q)))
		return
	}
	switch args[3] {
	case "quote":
		if len(args) != 11 {
			panic("invalid quote arguments")
		}
		q, e = quote81(args[4], args[5], args[6], args[7], args[8], 1, time.Now().Unix())
		must(e)
	case "check":
		if len(args) != 7 {
			panic("check ID PORT1 PORT2")
		}
	default:
		panic("unknown sandbox command")
	}
	p1, e := strconv.Atoi(args[len(args)-2])
	must(e)
	p2, e := strconv.Atoi(args[len(args)-1])
	must(e)
	if p1 == p2 {
		panic("two distinct local ports required")
	}
	var proofs [2]light6.Proof
	if q.Status == "AWAITING_TEST_MSL" && time.Now().Unix() < q.Expiry {
		for i, p := range []int{p1, p2} {
			proofs[i], e = verify81(q.Network, q.Pin, q.Receiver, p)
			must(e)
		}
	}
	if args[3] == "quote" {
		a, b := proofs[0], proofs[1]
		if a.Meta.Height-b.Meta.Height > 2 || b.Meta.Height-a.Meta.Height > 2 || a.Meta.Height == b.Meta.Height && !equalBytes(a.Root(q.Receiver), b.Root(q.Receiver)) {
			panic("inconsistent nodes")
		}
		q.After = max(a.Meta.Height, b.Meta.Height) + 1
		must(store81(db, q))
	} else {
		q, e = settle81(db, q.ID, proofs, time.Now())
		must(e)
	}
	fmt.Println(string(enc(q)))
}
