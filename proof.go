package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// Receipt binds one transfer to a quorum-signed header using the pinned genesis.
type Receipt struct {
	History  []Change
	Round    int
	Prepared map[int][]byte
	Header   Header
	Votes    map[int][]byte
	Tx       Transfer
	Index    int
	Siblings []string
}

func receipt(b Block, index int) (Receipt, error) {
	if index < 0 || index >= len(b.Txs) {
		return Receipt{}, errors.New("invalid index")
	}
	p := Receipt{nil, b.Round, b.Prepared, b.Header, b.Votes, b.Txs[index], index, nil}
	var level []string
	for _, t := range b.Txs {
		level = append(level, hash(t))
	}
	for len(level) > 1 {
		if len(level)%2 != 0 {
			level = append(level, level[len(level)-1])
		}
		p.Siblings = append(p.Siblings, level[index^1])
		var next []string
		for i := 0; i < len(level); i += 2 {
			next = append(next, hash([]string{"pair", level[i], level[i+1]}))
		}
		level = next
		index /= 2
	}
	return p, nil
}
func (p Receipt) check(g Genesis) error {
	bad := errors.New("invalid receipt")
	h := p.Header
	active, _, err := roster(g, p.History, h.Height)
	if err != nil {
		return err
	}
	if hash(g) != h.Network || !cert(active, h, p.Round, p.Prepared, "prepare") || !cert(active, h, p.Round, p.Votes, "commit") || p.Index < 0 || len(p.Siblings) > 5 {
		return bad
	}
	v := hash(p.Tx)
	i := p.Index
	for _, s := range p.Siblings {
		if i%2 == 0 {
			v = hash([]string{"pair", v, s})
		} else {
			if s == v {
				return bad
			}
			v = hash([]string{"pair", s, v})
		}
		i /= 2
	}
	if i != 0 || v != h.Transactions {
		return bad
	}
	return nil
}
func proofCLI(dir string) {
	var g Genesis
	must(read(filepath.Join(dir, "network.json"), &g))
	var p Receipt
	if os.Args[1] == "receipt" {
		if len(os.Args) != 6 {
			panic("receipt DIR NODE HEIGHT TX_INDEX")
		}
		id, e := strconv.Atoi(os.Args[3])
		must(e)
		height, e := strconv.Atoi(os.Args[4])
		must(e)
		index, e := strconv.Atoi(os.Args[5])
		must(e)
		var b Block
		must(read(path(filepath.Join(dir, name(id)), height), &b))
		p, e = receipt(b, index)
		must(e)
		n := Node{dir: filepath.Join(dir, name(id)), G: g, id: id}
		must(n.recover())
		p.History = n.historyAt(height)
		must(p.check(g))
		fmt.Println(string(enc(p)))
		return
	}
	if len(os.Args) != 4 {
		panic("check DIR RECEIPT_FILE")
	}
	must(read(os.Args[3], &p))
	must(p.check(g))
	fmt.Println("verified inclusion", p.Header.Height, hash(p.Tx))
}
