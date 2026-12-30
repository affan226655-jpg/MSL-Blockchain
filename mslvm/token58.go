package mslvm

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"maps"
	"math/big"
	"regexp"
	"sort"
	"strings"
)

//go:embed templates/tokens.json
var built []byte

type template struct {
	Name          string
	ABI           json.RawMessage
	Code, Runtime hexutil.Bytes
	parsed        abi.ABI
}

var templates []template

func init() {
	if err := json.Unmarshal(built, &templates); err != nil {
		panic(err)
	}
	for i := range templates {
		x, e := abi.JSON(bytes.NewReader(templates[i].ABI))
		if e != nil {
			panic(e)
		}
		templates[i].parsed = x
	}
}

type Terms struct {
	Name, Symbol, Uri     string
	Logo                  Hash
	Decimals, Kind, Flags uint8
	FeeBps                uint16
	Initial, Cap          *big.Int
	Reviewer              Address
}
type Token struct {
	Name, Symbol, URI, Initial, Cap, Standard string
	Logo                                      Hash
	Decimals, Kind, Flags                     uint8
	FeeBps                                    uint16
	Reviewer, Owner                           Address
	Height                                    uint64
}

var names = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}$")
var symbols = regexp.MustCompile("^[A-Z0-9]{2,12}$")
var standards = []string{"", "MSL-20", "MSL-30", "MSL-40", "MSL-50", "MSL-721", "MSL-1155"}

func (t Terms) index() int {
	if t.Kind > 4 {
		return int(t.Kind) - 4
	}
	return 0
}
func (t Terms) Build() (hexutil.Bytes, *big.Int, error) {
	if t.Kind < 1 || t.Kind > 6 || !names.MatchString(t.Name) || strings.TrimSpace(t.Name) != t.Name || !symbols.MatchString(t.Symbol) || t.Symbol == "MSL" || strings.EqualFold(t.Name, "Mythical System Labs") || strings.EqualFold(t.Name, "MSL") || len(t.Uri) > 160 || t.Uri != "" && !(strings.HasPrefix(t.Uri, "https://") || strings.HasPrefix(t.Uri, "ipfs://")) || t.Decimals > 18 || t.Initial == nil || t.Cap == nil || t.Initial.Sign() <= 0 || t.Cap.BitLen() > 128 || t.Initial.Cmp(t.Cap) > 0 || t.Flags > 15 || t.Flags&1 == 0 && t.Initial.Cmp(t.Cap) != 0 || t.FeeBps > 500 || t.Kind >= 5 && (t.Decimals != 0 || t.FeeBps != 0) || t.Kind == 5 && t.Initial.Cmp(big.NewInt(1)) != 0 {
		return nil, nil, bad
	}
	item := templates[t.index()]
	args, e := item.parsed.Constructor.Inputs.Pack(t)
	if e != nil {
		return nil, nil, e
	}
	fee := big.NewInt(1e18)
	if t.Kind != 5 {
		fee.Mul(fee, big.NewInt(10))
	}
	return append(bytes.Clone(item.Code), args...), fee, nil
}

// Require the exact creator bytes, canonical arguments and deployed runtime.
// Never trust ticker strings or an event claiming to be a factory registration.
func (s *State) register(r Receipt, init []byte) {
	for _, item := range templates {
		if !bytes.HasPrefix(init, item.Code) || !bytes.Equal(s.Accounts[*r.Contract].Code, item.Runtime) {
			continue
		}
		args, e := item.parsed.Constructor.Inputs.Unpack(init[len(item.Code):])
		if e != nil || len(args) != 1 {
			return
		}
		t := *abi.ConvertType(args[0], new(Terms)).(*Terms)
		encoded, _, e := t.Build()
		if e != nil || !bytes.Equal(encoded, init) {
			return
		}
		s.Tokens = maps.Clone(s.Tokens)
		if s.Tokens == nil {
			s.Tokens = map[Address]Token{}
		}
		s.Tokens[*r.Contract] = Token{t.Name, t.Symbol, t.Uri, t.Initial.String(), t.Cap.String(), standards[t.Kind], t.Logo, t.Decimals, t.Kind, t.Flags, t.FeeBps, t.Reviewer, r.From, r.Height}
		return
	}
}
func (s State) Warnings(t Token, id Address) []string {
	w := []string{}
	for k, x := range s.Tokens {
		if k != id && (strings.EqualFold(x.Name, t.Name) || x.Symbol == t.Symbol) {
			w = append(w, "Duplicate name or symbol. Compare contract addresses.")
			break
		}
	}
	if t.Flags&1 != 0 {
		w = append(w, "Issuer can mint up to the lifetime cap.")
	}
	if t.Flags&4 != 0 {
		w = append(w, "Issuer can freeze accounts.")
	}
	if t.Flags&8 != 0 {
		w = append(w, "Issuer can pause transfers.")
	}
	if t.FeeBps != 0 {
		w = append(w, fmt.Sprintf("Issuer transfer charge of %d basis points in the token, separate from MSL gas.", t.FeeBps))
	}
	if t.Kind == 4 {
		w = append(w, "Issuer token only. No verified reserves, price peg or redemption.")
	}
	return append(w, "Liquidity unverified. No trusted pool configured.")
}

type Listing struct {
	Token
	Address  Address
	Warnings []string
}

func (s State) List() []Listing {
	rows := []Listing{}
	for id, x := range s.Tokens {
		rows = append(rows, Listing{x, id, s.Warnings(x, id)})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Address.Hex() < rows[j].Address.Hex() })
	return rows
}
func (s State) Scan(a Address) map[string]any {
	c := s.Accounts[a].Code
	x, known := s.Tokens[a]
	w := []string{"Unknown contract. Mint, freeze, transfer and liquidity controls unverified."}
	if known {
		w = s.Warnings(x, a)
	}
	return map[string]any{"registered": known, "hasCode": len(c) > 0, "runtimeHash": crypto.Keccak256Hash(c), "terms": x, "warnings": w, "gasCurrency": "MSL"}
}

// Encode typed token calls from the same pinned ABI as the compiler artifacts.
func (s State) Action(contract Address, op string, from, to Address, id, amount *big.Int) (hexutil.Bytes, error) {
	t, ok := s.Tokens[contract]
	if !ok || id == nil || amount == nil || id.Sign() < 0 || amount.Sign() < 0 || amount.BitLen() > 256 || id.BitLen() > 256 {
		return nil, bad
	}
	api := templates[(Terms{Kind: t.Kind}).index()].parsed
	switch op {
	case "balance":
		if t.Kind == 6 {
			return api.Pack("balanceOf", from, id)
		}
		return api.Pack("balanceOf", from)
	case "send":
		if to == (Address{}) {
			return nil, bad
		}
		if t.Kind == 6 {
			return api.Pack("safeTransferFrom", from, to, id, amount, []byte{})
		}
		if t.Kind == 5 {
			return api.Pack("safeTransferFrom", from, to, id)
		}
		return api.Pack("transfer", to, amount)
	case "burn":
		if t.Kind == 6 {
			return api.Pack("burn", id, amount)
		}
		if t.Kind == 5 {
			return api.Pack("burn", id)
		}
		return api.Pack("burn", amount)
	case "mint", "freeze", "unfreeze", "pause", "resume":
		n := map[string]uint8{"mint": 1, "freeze": 2, "unfreeze": 2, "pause": 3, "resume": 3}[op]
		if n != 1 {
			id = big.NewInt(0)
			amount = big.NewInt(0)
			if op == "pause" || op == "freeze" {
				amount.SetInt64(1)
			}
			if n == 3 {
				to = Address{}
			}
		}
		return api.Pack("decide", n, to, id, amount)
	}
	return nil, bad
}

func (s State) Approval(b Block, contract Address, decision []byte) (hexutil.Bytes, error) {
	t, ok := s.Tokens[contract]
	if !ok || len(decision) != 132 {
		return nil, bad
	}
	api := templates[(Terms{Kind: t.Kind}).index()].parsed
	if !bytes.Equal(decision[:4], api.Methods["decide"].ID) || t.Reviewer == (Address{}) {
		return nil, bad
	}
	seq, _, err := s.Call(b, t.Reviewer, &contract, api.Methods["sequence"].ID, new(big.Int), Gas)
	if err != nil || len(seq) != 32 {
		return nil, bad
	}
	pad := func(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }
	key := crypto.Keccak256Hash(pad(new(big.Int).SetUint64(ID(b.Network))), pad(new(big.Int).SetBytes(contract[:])), seq, decision[4:])
	return api.Pack("permit", key)
}
