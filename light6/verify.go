package light6

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	ed "github.com/cometbft/cometbft/crypto/ed25519"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"reflect"
	"time"
)

type Payment struct {
	Height                    int64
	ID, From, To, Amount, Fee string
}
type Limit struct {
	Day, Unlock       int64
	Used              uint64
	Pending, Guardian string
}
type Row struct {
	Person  json.RawMessage `json:",omitempty"`
	Limit   Limit
	Balance string
	Nonce   uint64
	History []Payment
}
type Meta struct {
	Adaptive bool `json:",omitempty"`
	Day      int64
	Network  string
	Height   int64
	Fee      string
	Epoch    int
	State    string
}
type Proof struct {
	Meta   Meta
	Rows   map[string]Row
	Branch [8][32]byte
	Signed json.RawMessage
	Keys   [][]byte
}
type Tree struct {
	Buckets [256]map[string]Row
	Nodes   [512][32]byte
}

func Index(id string) int { return int(sha256.Sum256([]byte(id))[0]) }
func Hash(v any) [32]byte {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return sha256.Sum256(b)
}
func Pair(l, r [32]byte) [32]byte {
	var b [65]byte
	b[0] = 1
	copy(b[1:33], l[:])
	copy(b[33:], r[:])
	return sha256.Sum256(b[:])
}
func Leaf(i int, m map[string]Row) [32]byte { return Hash([]any{"MSL6/leaf", i, m}) }
func Root(m Meta, r [32]byte) []byte        { v := Hash([]any{"MSL6/root", m, r}); return v[:] }
func (t *Tree) Build() {
	for i, b := range t.Buckets {
		t.Nodes[256+i] = Leaf(i, b)
	}
	for i := 255; i > 0; i-- {
		t.Nodes[i] = Pair(t.Nodes[2*i], t.Nodes[2*i+1])
	}
}

// BuildFrom reuses only account-bucket hashes whose *complete* current rows
// equal a previously built tree. It keeps the original MSL6 leaf/branch bytes,
// including nil-versus-empty maps, and never mutates the prior tree.
// The caller owns both trees; previous must have been fully built and remain
// immutable. A nil previous is a cold build. Return the number of leaf hashes.
func (t *Tree) BuildFrom(previous *Tree) int {
	if previous == nil || previous == t {
		t.Build()
		return len(t.Buckets)
	}
	t.Nodes = previous.Nodes
	var dirty [512]bool
	changed := 0
	for i, b := range t.Buckets {
		if !reflect.DeepEqual(b, previous.Buckets[i]) {
			j := 256 + i
			t.Nodes[j] = Leaf(i, b)
			dirty[j] = true
			changed++
		}
	}
	for i := 255; i > 0; i-- {
		if dirty[2*i] || dirty[2*i+1] {
			t.Nodes[i] = Pair(t.Nodes[2*i], t.Nodes[2*i+1])
			dirty[i] = true
		}
	}
	return changed
}
func (t *Tree) Path(id string) Proof {
	i := Index(id)
	p := Proof{Rows: t.Buckets[i]}
	i += 256
	for j := range 8 {
		p.Branch[j] = t.Nodes[i^1]
		i /= 2
	}
	return p
}
func (p Proof) Root(id string) []byte {
	i := Index(id)
	v := Leaf(i, p.Rows)
	for _, s := range p.Branch {
		if i%2 == 0 {
			v = Pair(v, s)
		} else {
			v = Pair(s, v)
		}
		i /= 2
	}
	return Root(p.Meta, v)
}
func Set(keys [][]byte) *cm.ValidatorSet {
	if len(keys) < 4 || len(keys) > 32 {
		return nil
	}
	vals := make([]*cm.Validator, 0, len(keys))
	seen := map[string]bool{}
	for _, k := range keys {
		if len(k) != 32 || seen[string(k)] {
			return nil
		}
		seen[string(k)] = true
		vals = append(vals, cm.NewValidator(ed.PubKey(k), 1))
	}
	return cm.NewValidatorSet(vals)
}
func (p Proof) Verify(net, pin, id string, minHeight int64, now time.Time) (out []byte, err error) {
	bad := errors.New("proof rejected")
	defer func() {
		if recover() != nil {
			out = nil
			err = bad
		}
	}()
	if len(net) != 64 || net != p.Meta.Network || len(pin) != 64 || len(id) != 45 || p.Meta.Height < 1 || p.Meta.Height < minHeight {
		return nil, bad
	}
	vs := Set(p.Keys)
	var signed cm.SignedHeader
	if vs == nil || hex.EncodeToString(vs.Hash()) != pin || cjson.Unmarshal(p.Signed, &signed) != nil {
		return nil, bad
	}
	chain := "msl6-" + net[:32]
	if signed.ValidateBasic(chain) != nil || signed.Height != p.Meta.Height+1 || !bytes.Equal(signed.ValidatorsHash, vs.Hash()) || !bytes.Equal(signed.AppHash, p.Root(id)) || signed.Time.After(now.Add(15*time.Second)) || signed.Time.Before(now.Add(-90*time.Second)) {
		return nil, bad
	}
	if vs.VerifyCommitLightAllSignatures(chain, signed.Commit.BlockID, signed.Height, signed.Commit) != nil {
		return nil, bad
	}
	a, ok := p.Rows[id]
	if !ok {
		a.Balance = "0"
	}
	if a.History == nil {
		a.History = []Payment{}
	}
	return json.Marshal(map[string]any{"adaptive": p.Meta.Adaptive, "person": a.Person, "limit": a.Limit, "day": p.Meta.Day, "balance": a.Balance, "nonce": a.Nonce, "fee": p.Meta.Fee, "history": a.History, "net": net, "height": p.Meta.Height, "validators": len(p.Keys), "epoch": p.Meta.Epoch, "root": hex.EncodeToString(signed.AppHash)})
}
