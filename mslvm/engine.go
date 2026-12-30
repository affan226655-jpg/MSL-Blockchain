// Package mslvm runs bounded, replayable Cancun bytecode on MSL sandbox state.
package mslvm

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
	"maps"
	"math/big"
)

type Address = common.Address
type Hash = common.Hash

const Gas = 3000000
const Price = 1000000000
const Scale = 10000000000

var bad = errors.New("MSLVM transaction rejected")
var Fees = common.HexToAddress("0x0802")

func ID(net string) uint64 {
	d := sha256.Sum256([]byte("MSLVM/sandbox/" + net))
	return binary.BigEndian.Uint64(d[:8])>>16 | 1<<48
}

type Account struct {
	Balance *big.Int
	Nonce   uint64
	Code    hexutil.Bytes
	Slots   map[Hash]Hash
}
type Receipt struct {
	Tx                                        Hash
	From                                      Address
	To, Contract, Sponsor                     *Address
	Height, Timestamp, Index, GasUsed, Status uint64
	Price                                     *big.Int
	Logs                                      []*types.Log
	Raw                                       hexutil.Bytes
}
type State struct {
	Tokens   map[Address]Token `json:",omitempty"`
	Plans    map[Hash]Plan     `json:",omitempty"`
	Accounts map[Address]Account
	Backing  uint64
	Receipts []Receipt
}
type Request struct {
	Plan       *Address `json:",omitempty"`
	Raw        hexutil.Bytes
	SponsorSig hexutil.Bytes `json:",omitempty"`
}
type Block struct {
	Native58     bool
	Floor        uint64
	Network      string
	Height, Time uint64
}

func (b Block) Hash() Hash {
	return crypto.Keccak256Hash([]byte(b.Network), binary.BigEndian.AppendUint64(nil, b.Height))
}
func (s State) Balance(a Address) *big.Int {
	if n := s.Accounts[a].Balance; n != nil {
		return new(big.Int).Set(n)
	}
	return new(big.Int)
}
func (s State) Credit(a Address, n uint64) (State, error) {
	if n == 0 || a == (Address{}) || a == Pay || n > 1e17 || s.Backing > 1e17-n {
		return s, bad
	}
	r := s.Accounts[a]
	if r.Slots == nil {
		r.Slots = map[Hash]Hash{}
	}
	r.Balance = new(big.Int).Add(s.Balance(a), new(big.Int).Mul(new(big.Int).SetUint64(n), big.NewInt(Scale)))
	s.Accounts = maps.Clone(s.Accounts)
	if s.Accounts == nil {
		s.Accounts = map[Address]Account{}
	}
	s.Accounts[a] = r
	s.Backing += n
	if !s.Valid() {
		return State{}, bad
	}
	return s, nil
}
func (s State) Valid() bool {
	total := new(big.Int)
	for _, a := range s.Accounts {
		if a.Balance == nil || a.Balance.Sign() < 0 || a.Balance.BitLen() > 256 {
			return false
		}
		total.Add(total, a.Balance)
	}
	b, e := json.Marshal(s)
	return e == nil && len(b) <= 1<<20 && total.Cmp(new(big.Int).Mul(new(big.Int).SetUint64(s.Backing), big.NewInt(Scale))) == 0
}
func (s State) database() (*state.StateDB, error) {
	db := state.NewDatabaseForTesting()
	d, e := state.New(types.EmptyRootHash, db)
	if e != nil {
		return nil, e
	}
	for id, a := range s.Accounts {
		d.SetBalance(id, uint256.MustFromBig(a.Balance), 0)
		d.SetNonce(id, a.Nonce, 0)
		if len(a.Code) > 0 {
			d.SetCode(id, a.Code, 0)
		}
		for k, v := range a.Slots {
			d.SetState(id, k, v)
		}
	}
	root, e := d.Commit(0, true, false)
	if e != nil {
		return nil, e
	}
	return state.New(root, db)
}
func (q Request) Decode(net string) (*types.Transaction, *core.Message, error) {
	t := new(types.Transaction)
	id := new(big.Int).SetUint64(ID(net))
	if (len(q.SponsorSig) != 0 && len(q.SponsorSig) != 65) || len(q.Raw) > 32000 || t.UnmarshalBinary(q.Raw) != nil || t.Type() > 2 || !t.Protected() || t.ChainId().Cmp(id) != 0 || t.Gas() > Gas {
		return nil, nil, bad
	}
	m, e := core.TransactionToMessage(t, types.LatestSignerForChainID(id), new(big.Int))
	if e != nil || m.GasPrice.Cmp(big.NewInt(Price)) < 0 {
		return nil, nil, bad
	}
	return t, m, nil
}
func SponsorDigest(t *types.Transaction) Hash {
	return crypto.Keccak256Hash([]byte("MSLVM/sponsor/v1"), t.Hash().Bytes())
}
func (s State) Execute(b Block, q Request) (State, Receipt, error) {
	t, m, e := q.Decode(b.Network)
	if e != nil {
		return s, Receipt{}, e
	}
	r := Receipt{Tx: t.Hash(), From: m.From, To: t.To(), Height: b.Height, Timestamp: b.Time, Price: m.GasPrice, Raw: q.Raw}
	if len(q.SponsorSig) > 0 {
		pub, e := crypto.SigToPub(SponsorDigest(t).Bytes(), q.SponsorSig)
		if e != nil || t.Gas() > 300000 || t.GasFeeCap().Cmp(big.NewInt(10*Price)) > 0 {
			return s, Receipt{}, bad
		}
		a := crypto.PubkeyToAddress(*pub)
		if a == m.From {
			return s, Receipt{}, bad
		}
		r.Sponsor = &a
	}
	for _, old := range s.Receipts {
		if old.Height == b.Height {
			r.Index++
		}
	}
	authorized, e := s.authorize(b, q, m, &r)
	if e != nil {
		return s, Receipt{}, e
	}
	next, res, e := authorized.run(b, m, &r)
	if e != nil {
		return s, Receipt{}, e
	}
	r.GasUsed = res.UsedGas
	if res.Failed() {
		next.Plans = s.Plans
	}
	next.chargePlan(q, r)
	if !res.Failed() {
		r.Status = 1
		if m.To == nil {
			a := crypto.CreateAddress(m.From, m.Nonce)
			r.Contract = &a
			if b.Native58 {
				next.register(r, t.Data())
			}
		}
	}
	next.Receipts = append(append([]Receipt{}, s.Receipts...), r)
	for len(next.Receipts) > 128 {
		next.Receipts = next.Receipts[1:]
	}
	if !next.Valid() {
		return s, Receipt{}, bad
	}
	return next, r, nil
}
func (s State) run(b Block, m *core.Message, r *Receipt) (State, *core.ExecutionResult, error) {
	d, e := s.database()
	if e != nil {
		return s, nil, e
	}
	keys := map[Address]map[Hash]bool{}
	touch := func(a Address) {
		if keys[a] == nil {
			keys[a] = map[Hash]bool{}
		}
	}
	for a, x := range s.Accounts {
		touch(a)
		for k := range x.Slots {
			keys[a][k] = true
		}
	}
	hooks := &tracing.Hooks{
		OnBalanceChange: func(a Address, _, _ *big.Int, _ tracing.BalanceChangeReason) { touch(a) },
		OnNonceChange:   func(a Address, _, _ uint64) { touch(a) },
		OnCodeChange:    func(a Address, _ Hash, _ []byte, _ Hash, _ []byte) { touch(a) },
		OnStorageChange: func(a Address, k, _, _ Hash) { touch(a); keys[a][k] = true },
	}
	db := state.NewHookedState(d, hooks)
	cfg := *params.AllDevChainProtocolChanges
	cfg.ChainID = new(big.Int).SetUint64(ID(b.Network))
	cfg.OsakaTime = nil
	cfg.PragueTime = nil
	num := new(big.Int).SetUint64(b.Height)
	ctx := vm.BlockContext{CanTransfer: core.CanTransfer, Transfer: core.Transfer, GetHash: func(h uint64) Hash { return (Block{Network: b.Network, Height: h}).Hash() }, Coinbase: Fees, BlockNumber: num, Time: b.Time, Difficulty: new(big.Int), Random: &Hash{}, GasLimit: Gas, BaseFee: new(big.Int), BlobBaseFee: big.NewInt(1)}
	pre := vm.ActivePrecompiledContracts(cfg.Rules(num, true, b.Time))
	pay := &payment{db: db, at: b.Height}
	pre[Pay] = pay
	hooks.OnEnter = pay.enter
	hooks.OnExit = pay.exit
	machine := vm.NewEVM(ctx, db, &cfg, vm.Config{Tracer: hooks})
	machine.SetPrecompiles(pre)
	d.SetTxContext(r.Tx, int(r.Index))
	var front *uint256.Int
	if r.Sponsor != nil {
		front = uint256.MustFromBig(new(big.Int).Mul(m.GasFeeCap, new(big.Int).SetUint64(m.GasLimit)))
		if db.GetBalance(*r.Sponsor).Cmp(front) < 0 {
			return s, nil, bad
		}
		core.Transfer(db, *r.Sponsor, m.From, front)
	}
	res, e := core.ApplyMessage(machine, m, new(core.GasPool).AddGas(Gas))
	if e != nil {
		return s, nil, e
	}
	if r.Sponsor != nil {
		actual := uint256.MustFromBig(new(big.Int).Mul(m.GasPrice, new(big.Int).SetUint64(res.UsedGas)))
		refund := new(uint256.Int).Sub(front, actual)
		if db.GetBalance(m.From).Cmp(refund) < 0 {
			return s, nil, bad
		}
		core.Transfer(db, m.From, *r.Sponsor, refund)
	}
	d.Finalise(true)
	out := s
	out.Accounts = map[Address]Account{}
	for a, slots := range keys {
		if !d.Exist(a) {
			continue
		}
		x := Account{Balance: d.GetBalance(a).ToBig(), Nonce: d.GetNonce(a), Code: d.GetCode(a), Slots: map[Hash]Hash{}}
		for k := range slots {
			if v := d.GetState(a, k); v != (Hash{}) {
				x.Slots[k] = v
			}
		}
		out.Accounts[a] = x
	}
	r.Logs = d.GetLogs(r.Tx, b.Height, b.Hash(), b.Time)
	if r.Logs == nil {
		r.Logs = []*types.Log{}
	}
	return out, res, d.Error()
}
func (s State) Call(b Block, from Address, to *Address, data []byte, value *big.Int, limit uint64) ([]byte, uint64, error) {
	if limit > Gas || value == nil || value.Sign() < 0 || value.BitLen() > 256 {
		return nil, 0, bad
	}
	msg := &core.Message{From: from, To: to, Data: data, Value: value, GasLimit: limit, Nonce: s.Accounts[from].Nonce, GasPrice: new(big.Int), GasFeeCap: new(big.Int), GasTipCap: new(big.Int), SkipNonceChecks: true}
	_, result, e := s.run(b, msg, &Receipt{})
	if e != nil {
		return nil, 0, e
	}
	return result.ReturnData, result.UsedGas, result.Err
}
