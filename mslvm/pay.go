package mslvm

import (
	"encoding/binary"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
	"math/big"
)

var Pay = common.HexToAddress("0x0801")

type payment struct {
	db      vm.StateDB
	at      uint64
	caller  Address
	value   *big.Int
	allowed bool
	static  int
}

func (p *payment) enter(depth int, op byte, from, to Address, _ []byte, _ uint64, v *big.Int) {
	if op == byte(vm.STATICCALL) && p.static == 0 {
		p.static = depth + 1
	}
	p.allowed = op == byte(vm.CALL) && to == Pay && p.static == 0 && v != nil
	p.caller = from
	p.value = v
}
func (p *payment) exit(depth int, _ []byte, _ uint64, _ error, _ bool) {
	if p.static == depth+1 {
		p.static = 0
	}
	p.allowed = false
}
func (*payment) Name() string                 { return "MSL_PAY" }
func (*payment) RequiredGas(in []byte) uint64 { return 115000 + uint64(len(in))*20 }

// Wire format: operation, order hash, payee, expiry height (big endian).
// No external callbacks. All mutations share the EVM journal.
func (p *payment) Run(in []byte) ([]byte, error) {
	if !p.allowed || len(in) != 61 {
		return nil, vm.ErrExecutionReverted
	}
	op := in[0]
	id := common.BytesToHash(in[1:33])
	to := common.BytesToAddress(in[33:53])
	deadline := binary.BigEndian.Uint64(in[53:])
	if id == (Hash{}) || to == (Address{}) || to == Pay || to == p.caller {
		return nil, vm.ErrExecutionReverted
	}
	key := func(n byte) Hash { return crypto.Keccak256Hash([]byte{n}, p.caller[:], id[:]) }
	get := func(n byte) Hash { return p.db.GetState(Pay, key(n)) }
	set := func(n byte, v Hash) { p.db.SetState(Pay, key(n), v) }
	status := get(0)
	amount := p.value
	dest := to
	switch op {
	case 1, 2:
		if status != (Hash{}) || amount.Sign() <= 0 || op == 1 && deadline != 0 || op == 2 && deadline <= p.at {
			return nil, vm.ErrExecutionReverted
		}
		p.db.SetNonce(Pay, 1, 0)
		set(0, common.BytesToHash([]byte{op}))
		if op == 2 {
			set(2, common.BytesToHash(to[:]))
			set(3, common.BigToHash(amount))
			set(4, common.BytesToHash(in[53:]))
		}
	case 3, 4:
		if status != common.BytesToHash([]byte{2}) || amount.Sign() != 0 || get(2) != common.BytesToHash(to[:]) || get(4) != common.BytesToHash(in[53:]) || (op == 3) != (p.at < deadline) {
			return nil, vm.ErrExecutionReverted
		}
		amount = get(3).Big()
		set(0, common.BytesToHash([]byte{op}))
		if op == 4 {
			dest = p.caller
		}
	default:
		return nil, vm.ErrExecutionReverted
	}
	if op != 2 {
		n := uint256.MustFromBig(amount)
		if !core.CanTransfer(p.db, Pay, n) {
			return nil, vm.ErrExecutionReverted
		}
		core.Transfer(p.db, Pay, dest, n)
	}
	p.db.AddLog(&types.Log{Address: Pay, Topics: []Hash{crypto.Keccak256Hash([]byte("MSLPayment(bytes32,address,address,uint256,uint8)")), id, common.BytesToHash(p.caller[:]), common.BytesToHash(dest[:])}, Data: append(common.LeftPadBytes(amount.Bytes(), 32), common.LeftPadBytes([]byte{op}, 32)...)})
	return common.LeftPadBytes([]byte{1}, 32), nil
}

// Order reads only the authenticated VM storage for this immediate payer.
func (s State) Order(payer Address, id Hash) (uint64, Address, *big.Int, uint64) {
	get := func(n byte) Hash { return s.Accounts[Pay].Slots[crypto.Keccak256Hash([]byte{n}, payer[:], id[:])] }
	return get(0).Big().Uint64(), common.BytesToAddress(get(2).Bytes()), get(3).Big(), get(4).Big().Uint64()
}
