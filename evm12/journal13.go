package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm/runtime"
	"math/big"
	"os"
	"path/filepath"
	"syscall"
)

type receipt13 struct {
	Sequence            int
	Previous, To, Units string
	ExecutionGas        uint64
	ID                  string
}

func (s *simulator) transfer13(prior []receipt13, to, units string) (receipt13, error) {
	var r receipt13
	n, ok := new(big.Int).SetString(units, 10)
	if !ok || n.Sign() <= 0 || n.BitLen() > 256 || !common.IsHexAddress(to) || common.HexToAddress(to) == (common.Address{}) {
		return r, errors.New("expected DEMO recipient and positive base units")
	}
	target := common.HexToAddress(to)
	data := common.FromHex(fmt.Sprintf("0xa9059cbb%064x%064x", target.Big(), n))
	cfg := s.cfg
	cfg.State = s.cfg.State.Copy()
	value, left, e := runtime.Call(s.addr, data, &cfg)
	if e != nil || !bytes.Equal(value, common.LeftPadBytes([]byte{1}, 32)) {
		return r, errors.New("DEMO transfer reverted")
	}
	cfg.State.Finalise(true)
	r = receipt13{Sequence: len(prior) + 1, To: target.Hex(), Units: n.String(), ExecutionGas: cfg.GasLimit - left}
	if len(prior) > 0 {
		r.Previous = prior[len(prior)-1].ID
	}
	raw, _ := json.Marshal([]any{"MSL/DEMO13", sha256.Sum256(artifact), r})
	r.ID = fmt.Sprintf("%x", sha256.Sum256(raw))
	s.cfg = cfg
	return r, nil
}

// Read or extend a private simulation journal. Only the local CLI can append.
func (s *simulator) journal13(dir string, args ...string) ([]receipt13, error) {
	if len(args) != 0 && len(args) != 2 {
		return nil, errors.New("expected DEMO_ADDRESS BASE_UNITS")
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	f, e := os.Open(dir)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); e != nil {
		return nil, e
	}
	path := filepath.Join(dir, "demo.json")
	var history []receipt13
	if info, e := os.Lstat(path); e == nil {
		if !info.Mode().IsRegular() || info.Size() > 4<<20 {
			return nil, errors.New("invalid journal")
		}
		raw, e := os.ReadFile(path)
		if e != nil {
			return nil, e
		}
		if json.Unmarshal(raw, &history) != nil || len(history) == 0 || len(history) > 10000 {
			return nil, errors.New("invalid history")
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	for i, r := range history {
		got, e := s.transfer13(history[:i], r.To, r.Units)
		if e != nil || got != r {
			return nil, errors.New("receipt replay mismatch")
		}
	}
	if len(args) == 0 {
		return history, nil
	}
	if len(history) >= 10000 {
		return nil, errors.New("preview journal full")
	}
	r, e := s.transfer13(history, args[0], args[1])
	if e != nil {
		return nil, e
	}
	history = append(history, r)
	b, e := json.Marshal(history)
	if e != nil {
		return nil, e
	}
	tmp, e := os.CreateTemp(dir, ".demo-")
	if e != nil {
		return nil, e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(b)
	if e == nil {
		e = tmp.Sync()
	}
	cerr := tmp.Close()
	if e != nil {
		return nil, e
	}
	if cerr != nil {
		return nil, cerr
	}
	if e = os.Rename(tmp.Name(), path); e != nil {
		return nil, e
	}
	return history, f.Sync()
}
