// Package paymentarchive verifies positive plain-native payment proof evidence.
// Both gateway runtime and offline rotation use the same canonical verifier.
package paymentarchive

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	ab "github.com/cometbft/cometbft/abci/types"
	merkle "github.com/cometbft/cometbft/crypto/merkle"
	cm "github.com/cometbft/cometbft/types"
	"io"
	"math/big"
	"msl.local/executor/internal/pinrotation"
	"msl.local/executor/light6"
	"regexp"
	"strconv"
	"time"
)

const mainNetwork = "891403c3ba9438ab0b930019b60e2cc6fe152c1a2bba8d6839348611801d2ad5"
const numericID = 91938236
const receiptArchiveMaxTx = 8192
const MaxProof = 128 << 10

var digest = regexp.MustCompile("^[a-f0-9]{64}$")
var unavailable = errors.New("verified archived receipt unavailable")

func sumBytes(b []byte) []byte { v := sha256.Sum256(b); return v[:] }
func hash(b []byte) string     { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func enc(v any) []byte {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func address(v string) bool {
	if len(v) != 45 || v[:2] != "p5" {
		return false
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(v[2:])
	return e == nil && len(b) == 32
}
func amount(v string) (uint64, bool) {
	if len(v) < 1 || len(v) > 18 {
		return 0, false
	}
	n, e := strconv.ParseUint(v, 10, 64)
	return n, e == nil && strconv.FormatUint(n, 10) == v
}
func publicFor(wallet string, key []byte) (*ecdsa.PublicKey, bool) {
	if !address(wallet) || len(key) != 65 || key[0] != 4 {
		return nil, false
	}
	p, e := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key)
	h := sha256.Sum256(key)
	return p, e == nil && wallet == "p5"+base64.RawURLEncoding.EncodeToString(h[:])
}
func verifySig(wallet string, key []byte, sig string, message []byte) bool {
	p, ok := publicFor(wallet, key)
	raw, e := hex.DecodeString(sig)
	if !ok || e != nil || len(raw) != 64 {
		return false
	}
	h := sha256.Sum256(message)
	return ecdsa.Verify(p, h[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:]))
}

type window struct {
	Chain       uint64
	From, Until int64
	MaxFee      string
}
type Transfer struct {
	Ed, PQ, Proof []byte  `json:",omitempty"`
	From          string  `json:"from"`
	To            string  `json:"to"`
	Value         string  `json:"value"`
	Fee           string  `json:"fee"`
	Nonce         *uint64 `json:"nonce"`
	Signature     string  `json:"signature"`
	Window        *window `json:"window,omitempty"`
}
type packet struct{ Transfer Transfer }

func (t Transfer) message(network string) []byte {
	if t.Window != nil {
		w := t.Window
		return enc([]any{"MSL39", w.Chain, network, t.From, t.To, t.Value, *t.Nonce, t.Fee, w.From, w.Until, w.MaxFee})
	}
	return enc([]any{network, t.From, t.To, t.Value, *t.Nonce, t.Fee})
}

func Signed(h cm.SignedHeader, keys [][]byte, network, pin string, height int64) error {
	if !digest.MatchString(network) || network == mainNetwork || !digest.MatchString(pin) || height < 1 || h.Header == nil || h.Commit == nil {
		return unavailable
	}
	vs := light6.Set(keys)
	if vs == nil || hex.EncodeToString(vs.Hash()) != pin {
		return unavailable
	}
	chainID := "msl6-" + network[:32]
	if h.Height != height || h.Time.After(time.Now().Add(15*time.Second)) || h.ValidateBasic(chainID) != nil || !bytes.Equal(h.ValidatorsHash, vs.Hash()) || vs.VerifyCommitLightAllSignatures(chainID, h.Commit.BlockID, height, h.Commit) != nil {
		return unavailable
	}
	return nil
}

type Proof struct {
	Header, Next   cm.SignedHeader
	Keys, NextKeys [][]byte
	Tx             cm.TxProof
	Result         []byte
	ResultProof    merkle.Proof
}

func TransferAt(raw []byte, network string, h int64) (Transfer, bool) {
	var t Transfer
	if len(raw) == 0 || len(raw) > 256000 {
		return t, false
	}
	if bytes.HasPrefix(raw, []byte{0x89, 'M', 'S', 39}) {
		if len(raw) < 213 || (len(raw) != 213 && (len(raw) < 221 || (len(raw)-221)%65 != 0 || (len(raw)-221)/65 > 32)) {
			return t, false
		}
		n := binary.BigEndian.Uint64(raw[189:])
		k := raw[4:69]
		f := sumBytes(k)
		t = Transfer{Ed: k, From: "p5" + base64.RawURLEncoding.EncodeToString(f), To: "p5" + base64.RawURLEncoding.EncodeToString(raw[69:101]), Signature: hex.EncodeToString(raw[101:165]), Value: strconv.FormatUint(binary.BigEndian.Uint64(raw[165:]), 10), Fee: strconv.FormatUint(binary.BigEndian.Uint64(raw[173:]), 10), Nonce: &n, Window: &window{Chain: numericID, From: int64(binary.BigEndian.Uint64(raw[197:])), Until: int64(binary.BigEndian.Uint64(raw[205:])), MaxFee: strconv.FormatUint(binary.BigEndian.Uint64(raw[181:]), 10)}}
	} else {
		var item struct {
			VM, PoES, P2P, Pay, Certificate, Budget, Pulse, Change json.RawMessage
			Transfer                                               *Transfer
			Release, Enroll, Bind, CoSig                           string
			CoKey                                                  []byte
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&item) != nil || d.Decode(new(any)) != io.EOF || item.Transfer == nil || item.Release+item.Enroll+item.Bind+item.CoSig != "" || len(item.CoKey) > 0 {
			return t, false
		}
		for _, x := range []json.RawMessage{item.VM, item.PoES, item.P2P, item.Pay, item.Budget, item.Pulse, item.Change} {
			if len(x) > 0 && string(x) != "null" {
				return t, false
			}
		}
		t = *item.Transfer
	}
	v, vok := amount(t.Value)
	fee, fok := amount(t.Fee)
	if !vok || v == 0 || v >= 2500000000 || !fok || fee < 100 || fee > 1000000 || t.Nonce == nil || t.From == t.To || !address(t.To) || len(t.PQ) > 0 || len(t.Proof) > 0 {
		return t, false
	}
	if t.Window != nil {
		w := t.Window
		cap, ok := amount(w.MaxFee)
		if !ok || cap < fee || cap > 1000000 || w.Chain != numericID || w.From < 1 || h < w.From || h > w.Until || w.Until-w.From >= 100 {
			return t, false
		}
	}
	if !verifySig(t.From, t.Ed, t.Signature, t.message(network)) {
		return t, false
	}
	return t, true
}

type ResolvePin func(int64, string) (string, bool)

func SamePin(pin string) ResolvePin {
	return func(int64, string) (string, bool) { return pin, true }
}
func LineagePin(l *pinrotation.Lineage, pin string) ResolvePin {
	if l == nil {
		return SamePin(pin)
	}
	return l.PinFor
}
func TrustedPair(h, n cm.SignedHeader, keys, nextKeys [][]byte, network string, resolve ResolvePin) bool {
	if h.Header == nil || n.Header == nil || h.Commit == nil || n.Commit == nil {
		return false
	}
	p, ok := resolve(h.Height, hex.EncodeToString(h.Hash()))
	q, ok2 := resolve(n.Height, hex.EncodeToString(n.Hash()))
	return ok && ok2 && Signed(h, keys, network, p, h.Height) == nil && Signed(n, nextKeys, network, q, h.Height+1) == nil && n.LastBlockID.Equals(h.Commit.BlockID) && bytes.Equal(n.LastCommitHash, h.Commit.Hash()) && bytes.Equal(h.NextValidatorsHash, n.ValidatorsHash) && n.Time.After(h.Time)
}
func (p Proof) Verify(network, pin string, maxHeight int64) (light6.Payment, error) {
	return p.VerifyUsing(network, SamePin(pin), maxHeight)
}
func (p Proof) VerifyUsing(network string, resolve ResolvePin, maxHeight int64) (out light6.Payment, err error) {
	defer func() {
		if recover() != nil {
			out = light6.Payment{}
			err = unavailable
		}
	}()
	if p.Header.Header == nil || p.Next.Header == nil {
		return out, unavailable
	}
	h := p.Header.Height
	if h < 1 || h > maxHeight || !TrustedPair(p.Header, p.Next, p.Keys, p.NextKeys, network, resolve) {
		return out, unavailable
	}
	if p.Tx.Proof.Total <= 0 || p.Tx.Proof.Total > receiptArchiveMaxTx || p.Tx.Proof.Index < 0 || p.Tx.Proof.Index >= p.Tx.Proof.Total || p.Tx.Proof.Total != p.ResultProof.Total || p.Tx.Proof.Index != p.ResultProof.Index || len(p.Result) > 65536 {
		return out, unavailable
	}
	if p.Tx.Validate(p.Header.DataHash) != nil || p.ResultProof.Verify(p.Next.LastResultsHash, p.Result) != nil {
		return out, unavailable
	}
	var r ab.ExecTxResult
	if r.Unmarshal(p.Result) != nil || r.Code != 0 {
		return out, unavailable
	}
	rb, e := cm.NewResults([]*ab.ExecTxResult{&r})[0].Marshal()
	if e != nil || !bytes.Equal(rb, p.Result) {
		return out, unavailable
	}
	t, ok := TransferAt(p.Tx.Data, network, h)
	if !ok {
		return out, unavailable
	}
	return light6.Payment{ID: hash(enc(t)), From: t.From, To: t.To, Amount: t.Value, Fee: t.Fee, Height: h}, nil
}

// Seal is an integrity record for bytes reverified during offline rotation.
// It is protected by the operator/database trust boundary, not a new quorum
// signature. No unsealed newly fetched proof can use this fallback.
type Seal struct {
	Digest, Pin string
	MaxHeader   int64
	Generation  int
}

func StoredPin(l *pinrotation.Lineage, pin string, raw []byte, seal *Seal) (ResolvePin, error) {
	base := LineagePin(l, pin)
	if seal == nil {
		return base, nil
	}
	low, ok := l.SealRange(seal.Generation, seal.Pin, seal.MaxHeader)
	if !ok || seal.Digest != hash(raw) {
		return nil, unavailable
	}
	return func(height int64, hash string) (string, bool) {
		if a, ok := l.Headers[height]; ok {
			return a.Pin, a.Hash == hash
		}
		if p, ok := base(height, hash); ok {
			return p, true
		}
		if height >= low && height <= seal.MaxHeader {
			return seal.Pin, true
		}
		return "", false
	}, nil
}
