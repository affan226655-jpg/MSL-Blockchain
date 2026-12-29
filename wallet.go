package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/scrypt"
)

func enc(v any) []byte {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func hash(v any) string { h := sha256.Sum256(enc(v)); return hex.EncodeToString(h[:]) }
func random(n int) []byte {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return b
}
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func scheme(kind string) sign.Scheme {
	if kind == "q1" {
		return mldsa65.Scheme()
	}
	return mldsa87.Scheme()
}

type Wallet struct {
	Kind, ID     string
	Seed, PQSeed []byte
	Phone        []byte `json:",omitempty"`
	Recovery     string `json:",omitempty"`
}

func address(k string, ed, pq []byte) string {
	if k == "classic" {
		return b64(ed)
	}
	h := sha256.Sum256(enc([]any{"MSL2", k, ed, pq}))
	return k + b64(h[:])
}
func newWallet(k string) Wallet {
	w := Wallet{Kind: k, Seed: random(32)}
	var pq []byte
	if k != "classic" {
		s := scheme(k)
		w.PQSeed = random(s.SeedSize())
		pub, _ := s.DeriveKey(w.PQSeed)
		pq, _ = pub.MarshalBinary()
	}
	w.ID = address(k, ed25519.NewKeyFromSeed(w.Seed)[32:], pq)
	return w
}
func body(net string, t Transfer) []byte {
	if w := t.Window; w != nil {
		return enc([]any{"MSL39", w.Chain, net, t.From, t.To, t.Value, *t.Nonce, t.Fee, w.From, w.Until, w.MaxFee})
	}
	return enc([]any{net, t.From, t.To, t.Value, *t.Nonce, t.Fee})
}
func (w Wallet) send(net, to, value, fee string, nonce uint64) Transfer {
	t := Transfer{From: w.ID, To: to, Value: value, Fee: fee, Nonce: &nonce}
	key := ed25519.NewKeyFromSeed(w.Seed)
	msg := body(net, t)
	t.Signature = hex.EncodeToString(ed25519.Sign(key, msg))
	if w.Kind != "classic" {
		s := scheme(w.Kind)
		pub, priv := s.DeriveKey(w.PQSeed)
		t.Ed = key[32:]
		t.PQ, _ = pub.MarshalBinary()
		t.Proof = s.Sign(priv, msg, nil)
	}
	return t
}
func hybridOK(net string, t Transfer) bool {
	if len(t.From) == 45 && t.From[:2] == "p5" {
		return mobileOK(net, t)
	}
	k := t.From[:2]
	s := scheme(k)
	if len(t.Ed) != 32 || len(t.PQ) != s.PublicKeySize() || len(t.Proof) != s.SignatureSize() || address(k, t.Ed, t.PQ) != t.From {
		return false
	}
	sig, e := hex.DecodeString(t.Signature)
	if e != nil || !ed25519.Verify(t.Ed, body(net, t), sig) {
		return false
	}
	pub, e := s.UnmarshalBinaryPublicKey(t.PQ)
	return e == nil && s.Verify(pub, body(net, t), t.Proof, nil)
}

type Vault struct{ Salt, IV, Data []byte }

func (v Vault) cipher(password string) (cipher.AEAD, error) {
	if len(password) < 12 || len(v.Salt) != 16 || len(v.IV) != 12 {
		return nil, errors.New("invalid vault or passphrase")
	}
	b, e := scrypt.Key([]byte(password), v.Salt, 32768, 8, 1, 32)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(b)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}
func seal(w Wallet, password string) (Vault, error) {
	v := Vault{Salt: random(16), IV: random(12)}
	c, e := v.cipher(password)
	if e == nil {
		v.Data = c.Seal(nil, v.IV, enc(w), []byte(w.ID))
	}
	return v, e
}
func (v Vault) open(id, password string) (Wallet, error) {
	var w Wallet
	c, e := v.cipher(password)
	if e != nil {
		return w, e
	}
	data, e := c.Open(nil, v.IV, v.Data, []byte(id))
	if e != nil || json.Unmarshal(data, &w) != nil || w.ID != id {
		return w, errors.New("unlock failed")
	}
	return w, nil
}
