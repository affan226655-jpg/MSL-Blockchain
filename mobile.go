package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
)

func mobileOK(net string, t Transfer) bool {
	h := sha256.Sum256(t.Ed)
	if len(t.Ed) != 65 || "p5"+b64(h[:]) != t.From || len(t.PQ)+len(t.Proof) != 0 || t.Nonce == nil {
		return false
	}
	return deviceSig(t.From, t.Ed, t.Signature, body(net, t))
}
func deviceSig(id string, key []byte, signature string, msg []byte) bool {
	h := sha256.Sum256(key)
	if "p5"+b64(h[:]) != id {
		return false
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), key)
	sig, e := hex.DecodeString(signature)
	if x == nil || e != nil || len(sig) != 64 {
		return false
	}
	digest := sha256.Sum256(msg)
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}
