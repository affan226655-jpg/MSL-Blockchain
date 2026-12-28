package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"
)

func TestPhoneApproval(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	m := "MSL31-SEND|net|a|b|52|1|4|" + b64(random(32))
	h := sha256.Sum256([]byte(m))
	s, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	if !phoneOK(der, m, b64(s)) || phoneOK(der, m+"0", b64(s)) || phoneOK(random(65), m, b64(s)) {
		t.Fatal("phone signature")
	}
	w := newWallet("q1")
	w.Phone = der
	w.Recovery = hash("test")
	v, e := seal(w, "test-passphrase")
	if e != nil {
		t.Fatal(e)
	}
	w2, e := v.open(w.ID, "test-passphrase")
	if e != nil || !bytes.Equal(w2.Phone, der) || w2.Recovery != w.Recovery {
		t.Fatal("pair persistence")
	}
}
