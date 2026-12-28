package main

import (
	"os"
	"testing"
)

func TestDisposableToken(t *testing.T) {
	if os.Getenv("MSL_TEST_TOKEN") != "yes" {
		t.Skip("requires disposable PKCS11 token")
	}
	tok, e := openToken()
	if e != nil {
		t.Fatal(e)
	}
	defer tok.close()
	id := random(16)
	pub, e := tok.create(id)
	if e != nil {
		t.Fatal(e)
	}
	if tok.selectID(id) != nil || !tok.check(pub) {
		t.Fatal("PKCS11 Ed25519 failed")
	}
}
