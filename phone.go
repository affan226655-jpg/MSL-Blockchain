package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func phoneOK(der []byte, msg, sig string) bool {
	key, e := x509.ParsePKIXPublicKey(der)
	pub, ok := key.(*ecdsa.PublicKey)
	if e != nil || !ok || pub.Curve != elliptic.P256() {
		return false
	}
	raw, e := base64.RawURLEncoding.DecodeString(sig)
	h := sha256.Sum256([]byte(msg))
	return e == nil && ecdsa.VerifyASN1(pub, h[:], raw)
}
func confirmPhone(der []byte, fields ...string) error {
	msg := strings.Join(append(fields, b64(random(32))), "|")
	fmt.Println("Check every field in MSL Trust and paste the signature within 3 minutes.")
	fmt.Println(msg)
	start := time.Now()
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 512), 512)
	if !input.Scan() || time.Since(start) > 3*time.Minute || !phoneOK(der, msg, strings.TrimSpace(input.Text())) {
		return denied
	}
	return nil
}
func phoneCLI(dir string) {
	if len(os.Args) != 6 {
		panic("pair DIR INDEX PUBLIC_KEY NEW_RECOVERY_FILE or rebind DIR INDEX PUBLIC_KEY EXISTING_RECOVERY_FILE")
	}
	var g Genesis
	must(read(filepath.Join(dir, "network.json"), &g))
	idx, e := strconv.Atoi(os.Args[3])
	must(e)
	from := g.Wallets[idx]
	file := filepath.Join(dir, from+".wallet")
	var v Vault
	must(read(file, &v))
	raw, e := os.ReadFile(os.Getenv("MSL_PASS_FILE"))
	must(e)
	pass := strings.TrimSpace(string(raw))
	w, e := v.open(from, pass)
	must(e)
	pub, e := base64.RawURLEncoding.DecodeString(os.Args[4])
	must(e)
	if os.Args[1] == "pair" {
		if len(w.Phone) != 0 {
			panic("already paired")
		}
	} else {
		var code string
		must(read(os.Args[5], &code))
		if len(w.Phone) == 0 || subtle.ConstantTimeCompare([]byte(hash(code)), []byte(w.Recovery)) != 1 {
			panic("recovery denied")
		}
	}
	must(confirmPhone(pub, "MSL31-PAIR", hash(g), from))
	if os.Args[1] == "pair" {
		code := b64(random(32))
		must(persist(os.Args[5], code))
		w.Recovery = hash(code)
	}
	w.Phone = pub
	updated, e := seal(w, pass)
	must(e)
	must(replaceSync(file, updated))
	fmt.Println("Phone paired. Keep the recovery file offline and separate from the password.")
}
