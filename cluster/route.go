package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"
)

type Endpoint struct{ Network, URL string }
type Payment struct {
	From      string  `json:"from"`
	To        string  `json:"to"`
	Value     string  `json:"value"`
	Fee       string  `json:"fee"`
	Nonce     *uint64 `json:"nonce"`
	Ed        []byte
	Signature string `json:"signature"`
}

func lane(s string) int {
	need(regexp.MustCompile("^p5[A-Za-z0-9_-]{43}$").MatchString(s))
	return int(sha256.Sum256([]byte(s))[0] & 1)
}
func route(args []string) {
	need(len(args) == 1)
	b, e := read(args[0])
	check(e)
	var config []Endpoint
	check(json.Unmarshal(b, &config))
	need(len(config) == 2 && config[0].Network != config[1].Network)
	var packet struct{ Transfer Payment }
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	check(e)
	need(len(raw) <= 8192)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	check(dec.Decode(&packet))
	need(dec.Decode(new(any)) == io.EOF)
	t := packet.Transfer
	idx := lane(t.From)
	if idx != lane(t.To) {
		panic("cross-group settlement disabled")
	}
	ep := config[idx]
	need(regexp.MustCompile("^[a-f0-9]{64}$").MatchString(ep.Network))
	u, e := url.Parse(ep.URL)
	check(e)
	need(u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" && (u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()))
	h := sha256.Sum256(t.Ed)
	need("p5"+base64.RawURLEncoding.EncodeToString(h[:]) == t.From && t.Nonce != nil)
	x, y := elliptic.Unmarshal(elliptic.P256(), t.Ed)
	need(x != nil)
	msg, e := json.Marshal([]any{ep.Network, t.From, t.To, t.Value, *t.Nonce, t.Fee})
	check(e)
	digest := sha256.Sum256(msg)
	sig, e := hex.DecodeString(t.Signature)
	check(e)
	need(len(sig) == 64)
	need(ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])))
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	body, e := json.Marshal(packet)
	check(e)
	resp, e := client.Post(ep.URL+"/v5/submit", "application/json", bytes.NewReader(body))
	check(e)
	defer resp.Body.Close()
	if resp.StatusCode != 202 {
		panic(resp.Status)
	}
	fmt.Println("queued", idx)
}
