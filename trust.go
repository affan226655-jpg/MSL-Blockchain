package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	t "github.com/google/go-tpm/legacy/tpm2"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

var bootPCR = t.PCRSelection{Hash: t.AlgSHA256, PCRs: []int{0, 2, 4, 7}}

type Baseline struct{ AK, Digest []byte }
type QuoteProof struct{ Nonce, Data, Signature []byte }

var denied = errors.New("hardware trust check failed")

func makeQuote(dev io.ReadWriter, nonce []byte) (Baseline, QuoteProof, error) {
	var b Baseline
	q := QuoteProof{Nonce: nonce}
	k, p, e := t.CreatePrimary(dev, t.HandleOwner, t.PCRSelection{}, "", "", t.Public{
		Type: t.AlgECC, NameAlg: t.AlgSHA256, Attributes: t.FlagSignerDefault | t.FlagNoDA,
		ECCParameters: &t.ECCParams{CurveID: t.CurveNISTP256, Sign: &t.SigScheme{Alg: t.AlgECDSA, Hash: t.AlgSHA256}}})
	if e != nil {
		return b, q, e
	}
	defer t.FlushContext(dev, k)
	b.AK, e = x509.MarshalPKIXPublicKey(p)
	if e != nil {
		return b, q, e
	}
	data, s, e := t.Quote(dev, k, "", "", nonce, bootPCR, t.AlgNull)
	if e != nil {
		return b, q, e
	}
	if s.ECC == nil || s.ECC.HashAlg != t.AlgSHA256 {
		return b, q, denied
	}
	q.Data = data
	q.Signature, e = asn1.Marshal([]any{s.ECC.R, s.ECC.S})
	if e != nil {
		return b, q, e
	}
	a, e := t.DecodeAttestationData(data)
	if e != nil || a.AttestedQuoteInfo == nil {
		return b, q, denied
	}
	b.Digest = a.AttestedQuoteInfo.PCRDigest
	if !b.verify(q, nonce) {
		return b, q, denied
	}
	return b, q, nil
}
func (b Baseline) verify(q QuoteProof, nonce []byte) bool {
	p, e := x509.ParsePKIXPublicKey(b.AK)
	k, ok := p.(*ecdsa.PublicKey)
	d := sha256.Sum256(q.Data)
	if e != nil || !ok || len(nonce) != 32 || !bytes.Equal(nonce, q.Nonce) || !ecdsa.VerifyASN1(k, d[:], q.Signature) {
		return false
	}
	a, e := t.DecodeAttestationData(q.Data)
	if e != nil || a.Magic != 0xff544347 || a.Type != t.TagAttestQuote || !bytes.Equal(a.ExtraData, nonce) {
		return false
	}
	info := a.AttestedQuoteInfo
	return info != nil && info.PCRSelection.Hash == bootPCR.Hash && slices.Equal(info.PCRSelection.PCRs, bootPCR.PCRs) && len(b.Digest) == 32 && bytes.Equal(info.PCRDigest, b.Digest)
}
func machineQuote(nonce []byte) (Baseline, QuoteProof, error) {
	// Linux UEFI variable includes a 4-byte attributes prefix.
	v, e := os.ReadFile("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	if e != nil || len(v) != 5 || v[4] != 1 {
		return Baseline{}, QuoteProof{}, errors.New("UEFI Secure Boot unavailable or disabled")
	}
	dev, e := t.OpenTPM("/dev/tpmrm0")
	if e != nil {
		return Baseline{}, QuoteProof{}, e
	}
	defer dev.Close()
	return makeQuote(dev, nonce)
}

type TrustPolicy struct {
	Baseline
	Admins       [][]byte
	RequireToken bool
}
type ticket struct {
	until   time.Time
	request string
}
type hardwareGate struct {
	mu      sync.Mutex
	policy  TrustPolicy
	pending map[string]ticket
	dir     string
	blocked bool
}

func (g *hardwareGate) issue(request string) []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for k, v := range g.pending {
		if !now.Before(v.until) {
			delete(g.pending, k)
		}
	}
	if g.blocked || paused(g.dir) || len(g.pending) >= 32 || len(request) != 64 {
		return nil
	}
	n := random(32)
	g.pending[string(n)] = ticket{now.Add(5 * time.Second), request}
	return n
}
func (g *hardwareGate) check(req SigningRequest, proof QuoteProof) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := string(proof.Nonce)
	v, ok := g.pending[key]
	delete(g.pending, key)
	if !ok || g.blocked || paused(g.dir) || !time.Now().Before(v.until) || v.request != hash(req) {
		return false
	}
	if !g.policy.Baseline.verify(proof, proof.Nonce) {
		g.blocked = true
		if e := changeSafe(g.dir, true); e != nil {
			panic(e)
		}
		return false
	}
	return true
}
func (n *Node) attest(url string, r SigningRequest, out *http.Request) error {
	res, e := n.remote.Get(url + "/challenge?request=" + hash(r))
	if e != nil {
		return e
	}
	defer res.Body.Close()
	nonce, e := io.ReadAll(io.LimitReader(res.Body, 33))
	if e != nil || res.StatusCode != 200 || len(nonce) != 32 {
		return denied
	}
	_, proof, e := machineQuote(nonce)
	if e != nil {
		return e
	}
	out.Header.Set("X-MSL-Quote", b64(enc(proof)))
	return nil
}
func (g *hardwareGate) allow(r *http.Request, q SigningRequest) bool {
	raw := r.Header.Get("X-MSL-Quote")
	if len(raw) > 4096 {
		return false
	}
	b, e := base64.RawURLEncoding.DecodeString(raw)
	var p QuoteProof
	return e == nil && json.Unmarshal(b, &p) == nil && g.check(q, p)
}
func trustFile(dir string) string { return filepath.Join(dir, "trust.json") }
func protected(dir string) bool   { _, e := os.Lstat(trustFile(dir)); return !os.IsNotExist(e) }
func loadPolicy(dir string) TrustPolicy {
	var p TrustPolicy
	must(read(trustFile(dir), &p))
	seen := map[string]bool{}
	for _, k := range p.Admins {
		if len(k) != 32 || seen[string(k)] {
			panic("invalid admin")
		}
		seen[string(k)] = true
	}
	if len(seen) != 3 || len(p.Digest) != 32 || len(p.AK) == 0 {
		panic("invalid trust policy")
	}
	return p
}
func resumeMessage(dir string, p TrustPolicy) []byte {
	// A staged baseline is included in the two-person approval.
	next := p
	if e := read(filepath.Join(dir, "replacement.json"), &next.Baseline); e != nil && !os.IsNotExist(e) {
		must(e)
	}
	var when time.Time
	must(read(filepath.Join(dir, "SAFE"), &when))
	var f SignerFiles
	must(read(filepath.Join(dir, "signer.key"), &f))
	return enc([]any{"MSL-resume-v1", hash(p), hash(f.ID.Cert), when, hash(next)})
}
func approved(p TrustPolicy, m []byte, sigs [][]byte) bool {
	count := 0
	seen := map[string]bool{}
	for _, k := range p.Admins {
		for _, s := range sigs {
			if len(k) == 32 && !seen[string(k)] && ed25519.Verify(k, m, s) {
				seen[string(k)] = true
				count++
			}
		}
	}
	return count >= 2
}
func trustCLI(dir string) {
	args := os.Args
	switch args[1] {
	case "baseline":
		b, _, e := machineQuote(random(32))
		must(e)
		must(persist(dir, b))
	case "admin-key":
		pub, priv, e := ed25519.GenerateKey(nil)
		must(e)
		must(persist(dir, priv))
		must(persist(dir+".pub", pub))
	case "enroll":
		if len(args) != 8 || args[7] != "token" && args[7] != "lab" {
			panic("enroll SIGNER BASELINE ADMIN1.pub ADMIN2.pub ADMIN3.pub token|lab")
		}
		var p TrustPolicy
		must(read(args[3], &p.Baseline))
		p.RequireToken = args[7] == "token"
		for _, f := range args[4:7] {
			var k []byte
			must(read(f, &k))
			p.Admins = append(p.Admins, k)
		}
		must(persist(trustFile(dir), p))
		loadPolicy(dir)
	case "stage-device":
		if !paused(dir) {
			panic("pause signer first")
		}
		loadPolicy(dir)
		var b Baseline
		must(read(args[3], &b))
		if len(b.Digest) != 32 || len(b.AK) == 0 {
			panic("bad baseline")
		}
		must(persist(filepath.Join(dir, "replacement.json"), b))
	case "incident":
		p := loadPolicy(dir)
		m := resumeMessage(dir, p)
		fmt.Println(string(m), hash(m))
		must(persist(args[3], m))
	case "consent":
		var k, m []byte
		must(read(dir, &k))
		must(read(args[3], &m))
		if !bytes.HasPrefix(m, []byte(`["MSL-resume-v1",`)) || hash(m) != args[4] || len(k) != 64 {
			panic("review incident digest first")
		}
		must(persist(args[5], ed25519.Sign(k, m)))
	case "unlock":
		fd, e := os.Open(dir)
		must(e)
		defer fd.Close()
		must(syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
		p := loadPolicy(dir)
		m := resumeMessage(dir, p)
		var sigs [][]byte
		for _, file := range args[3:] {
			var s []byte
			must(read(file, &s))
			sigs = append(sigs, s)
		}
		if !approved(p, m, sigs) {
			panic("two different admin approvals needed")
		}
		next := p
		file := filepath.Join(dir, "replacement.json")
		if e := read(file, &next.Baseline); e == nil {
			var fields []any
			must(json.Unmarshal(m, &fields))
			if fields[4] != hash(next) {
				panic("replacement changed")
			}
			must(replaceSync(trustFile(dir), next))
			must(os.Remove(file))
		} else if !os.IsNotExist(e) {
			must(e)
		}
		must(changeSafe(dir, false))
	}
}
