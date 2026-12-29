package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/drand/kyber"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/share"
	"github.com/drand/kyber/sign/tbls"
)

// Private material stays in offline files. Only the manifest is provisioned on the observer.
type manifest23 struct {
	Merchant  string
	Pool      []string
	Committee [][]byte
	Simulator ed25519.PublicKey
}
type signer23 struct {
	Index  int
	Scalar []byte
}

func lock23(file, context, password string, data any) error {
	v := Vault{Salt: random(16), IV: random(12)}
	c, e := v.cipher(password)
	if e != nil {
		return e
	}
	v.Data = c.Seal(nil, v.IV, enc(data), []byte("MSL23/"+network15+"/"+context))
	return persist(file, v)
}
func unlock23(file, context, password string, dst any) error {
	var v Vault
	if read(file, &v) != nil {
		return denied
	}
	c, e := v.cipher(password)
	if e != nil {
		return denied
	}
	b, e := c.Open(nil, v.IV, v.Data, []byte("MSL23/"+network15+"/"+context))
	if e != nil {
		return denied
	}
	return json.Unmarshal(b, dst)
}

// MSL-specific hardened hierarchy. Not BIP32.
func child23(seed []byte, merchant string, index int) (*ecdsa.PrivateKey, string, error) {
	if len(seed) != 32 || index < 0 || index >= 10000 || !account23(merchant) {
		return nil, "", denied
	}
	for retry := 0; retry < 32; retry++ {
		raw, e := hkdf.Key(sha256.New, seed, []byte(network15), fmt.Sprintf("MSL23/p5/%s/%d/%d", merchant, index, retry), 32)
		if e != nil {
			return nil, "", e
		}
		k, e := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
		if e != nil {
			continue
		}
		pub, e := k.PublicKey.Bytes()
		if e != nil {
			return nil, "", e
		}
		return k, idKey22(pub), nil
	}
	return nil, "", denied
}
func export23(seed []byte, m manifest23, i int, password, path string) error {
	k, id, e := child23(seed, m.Merchant, i)
	if e != nil || i >= len(m.Pool) || m.Pool[i] != id || len(password) < 16 {
		return denied
	}
	pub, e := k.PublicKey.Bytes()
	if e != nil {
		return e
	}
	der, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return e
	}
	salt, iv := random(16), random(12)
	key, e := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if e != nil {
		return e
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return e
	}
	g, e := cipher.NewGCM(block)
	if e != nil {
		return e
	}
	b := base64.StdEncoding.EncodeToString
	return persist(path, map[string]any{"v": 1, "label": fmt.Sprintf("MSL23-%d", i), "address": id, "pub": b(pub), "salt": b(salt), "iv": b(iv), "box": b(g.Seal(nil, iv, der, []byte(id)))})
}
func setup23(dir, merchant string, n int) error {
	if n < 3 || n > 10000 || !account23(merchant) {
		return denied
	}
	seen := map[string]bool{}
	for _, name := range []string{"MASTER", "S0", "S1", "S2", "SIM"} {
		v := os.Getenv("MSL23_" + name)
		if len(v) < 16 || seen[v] {
			return denied
		}
		seen[v] = true
	}
	if e := os.Mkdir(dir, 0700); e != nil {
		return e
	}
	seed := random(32)
	m := manifest23{Merchant: merchant}
	for i := 0; i < n; i++ {
		_, id, e := child23(seed, merchant, i)
		if e != nil {
			return e
		}
		m.Pool = append(m.Pool, id)
	}
	if e := lock23(filepath.Join(dir, "master.v23"), merchant, os.Getenv("MSL23_MASTER"), seed); e != nil {
		return e
	}
	suite := bls.NewBLS12381Suite()
	poly := share.NewPriPoly(suite.G2(), 2, nil, suite.RandomStream())
	_, points := poly.Commit(nil).Info()
	for _, p := range points {
		data, e := p.MarshalBinary()
		if e != nil {
			return e
		}
		m.Committee = append(m.Committee, data)
	}
	for i, s := range poly.Shares(3) {
		data, e := s.V.MarshalBinary()
		if e != nil {
			return e
		}
		name := fmt.Sprintf("S%d", i)
		if e = lock23(filepath.Join(dir, name+".v23"), name, os.Getenv("MSL23_"+name), signer23{i, data}); e != nil {
			return e
		}
	}
	pub, priv, e := ed25519.GenerateKey(nil)
	if e != nil {
		return e
	}
	m.Simulator = pub
	if e = lock23(filepath.Join(dir, "sim.v23"), "sim", os.Getenv("MSL23_SIM"), priv); e != nil {
		return e
	}
	return persist(filepath.Join(dir, "manifest.v23"), m)
}
func (m manifest23) committee() *share.PubPoly {
	g := bls.NewBLS12381Suite().G2()
	var points []kyber.Point
	if len(m.Committee) != 2 {
		return nil
	}
	for _, b := range m.Committee {
		p := g.Point()
		if len(b) != 96 || p.UnmarshalBinary(b) != nil || p.Equal(g.Point().Null()) {
			return nil
		}
		points = append(points, p)
	}
	return share.NewPubPoly(g, nil, points)
}

type refund23 struct {
	Network, Merchant, Asset, Order, From, To, Amount, Case string
	After                                                   int64
}

func (r refund23) msg() []byte { return enc([]any{"MSL23/refund", r}) }
func partial23(s signer23, r refund23) ([]byte, error) {
	suite := bls.NewBLS12381Suite()
	v := suite.G2().Scalar()
	if s.Index < 0 || s.Index > 2 || len(s.Scalar) != 32 || v.UnmarshalBinary(s.Scalar) != nil || r.Network != network15 {
		return nil, denied
	}
	return tbls.NewThresholdSchemeOnG1(suite).Sign(&share.PriShare{I: s.Index, V: v}, r.msg())
}
func (m manifest23) approve(r refund23, parts [][]byte) ([]byte, error) {
	scheme := tbls.NewThresholdSchemeOnG1(bls.NewBLS12381Suite())
	poly := m.committee()
	if poly == nil || len(parts) != 2 || m.Merchant != r.Merchant || r.Network != network15 {
		return nil, denied
	}
	seen := map[int]bool{}
	for _, p := range parts {
		i, e := scheme.IndexOf(p)
		if e != nil || i < 0 || i > 2 || seen[i] || scheme.VerifyPartial(poly, r.msg(), p) != nil {
			return nil, denied
		}
		seen[i] = true
	}
	sig, e := scheme.Recover(poly, r.msg(), parts, 2, 3)
	if e != nil || scheme.VerifyRecovered(poly.Commit(), r.msg(), sig) != nil {
		return nil, denied
	}
	return sig, nil
}
