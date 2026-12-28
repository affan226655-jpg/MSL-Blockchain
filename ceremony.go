package main

import (
	"crypto/ed25519"
	"github.com/drand/kyber"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/group/edwards25519"
	"github.com/drand/kyber/proof"
	"github.com/drand/kyber/share/dkg"
	"github.com/drand/kyber/sign/schnorr"
)

// All six roles execute on the bootstrap host. Abort on disagreement.
func drawSetup(g *Genesis) [][]byte {
	suite := bls.NewGroupG2().(dkg.Suite)
	conf := dkg.Config{Suite: suite, Nonce: dkg.GetNonce(), Threshold: 4, Auth: schnorr.NewScheme(suite), FastSync: true}
	var secrets [6]kyber.Scalar
	for i := range secrets {
		secrets[i] = suite.Scalar().Pick(suite.RandomStream())
		conf.NewNodes = append(conf.NewNodes, dkg.Node{Index: uint32(i), Public: suite.Point().Mul(secrets[i], nil)})
	}
	var roles [6]*dkg.DistKeyGenerator
	var deals []*dkg.DealBundle
	for i, x := range secrets {
		cfg := conf
		cfg.Longterm = x
		r, e := dkg.NewDistKeyHandler(&cfg)
		must(e)
		roles[i] = r
		d, e := r.Deals()
		must(e)
		must(dkg.VerifyPacketSignature(&cfg, d))
		deals = append(deals, d)
	}
	var replies []*dkg.ResponseBundle
	for _, r := range roles {
		p, e := r.ProcessDeals(deals)
		must(e)
		if p == nil {
			panic("missing DKG response")
		}
		must(dkg.VerifyPacketSignature(&conf, p))
		replies = append(replies, p)
	}
	var first *dkg.Result
	var shares [][]byte
	for i, r := range roles {
		res, j, e := r.ProcessResponses(replies)
		must(e)
		if j != nil || res == nil || len(res.QUAL) != 6 || res.Key.Share.I != i || first != nil && !first.PublicEqual(res) {
			panic("DKG inconsistent")
		}
		first = res
		b, e := res.Key.Share.V.MarshalBinary()
		must(e)
		shares = append(shares, b)
	}
	g.Draw = nil
	for _, pt := range first.Key.Commits {
		b, e := pt.MarshalBinary()
		must(e)
		g.Draw = append(g.Draw, b)
	}
	return shares
}
func (c Candidate) domain() string { c.Proof = nil; c.Ownership = nil; return "MSL4/signer/" + hash(c) }
func (c Candidate) proveTLS(sk ed25519.PrivateKey) []byte {
	s := edwards25519.NewBlakeSHA256Ed25519()
	x, _, _ := s.NewKeyAndSeedWithInput(sk.Seed())
	pred := proof.Rep("X", "x", "B")
	p, e := proof.HashProve(s, c.domain(), pred.Prover(s, map[string]kyber.Scalar{"x": x}, map[string]kyber.Point{"X": s.Point().Mul(x, nil), "B": s.Point().Base()}, nil))
	must(e)
	return p
}
func (c Candidate) verifyTLS(pk ed25519.PublicKey) bool {
	s := edwards25519.NewBlakeSHA256Ed25519()
	p := s.Point()
	if len(c.Ownership) != 64 || p.UnmarshalBinary(pk) != nil || p.Equal(s.Point().Null()) {
		return false
	}
	v := proof.Rep("X", "x", "B").Verifier(s, map[string]kyber.Point{"X": p, "B": s.Point().Base()})
	return proof.HashVerify(s, c.domain(), v, c.Ownership) == nil
}
