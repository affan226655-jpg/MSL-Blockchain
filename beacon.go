package main

import (
	"errors"
	"github.com/drand/kyber"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/share"
	"github.com/drand/kyber/sign/tbls"
	"path/filepath"
)

func drawFiles(dir string, g *Genesis) {
	for i, key := range drawSetup(g) {
		must(persist(filepath.Join(dir, name(i), "beacon.key"), key))
	}
}
func drawPublic(g Genesis) *share.PubPoly {
	if len(g.Draw) != 4 {
		return nil
	}
	group := bls.NewBLS12381Suite().G2()
	var pts []kyber.Point
	for _, b := range g.Draw {
		pt := group.Point()
		if len(b) != 96 || pt.UnmarshalBinary(b) != nil || pt.Equal(group.Point().Null()) {
			return nil
		}
		pts = append(pts, pt)
	}
	return share.NewPubPoly(group, nil, pts)
}
func drawMessage(h Header) []byte { return enc([]any{protocol, "next-committee", h}) }
func drawShare(id int, key []byte, h Header) []byte {
	suite := bls.NewBLS12381Suite()
	scalar := suite.G2().Scalar()
	if len(key) != 32 || scalar.UnmarshalBinary(key) != nil {
		return nil
	}
	sig, e := tbls.NewThresholdSchemeOnG1(suite).Sign(&share.PriShare{I: id, V: scalar}, drawMessage(h))
	if e != nil {
		return nil
	}
	return sig
}
func combine(g Genesis, h Header, parts map[int][]byte) ([]byte, error) {
	poly := drawPublic(g)
	if poly == nil {
		return nil, errors.New("invalid draw keys")
	}
	scheme := tbls.NewThresholdSchemeOnG1(bls.NewBLS12381Suite())
	m := drawMessage(h)
	var good [][]byte
	for i := range 6 {
		sig := parts[i]
		if len(sig) != 50 {
			continue
		}
		j, e := scheme.IndexOf(sig)
		if e == nil && i == j && scheme.VerifyPartial(poly, m, sig) == nil {
			good = append(good, sig)
		}
	}
	if len(good) < 4 {
		return nil, errors.New("insufficient valid randomness shares")
	}
	return scheme.Recover(poly, m, good, 4, 6)
}
func beaconOK(g Genesis, b Block) bool {
	poly := drawPublic(g)
	return poly != nil && len(b.Beacon) == 48 && tbls.NewThresholdSchemeOnG1(bls.NewBLS12381Suite()).VerifyRecovered(poly.Commit(), drawMessage(b.Header), b.Beacon) == nil
}
func tip(b Block) string { return hash([]any{b.Header, b.Beacon}) }
