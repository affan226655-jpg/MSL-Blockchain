package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/drand/kyber"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/share"
	"github.com/drand/kyber/share/dkg"
	"github.com/drand/kyber/sign/schnorr"
	"github.com/drand/kyber/sign/tbls"
	"os"
	"path/filepath"
	"slices"
	"time"
)

type Founder struct {
	Duty                                  []byte `json:",omitempty"`
	PQ                                    []byte
	Validator, Admin, Exchange, Signature []byte
	Account                               string
}
type Secret5 struct {
	Seed     []byte
	Admin    ed25519.PrivateKey
	Exchange []byte
}

func (f Founder) message() []byte { f.Signature = nil; return enc([]any{"MSL6/founder", f}) }
func (f Founder) valid() bool {
	_, ok := public(f.Account)
	return ok && len(f.Admin) == 32 && len(f.Validator) == 32 && !bytes.Equal(f.Validator, f.Admin) && len(f.Exchange) == 96 && f.auth(f.message(), f.Signature)
}
func roster5(list []Founder) bool {
	if len(list) < 4 || len(list) > 32 {
		return false
	}
	seen := map[string]bool{}
	unified := len(list[0].Duty) > 0
	for _, m := range list {
		if unified {
			if len(m.Duty) != 32 || seen[string(m.Duty)] {
				return false
			}
			seen[string(m.Duty)] = true
		} else if len(m.Duty) != 0 {
			return false
		}
		if !m.valid() {
			return false
		}
		for _, x := range []string{string(m.Validator), string(m.Admin), string(m.Exchange), string(m.PQ), m.Account} {
			if seen[x] {
				return false
			}
			seen[x] = true
		}
	}
	return true
}

type Charter struct {
	Lab     bool
	Members []Founder
	Draw    [][]byte
}
type Founding struct {
	Charter
	Seal []byte
}

func (c Charter) net() string { return hash([]any{"MSL8", c}) }
func quor(n int) int          { return 2*n/3 + 1 }
func (c Charter) poly() *share.PubPoly {
	suite := bls.NewGroupG2()
	if len(c.Draw) != quor(len(c.Members)) {
		return nil
	}
	var ps []kyber.Point
	for _, raw := range c.Draw {
		p := suite.Point()
		if len(raw) != 96 || p.UnmarshalBinary(raw) != nil || p.Equal(suite.Point().Null()) {
			return nil
		}
		ps = append(ps, p)
	}
	return share.NewPubPoly(suite, nil, ps)
}
func (f Founding) verify() bool {
	p := f.poly()
	return p != nil && roster5(f.Members) && len(f.Seal) == 48 && tbls.NewThresholdSchemeOnG1(bls.NewBLS12381Suite()).VerifyRecovered(p.Commit(), []byte(f.net()), f.Seal) == nil
}
func load5(dir string) Founding {
	var f Founding
	must(read(filepath.Join(dir, "founding.json"), &f))
	if !f.verify() {
		panic("bad genesis certificate")
	}
	return f
}
func genesis5(dir string, f Founding) {
	if !f.verify() {
		panic("invalid founding")
	}
	var vals []any
	for _, m := range f.Members {
		h := sha256.Sum256(m.Validator)
		vals = append(vals, map[string]any{"address": fmt.Sprintf("%X", h[:20]), "pub_key": map[string]string{"type": "tendermint/PubKeyEd25519", "value": base64.StdEncoding.EncodeToString(m.Validator)}, "power": "1", "name": b64(m.Admin)[:10]})
	}
	g := map[string]any{"chain_id": "msl6-" + f.net()[:32], "genesis_time": "2026-01-01T00:00:00Z", "initial_height": "1", "validators": vals, "app_state": f}
	must(persist(filepath.Join(dir, "founding.json"), f))
	must(replaceSync(filepath.Join(dir, "config/genesis.json"), g))
	fmt.Println("Network", f.net())
}

type Deal5 struct {
	Index        uint32
	Deals        []dkg.Deal
	Public       [][]byte
	Session, Sig []byte
}

func receive5(file string, out any) {
	end := time.Now().Add(8 * time.Minute)
	for time.Now().Before(end) {
		if raw, e := os.ReadFile(file); e == nil && len(raw) < 1<<20 && json.Unmarshal(raw, out) == nil {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	panic("ceremony timed out")
}
func foundCLI(dir string) {
	args := os.Args
	s := bls.NewGroupG2().(dkg.Suite)
	if args[1] == "founder" {
		var val struct {
			Pub struct{ Value []byte } `json:"pub_key"`
		}
		var token HSM6
		if err := read(filepath.Join(dir, "hsm6.json"), &token); err == nil {
			val.Pub.Value = token.Public
		} else if os.IsNotExist(err) {
			must(read(filepath.Join(dir, "config/priv_validator_key.json"), &val))
		} else {
			must(err)
		}
		sk := s.Scalar().Pick(s.RandomStream())
		raw, e := sk.MarshalBinary()
		must(e)
		var g Genesis
		k := addKey(&g, false)
		point, e := s.Point().Mul(sk, nil).MarshalBinary()
		must(e)
		f := Founder{PQ: g.PQ[0], Validator: val.Pub.Value, Admin: g.Keys[0], Exchange: point, Account: args[3]}
		if os.Getenv("MSL11_UNIFIED") == "yes" {
			pub, priv, err := ed25519.GenerateKey(nil)
			must(err)
			f.Duty = pub
			must(persist(filepath.Join(dir, "duty11.key"), priv))
		}
		f.Signature = k.sign(f.message())
		if !f.valid() {
			panic("invalid validator or wallet")
		}
		must(persist(filepath.Join(dir, "operator.key"), Secret5{k.Seed, k.Ed, raw}))
		must(persist(filepath.Join(dir, "public.json"), f))
		return
	}
	if args[1] == "roster" {
		var list []Founder
		for _, path := range args[3:] {
			var f Founder
			must(read(path, &f))
			list = append(list, f)
		}
		slices.SortFunc(list, func(a, b Founder) int { return bytes.Compare(a.Admin, b.Admin) })
		if !roster5(list) {
			panic("need 4–32 distinct founders")
		}
		must(persist(dir, list))
		fmt.Println(hash(list))
		return
	}
	if args[1] == "join" {
		var f Founding
		must(read(args[3], &f))
		if f.net() != args[4] {
			panic("wrong network")
		}
		genesis5(dir, f)
		return
	}
	var members []Founder
	must(read(args[3], &members))
	if !roster5(members) || hash(members) != args[4] {
		panic("review every founder and pin the same roster hash")
	}
	var local Secret5
	must(read(filepath.Join(dir, "operator.key"), &local))
	sk := s.Scalar()
	must(sk.UnmarshalBinary(local.Exchange))
	nonce, e := hex.DecodeString(hash(members))
	must(e)
	conf := dkg.Config{Suite: s, Longterm: sk, Nonce: nonce, Threshold: quor(len(members)), Auth: schnorr.NewScheme(s), FastSync: true}
	me := -1
	for i, m := range members {
		p := s.Point()
		must(p.UnmarshalBinary(m.Exchange))
		if p.Equal(s.Point().Null()) {
			panic("null key")
		}
		conf.NewNodes = append(conf.NewNodes, dkg.Node{Index: uint32(i), Public: p})
		if bytes.Equal(local.Admin.Public().(ed25519.PublicKey), m.Admin) && p.Equal(s.Point().Mul(sk, nil)) {
			me = i
		}
	}
	if me < 0 {
		panic("not in roster")
	}
	must(persist(filepath.Join(dir, "session-"+hash(members)), true))
	path := func(i int, phase string) string {
		return filepath.Join(args[5], fmt.Sprintf("%s-%02d-%s.json", hash(members), i, phase))
	}
	role, e := dkg.NewDistKeyHandler(&conf)
	must(e)
	d, e := role.Deals()
	must(e)
	packet := Deal5{d.DealerIndex, d.Deals, nil, d.SessionID, d.Signature}
	for _, p := range d.Public {
		b, e := p.MarshalBinary()
		must(e)
		packet.Public = append(packet.Public, b)
	}
	must(persist(path(me, "deal"), packet))
	var deals []*dkg.DealBundle
	for i := range members {
		var msg Deal5
		receive5(path(i, "deal"), &msg)
		if int(msg.Index) != i || len(msg.Public) != conf.Threshold || !bytes.Equal(msg.Session, nonce) {
			panic("invalid deal")
		}
		item := &dkg.DealBundle{DealerIndex: msg.Index, Deals: msg.Deals, SessionID: msg.Session, Signature: msg.Sig}
		for _, b := range msg.Public {
			if len(b) != 96 {
				panic("bad point")
			}
			p := s.Point()
			must(p.UnmarshalBinary(b))
			item.Public = append(item.Public, p)
		}
		must(dkg.VerifyPacketSignature(&conf, item))
		deals = append(deals, item)
	}
	r, e := role.ProcessDeals(deals)
	must(e)
	if r == nil {
		panic("missing response")
	}
	must(persist(path(me, "response"), r))
	var replies []*dkg.ResponseBundle
	for i := range members {
		var m dkg.ResponseBundle
		receive5(path(i, "response"), &m)
		if int(m.ShareIndex) != i || !bytes.Equal(m.SessionID, nonce) {
			panic("bad response")
		}
		must(dkg.VerifyPacketSignature(&conf, &m))
		replies = append(replies, &m)
	}
	res, j, e := role.ProcessResponses(replies)
	must(e)
	if res == nil || j != nil || len(res.QUAL) != len(members) || res.Key.Share.I != me {
		panic("unresolved DKG")
	}
	f := Founding{Charter: Charter{Members: members, Lab: os.Getenv("MSL7_FAST_LAB") == "yes"}}
	for _, pt := range res.Key.Commits {
		b, e := pt.MarshalBinary()
		must(e)
		f.Draw = append(f.Draw, b)
	}
	scheme := tbls.NewThresholdSchemeOnG1(bls.NewBLS12381Suite())
	msg := []byte(f.net())
	part, e := scheme.Sign(res.Key.Share, msg)
	must(e)
	raw, e := res.Key.Share.V.MarshalBinary()
	must(e)
	must(persist(filepath.Join(dir, "genesis-share.key"), raw))
	must(persist(path(me, "seal"), part))
	var parts [][]byte
	for i := range members {
		var sig []byte
		receive5(path(i, "seal"), &sig)
		if len(sig) != 50 {
			panic("bad seal")
		}
		idx, e := scheme.IndexOf(sig)
		must(e)
		if idx != i {
			panic("seal index")
		}
		must(scheme.VerifyPartial(f.poly(), msg, sig))
		parts = append(parts, sig)
	}
	f.Seal, e = scheme.Recover(f.poly(), msg, parts, conf.Threshold, len(members))
	must(e)
	genesis5(dir, f)
}

func (f Founder) auth(msg, sig []byte) bool {
	return validSig(Genesis{Keys: [][]byte{f.Admin}, PQ: [][]byte{f.PQ}}, 0, msg, sig)
}
