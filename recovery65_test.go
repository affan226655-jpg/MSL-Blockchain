package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ed "github.com/cometbft/cometbft/crypto/ed25519"
	cjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/privval"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	pv "github.com/cometbft/cometbft/proto/tendermint/version"
	cm "github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/share"
	"github.com/drand/kyber/sign/tbls"
	"msl.local/executor/light6"
)

// Disposable signed founding and four fresh consensus validators. No live
// credentials or historical signer state are read or used.
func recoveryFixture65(t *testing.T) (RecoveryReview65, Record111, []byte, ed.PrivKey) {
	a, r, sign, key, _ := recoveryFixtureAll65(t)
	return a, r, sign, key
}
func recoveryFixtureAll65(t *testing.T) (RecoveryReview65, Record111, []byte, ed.PrivKey, map[string]ed.PrivKey) {
	t.Helper()
	f := Founding{Charter: Charter{Lab: true}}
	var keys [][]byte
	private := map[string]ed.PrivKey{}
	for range 4 {
		var g Genesis
		k := addKey(&g, false)
		v := ed.GenPrivKey()
		m := Founder{Duty: random(32), Admin: g.Keys[0], PQ: g.PQ[0], Validator: v.PubKey().Bytes(), Exchange: random(96), Account: "p5" + b64(random(32))}
		m.Signature = k.sign(m.message())
		f.Members = append(f.Members, m)
		keys = append(keys, m.Validator)
		private[string(v.PubKey().Address())] = v
	}
	suite := bls.NewBLS12381Suite()
	scheme := tbls.NewThresholdSchemeOnG1(suite)
	poly := share.NewPriPoly(suite.G2(), quor(4), nil, suite.RandomStream())
	_, points := poly.Commit(nil).Info()
	for _, point := range points {
		raw, e := point.MarshalBinary()
		must(e)
		f.Draw = append(f.Draw, raw)
	}
	var parts [][]byte
	for _, part := range poly.Shares(4) {
		sig, e := scheme.Sign(part, []byte(f.net()))
		must(e)
		parts = append(parts, sig)
	}
	var e error
	f.Seal, e = scheme.Recover(f.poly(), []byte(f.net()), parts, quor(4), 4)
	must(e)
	if !f.verify() {
		t.Fatal("invalid disposable founding")
	}
	s := start5(f)
	s = step8(t, s, 1)
	vs := light6.Set(keys)
	now := time.Now().UTC()
	h := &cm.Header{Version: pv.Consensus{Block: version.BlockProtocol, App: 1}, ChainID: "msl6-" + s.Network[:32], Height: s.Height + 1, Time: now, ValidatorsHash: vs.Hash(), NextValidatorsHash: vs.Hash(), AppHash: digest5(s), ProposerAddress: vs.Validators[0].Address}
	id := cm.BlockID{Hash: h.Hash(), PartSetHeader: cm.PartSetHeader{Total: 1, Hash: random(32)}}
	c := &cm.Commit{Height: h.Height, Round: 2, BlockID: id}
	var state privval.FilePVLastSignState
	var signer ed.PrivKey
	for i, val := range vs.Validators {
		vote := cm.Vote{Type: pb.PrecommitType, Height: h.Height, Round: c.Round, BlockID: id, Timestamp: now, ValidatorAddress: val.Address, ValidatorIndex: int32(i)}
		msg := cm.VoteSignBytes(h.ChainID, vote.ToProto())
		v := private[string(val.Address)]
		sig, e := v.Sign(msg)
		must(e)
		c.Signatures = append(c.Signatures, cm.CommitSig{BlockIDFlag: cm.BlockIDFlagCommit, ValidatorAddress: val.Address, Timestamp: now, Signature: sig})
		if i == 0 {
			signer = v
			state = privval.FilePVLastSignState{Height: h.Height, Round: c.Round, Step: 3, Signature: sig, SignBytes: msg}
		}
	}
	raw, e := cjson.Marshal(cm.SignedHeader{Header: h, Commit: c})
	must(e)
	record := Record111{Founding: f, State: s, Header: raw}
	sign, e := cjson.Marshal(state)
	must(e)
	a := RecoveryReview65{Version: 1, Network: s.Network, Pin: hex.EncodeToString(vs.Hash()), Root: root11(s), Height: s.Height, ValidatorPublic: hex.EncodeToString(signer.PubKey().Bytes()), SignDigest: sha65(sign), SignHeight: state.Height, SignRound: state.Round, SignStep: state.Step}
	if a.checkSignState(record, sign) != nil {
		t.Fatal("synthetic signature fixture rejected")
	}
	return a, record, sign, signer, private
}
func TestRecovery65CLI(t *testing.T) {
	invoke := recoveryCLI65
	if binary := os.Getenv("MSL_RECOVERY65_QA_BINARY"); binary != "" {
		if !filepath.IsAbs(binary) || !strings.Contains(binary, "/recovery-work/") {
			t.Fatal("disposable QA binary required")
		}
		invoke = func(args []string) error { _, err := exec.Command(binary, args[1:]...).CombinedOutput(); return err }
		t.Log("Testing actual built msl CLI executable")
	}

	a, r, sign, _ := recoveryFixture65(t)
	dir := t.TempDir()
	for _, name := range []string{"source", "sign-input", "keys", "chain", "sign", "restore"} {
		must(os.Mkdir(filepath.Join(dir, name), 0700))
	}
	review := filepath.Join(dir, "source", "independent-review.json")
	record := filepath.Join(dir, "source", "record.json")
	state := filepath.Join(dir, "sign-input", "priv_validator_state.json")
	ck, sk := filepath.Join(dir, "keys", "chain.key"), filepath.Join(dir, "keys", "sign.key")
	cb, sb := filepath.Join(dir, "chain", "record.enc"), filepath.Join(dir, "sign", "signstate.enc")
	must(persist(review, a))
	must(persist(record, r))
	must(os.WriteFile(state, sign, 0600))
	must(os.WriteFile(ck, random(32), 0600))
	must(os.WriteFile(sk, random(32), 0600))
	args := []string{"msl", "backup65", review, record, state, ck, sk, cb, sb, "stopped-fenced"}
	if invoke(args[:9]) == nil {
		t.Fatal("missing stop/fence acknowledgement accepted")
	}
	marker := filepath.Join(dir, "sign-input", "other-file")
	must(os.WriteFile(marker, []byte("disposable marker"), 0600))
	if invoke(args) == nil {
		t.Fatal("non-isolated signer source accepted")
	}
	must(os.Remove(marker))
	must(invoke(args))
	verify := []string{"msl", "verify-recovery65", review, cb, sb, ck, sk}
	must(invoke(verify))
	if invoke(args) == nil {
		t.Fatal("backup overwrite accepted")
	}
	if invoke([]string{"msl", "verify-recovery65", review, cb, sb, ck, ck}) == nil {
		t.Fatal("same key accepted")
	}
	b1, _ := os.ReadFile(cb)
	b2, _ := os.ReadFile(sb)
	if bytes.Contains(b1, []byte("Founding")) || bytes.Contains(b2, sign) {
		t.Fatal("plaintext disclosed")
	}
	dst := filepath.Join(dir, "restore", "observer")
	// Real CLI entry path restores a mirror, not an executable validator home.
	restore := []string{"msl", "restore-observer65", review, cb, ck, dst}
	must(invoke(restore))
	restored, e := current12(dst, config12{Network: a.Network, Pin: a.Pin})
	must(e)
	if hash(restored.State) != hash(r.State) || root11(restored.State) != a.Root {
		t.Fatal("restored state mismatch")
	}
	for _, path := range []string{"config/priv_validator_key.json", "data/priv_validator_state.json", "operator.key", "duty11.key", "sign.state"} {
		if _, e = os.Lstat(filepath.Join(dst, path)); !os.IsNotExist(e) {
			t.Fatal("unexpected signer material")
		}
	}
	if invoke(restore) == nil {
		t.Fatal("existing observer overwritten")
	}
	saved, _ := os.ReadFile(state)
	if !bytes.Equal(saved, sign) {
		t.Fatal("source signstate changed")
	}
	// Tampered encrypted sign state, wrong key and newer independent checkpoint
	// must all fail without touching source or destination.
	var box RecoveryBox65
	must(json.Unmarshal(b2, &box))
	box.Box[len(box.Box)/2] ^= 1
	must(os.WriteFile(sb, enc(box), 0600))
	if invoke(verify) == nil {
		t.Fatal("tampered signstate accepted")
	}
	must(os.WriteFile(sb, b2, 0600))
	var cbx RecoveryBox65
	must(json.Unmarshal(b1, &cbx))
	cbx.Box[len(cbx.Box)/2] ^= 1
	must(os.WriteFile(cb, enc(cbx), 0600))
	if invoke(verify) == nil {
		t.Fatal("tampered chain backup accepted")
	}
	must(os.WriteFile(cb, b1, 0600))
	other := a
	other.Network = sha65([]byte("not the reviewed network"))
	must(os.WriteFile(review, enc(other), 0600))
	if invoke(verify) == nil {
		t.Fatal("wrong full network accepted")
	}
	must(os.WriteFile(review, enc(a), 0600))
	key, _ := os.ReadFile(ck)
	key[0] ^= 1
	wrong := filepath.Join(dir, "keys", "wrong.key")
	must(os.WriteFile(wrong, key, 0600))
	if invoke([]string{"msl", "verify-recovery65", review, cb, sb, wrong, sk}) == nil {
		t.Fatal("wrong key accepted")
	}
	newer := a
	newer.Height++
	newer.SignHeight++
	must(os.WriteFile(review, enc(newer), 0600))
	if invoke(verify) == nil {
		t.Fatal("older backup passed newer trusted anchor")
	}
}
func TestRecovery65SignStateRejected(t *testing.T) {
	a, r, raw, key := recoveryFixture65(t)
	var st privval.FilePVLastSignState
	must(cjson.Unmarshal(raw, &st))
	// A correctly signed earlier H/R/S is still stale relative to the
	// checkpoint's known precommit, even with a rewritten review digest.
	var h cm.SignedHeader
	must(cjson.Unmarshal(r.Header, &h))
	v := cm.Vote{Type: pb.PrevoteType, Height: st.Height, Round: st.Round - 1, BlockID: h.Commit.BlockID, Timestamp: h.Time, ValidatorAddress: key.PubKey().Address()}
	st.SignBytes = cm.VoteSignBytes(h.ChainID, v.ToProto())
	st.Signature, _ = key.Sign(st.SignBytes)
	st.Round--
	st.Step = 2
	stale, e := cjson.Marshal(st)
	must(e)
	b := a
	b.SignRound = st.Round
	b.SignStep = st.Step
	b.SignDigest = sha65(stale)
	if b.checkSignState(r, stale) == nil {
		t.Fatal("earlier valid signature accepted")
	}
	b = a
	b.SignDigest = sha65(raw)
	b.SignHeight--
	if b.checkSignState(r, raw) == nil {
		t.Fatal("stale sign height accepted")
	}
	b = a
	b.ValidatorPublic = hex.EncodeToString(random(32))
	if b.checkSignState(r, raw) == nil {
		t.Fatal("wrong validator accepted")
	}
	wrongVote := cm.Vote{Type: pb.PrecommitType, Height: a.SignHeight, Round: a.SignRound, BlockID: h.Commit.BlockID, Timestamp: h.Time}
	msg := cm.VoteSignBytes("msl6-wrong-chain", wrongVote.ToProto())
	sig, _ := key.Sign(msg)
	badState := privval.FilePVLastSignState{Height: a.SignHeight, Round: a.SignRound, Step: 3, Signature: sig, SignBytes: msg}
	wrongChain, e := cjson.Marshal(badState)
	must(e)
	b = a
	b.SignDigest = sha65(wrongChain)
	if b.checkSignState(r, wrongChain) == nil {
		t.Fatal("valid signature from wrong chain accepted")
	}
	b = a
	b.Pin = sha65([]byte("wrong"))
	if b.checkSignState(r, raw) == nil {
		t.Fatal("wrong pin accepted")
	}
	b = a
	b.SignDigest = sha65([]byte("different"))
	if b.checkSignState(r, raw) == nil {
		t.Fatal("mismatched independent sign-state hash accepted")
	}
	// Ambiguous JSON with an extra/duplicate field is refused even if the
	// separate digest was recomputed; no hidden key payload is backed up.
	bad := append(append([]byte{}, raw[:len(raw)-1]...), []byte(",\"height\":\"2\"}")...)
	b = a
	b.SignDigest = sha65(bad)
	if b.checkSignState(r, bad) == nil {
		t.Fatal("ambiguous sign JSON accepted")
	}
}
