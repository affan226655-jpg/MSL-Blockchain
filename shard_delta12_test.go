package main

import (
	"encoding/hex"
	ed "github.com/cometbft/cometbft/crypto/ed25519"
	cjson "github.com/cometbft/cometbft/libs/json"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	pv "github.com/cometbft/cometbft/proto/tendermint/version"
	cm "github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/share"
	"github.com/drand/kyber/sign/tbls"
	"msl.local/executor/light6"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestReplicaDelta12(t *testing.T) {
	var a, b Record111
	must(read("evidence/block131.json", &a))
	must(read("evidence/block140.json", &b))
	c := replicaConfig12{Network: network111, Pin: pin111, Roots: make([][]string, a.State.Plan.Count)}
	for i := range c.Roots {
		c.Roots[i] = []string{t.TempDir(), t.TempDir()}
		for _, root := range c.Roots[i] {
			must(os.Chmod(root, 0700))
		}
	}
	dir := t.TempDir()
	baseFile, cfg, updateFile := filepath.Join(dir, "base"), filepath.Join(dir, "config"), filepath.Join(dir, "update")
	must(writeReplicas12(a, c, baseFile))
	must(persist(cfg, c))
	var base replicaManifest12
	must(read(baseFile, &base))
	u := update12{false, delta11(a.State, b.State), root11(b.State), b.Header}
	must(persist(updateFile, u))
	invoke := replicaCLI12
	if binary := os.Getenv("MSL_REPLICA_DELTA_QA_BINARY"); binary != "" {
		invoke = func(args []string) error {
			out, err := exec.Command(binary, args[1:]...).CombinedOutput()
			if err != nil {
				t.Logf("CLI result: %v %s", err, out)
			}
			return err
		}
	}
	// Losing one base replica in each lane is recoverable.
	for lane, roots := range c.Roots {
		must(os.Remove(replicaFile12(roots[0], c.Network, base.Parts[lane], lane)))
	}
	targetParts, err := partition12(b.State)
	must(err)
	// Simulate an interrupted upload: an existing target partition is reused,
	// and the other copies are created, never clobbered.
	part := replicaFile12(c.Roots[0][0], c.Network, hash(targetParts[0]), 0)
	must(persist(part, targetParts[0]))
	before, err := os.Stat(part)
	must(err)
	output := filepath.Join(dir, "target")
	args := []string{"msl", "replicate-delta12", baseFile, cfg, strconv.FormatInt(base.Height, 10), base.Root, updateFile, cfg, output}
	must(invoke(args))
	after, err := os.Stat(part)
	must(err)
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("existing content-addressed partition overwritten")
	}
	var m replicaManifest12
	must(read(output, &m))
	if m.Height != 140 || m.Root != root11(b.State) {
		t.Fatal("wrong target")
	}
	for i, p := range m.Parts {
		for _, root := range c.Roots[i] {
			var got map[string]Account
			budget := int64(max9)
			must(replicaRead12(replicaFile12(root, c.Network, p, i), &got, &budget))
			if hash(got) != p {
				t.Fatal("missing target copy")
			}
		}
	}
	verified := filepath.Join(dir, "verified")
	must(invoke([]string{"msl", "verify-replicas12", output, cfg, "140", m.Root, verified}))
	var got Record111
	must(read(verified, &got))
	if root11(got.State) != root11(b.State) || got.verify(network111, pin111) != nil {
		t.Fatal("signed reconstruction")
	}
	if invoke(args) == nil {
		t.Fatal("manifest overwrite allowed")
	}
	reject := func(label string, p update12, h int64, root string, from replicaManifest12) {
		t.Helper()
		dest := filepath.Join(dir, label)
		if advanceReplicas12(from, c, c, h, root, p, dest) == nil {
			t.Fatal(label + " accepted")
		}
		if _, e := os.Lstat(dest); !os.IsNotExist(e) {
			t.Fatal(label + " published")
		}
	}
	reject("bad_height", u, 130, base.Root, base)
	reject("bad_base_root", u, 131, hash("wrong"), base)
	bad := u
	bad.Header = a.Header
	reject("wrong_signature", bad, 131, base.Root, base)
	bad = u
	bad.Patch.Removed = []string{"not-an-account", "not-an-account"}
	reject("noncanonical_delta", bad, 131, base.Root, base)
	bad = u
	bad.Root = hash("tampered")
	reject("tampered_target", bad, 131, base.Root, base)
	reject("rollback", update12{false, delta11(b.State, a.State), root11(a.State), a.Header}, 140, m.Root, m)
	// Full checkpoint fallback works if a base was pruned upstream.
	full := update12{true, Delta11{Base: base.Root, From: 131, State: b.State}, m.Root, b.Header}
	must(advanceReplicas12(base, c, c, 131, base.Root, full, filepath.Join(dir, "full")))
	// Corrupt a target copy: no new manifest may be published, and it is never overwritten.
	must(os.WriteFile(part, []byte("{}"), 0600))
	reject("conflicting_target_copy", u, 131, base.Root, base)
	raw, err := os.ReadFile(part)
	must(err)
	if string(raw) != "{}" {
		t.Fatal("conflict overwritten")
	}
	// All base copies lost: no signed state can be reconstructed.
	must(os.Remove(replicaFile12(c.Roots[0][1], c.Network, base.Parts[0], 0)))
	reject("missing_base", u, 131, base.Root, base)
}

// A signed disposable fixture isolates unchanged account partitions from the
// historical archive, where both lanes changed between the available heights.
// The two signed checkpoints intentionally differ only in height: this tests
// the observer verifier/storage path, not consensus execution of a block.
func TestReplicaDelta12Unchanged(t *testing.T) {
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

	sign := func(s Snapshot5) Record111 {
		now := time.Now().UTC()
		h := &cm.Header{Version: pv.Consensus{Block: version.BlockProtocol, App: 1}, ChainID: "msl6-" + s.Network[:32], Height: s.Height + 1, Time: now, ValidatorsHash: vs.Hash(), NextValidatorsHash: vs.Hash(), AppHash: digest5(s), ProposerAddress: vs.Validators[0].Address}
		id := cm.BlockID{Hash: h.Hash(), PartSetHeader: cm.PartSetHeader{Total: 1, Hash: random(32)}}
		c := &cm.Commit{Height: h.Height, Round: 2, BlockID: id}
		for i, val := range vs.Validators {
			vote := cm.Vote{Type: pb.PrecommitType, Height: h.Height, Round: c.Round, BlockID: id, Timestamp: now, ValidatorAddress: val.Address, ValidatorIndex: int32(i)}
			msg := cm.VoteSignBytes(h.ChainID, vote.ToProto())
			v := private[string(val.Address)]
			sig, e := v.Sign(msg)
			must(e)
			c.Signatures = append(c.Signatures, cm.CommitSig{BlockIDFlag: cm.BlockIDFlagCommit, ValidatorAddress: val.Address, Timestamp: now, Signature: sig})

		}
		raw, e := cjson.Marshal(cm.SignedHeader{Header: h, Commit: c})
		must(e)
		return Record111{Founding: f, State: s, Header: raw}

	}
	a := sign(s)
	s.Height++
	b := sign(s)
	c := replicaConfig12{Network: s.Network, Pin: hex.EncodeToString(vs.Hash()), Roots: make([][]string, s.Plan.Count)}
	for i := range c.Roots {
		c.Roots[i] = []string{t.TempDir(), t.TempDir()}
		for _, root := range c.Roots[i] {
			must(os.Chmod(root, 0700))
		}
	}
	d := t.TempDir()
	must(writeReplicas12(a, c, filepath.Join(d, "base")))
	var base replicaManifest12
	must(read(filepath.Join(d, "base"), &base))
	p := update12{false, delta11(a.State, b.State), root11(b.State), b.Header}
	before := make(map[string]os.FileInfo)
	for lane, digest := range base.Parts {
		for _, root := range c.Roots[lane] {
			file := replicaFile12(root, c.Network, digest, lane)
			before[file], e = os.Stat(file)
			must(e)
		}
	}
	must(advanceReplicas12(base, c, c, base.Height, base.Root, p, filepath.Join(d, "next")))
	var m replicaManifest12
	must(read(filepath.Join(d, "next"), &m))
	for lane, digest := range m.Parts {
		if digest != base.Parts[lane] {
			t.Fatal("unchanged lane digest altered")
		}
		for _, root := range c.Roots[lane] {
			file := replicaFile12(root, c.Network, digest, lane)
			after, e := os.Stat(file)
			must(e)
			if !os.SameFile(before[file], after) || !before[file].ModTime().Equal(after.ModTime()) {
				t.Fatal("unchanged lane rewritten")
			}
		}
	}
}
