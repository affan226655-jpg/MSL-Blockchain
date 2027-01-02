package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/privval"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	cm "github.com/cometbft/cometbft/types"
	"msl.local/executor/light6"
)

type recoveryFixturePaths66 struct {
	dir, review, plan, ck, sk, restore string
	chainKey, signKey                  []byte
	planData                           RecoveryPlan66
}

func prep66(t *testing.T, a RecoveryReview65) recoveryFixturePaths66 {
	t.Helper()
	d := t.TempDir()
	for _, name := range []string{"review", "plan", "keys", "chain1", "sign1", "chain2", "sign2", "restore"} {
		must(os.Mkdir(filepath.Join(d, name), 0700))
	}
	f := recoveryFixturePaths66{dir: d, review: filepath.Join(d, "review", "current.json"), plan: filepath.Join(d, "plan", "replicas.json"), ck: filepath.Join(d, "keys", "chain.key"), sk: filepath.Join(d, "keys", "state.key"), restore: filepath.Join(d, "restore"), chainKey: random(32), signKey: random(32)}
	f.planData = RecoveryPlan66{Version: 1, MinimumValidPairs: 1, Replicas: []RecoveryReplica66{
		{"primary", filepath.Join(d, "chain1", "state.enc"), filepath.Join(d, "sign1", "sign.enc")},
		{"secondary", filepath.Join(d, "chain2", "state.enc"), filepath.Join(d, "sign2", "sign.enc")},
	}}
	must(persist(f.review, a))
	must(persist(f.plan, f.planData))
	must(os.WriteFile(f.ck, f.chainKey, 0600))
	must(os.WriteFile(f.sk, f.signKey, 0600))
	t.Cleanup(func() { clear(f.chainKey); clear(f.signKey) })
	return f
}
func (f recoveryFixturePaths66) backups(a RecoveryReview65, r Record111, sign []byte) {
	for _, p := range f.planData.Replicas {
		must(backup65(a, r, sign, f.chainKey, f.signKey, p.ChainBundle, p.SignBundle))
	}
}
func (f recoveryFixturePaths66) args(name string) []string {
	return []string{"msl", "failover-observer66", f.review, f.plan, f.ck, f.sk, filepath.Join(f.restore, name)}
}
func invokeRecovery66(t *testing.T) func([]string) error {
	t.Helper()
	if binary := os.Getenv("MSL_FAILOVER66_QA_BINARY"); binary != "" {
		if !filepath.IsAbs(binary) || !strings.Contains(binary, "/recovery-failover/") {
			t.Fatal("disposable QA binary required")
		}
		t.Log("Testing actual built msl CLI executable")
		return func(args []string) error {
			raw, e := exec.Command(binary, args[1:]...).CombinedOutput()
			if e == nil {
				t.Log(strings.TrimSpace(string(raw)))
			}
			return e
		}
	}
	return recoveryCLI66
}
func rejectRecovery66(t *testing.T, invoke func([]string) error, args []string) {
	t.Helper()
	if invoke(args) == nil {
		t.Fatal("invalid recovery accepted")
	}
	if _, e := os.Lstat(args[len(args)-1]); !os.IsNotExist(e) {
		t.Fatal("failed recovery created observer")
	}
}
func TestFailover66Recovery(t *testing.T) {
	invoke := invokeRecovery66(t)
	a, r, sign, _ := recoveryFixture65(t)
	f := prep66(t, a)
	f.backups(a, r, sign)
	primary, secondary := f.planData.Replicas[0], f.planData.Replicas[1]
	// Both healthy copies satisfy explicitly required two independent pairs.
	plan := f.planData
	plan.MinimumValidPairs = 2
	must(os.WriteFile(f.plan, enc(plan), 0600))
	args := f.args("both")
	must(invoke(args))
	if _, e := current12(args[len(args)-1], config12{Network: a.Network, Pin: a.Pin}); e != nil {
		t.Fatal(e)
	}
	// Corrupt only the primary sign-state bundle; it cannot be counted even
	// though its chain bundle remains authentic.
	b1, _ := os.ReadFile(primary.SignBundle)
	var box RecoveryBox65
	must(json.Unmarshal(b1, &box))
	box.Box[len(box.Box)/2] ^= 1
	broken := enc(box)
	must(os.WriteFile(primary.SignBundle, broken, 0600))
	rejectRecovery66(t, invoke, f.args("insufficient"))
	plan.MinimumValidPairs = 1
	must(os.WriteFile(f.plan, enc(plan), 0600))
	bchain, _ := os.ReadFile(secondary.ChainBundle)
	bsign, _ := os.ReadFile(secondary.SignBundle)
	args = f.args("secondary")
	must(invoke(args))
	dst := args[len(args)-1]
	restored, e := current12(dst, config12{Network: a.Network, Pin: a.Pin})
	must(e)
	if hash(restored.State) != hash(r.State) || root11(restored.State) != a.Root {
		t.Fatal("restored ledger changed")
	}
	for _, path := range []string{"config/priv_validator_key.json", "data/priv_validator_state.json", "sign.state", "operator.key", "duty11.key"} {
		if _, e := os.Lstat(filepath.Join(dst, path)); !os.IsNotExist(e) {
			t.Fatal("signer state/key restored")
		}
	}
	// Existing observer destination is never overwritten.
	if invoke(args) == nil {
		t.Fatal("existing target overwritten")
	}
	after1, _ := os.ReadFile(primary.SignBundle)
	after2, _ := os.ReadFile(secondary.ChainBundle)
	after3, _ := os.ReadFile(secondary.SignBundle)
	if !bytes.Equal(broken, after1) || !bytes.Equal(bchain, after2) || !bytes.Equal(bsign, after3) {
		t.Fatal("source replica modified")
	}
	// Primary storage missing is not a reason to roll back the independent floor.
	must(os.Remove(primary.ChainBundle))
	must(invoke(f.args("missing-primary")))
	// No valid complete pair means no restore.
	must(os.Remove(secondary.SignBundle))
	rejectRecovery66(t, invoke, f.args("both-bad"))
	must(os.WriteFile(secondary.SignBundle, bsign, 0600))
	// New independent checkpoint / HRS means old otherwise-valid backups fail.
	newer := a
	newer.Height++
	newer.SignHeight++
	must(os.WriteFile(f.review, enc(newer), 0600))
	rejectRecovery66(t, invoke, f.args("rollback"))
	hrs := a
	hrs.SignRound++
	must(os.WriteFile(f.review, enc(hrs), 0600))
	rejectRecovery66(t, invoke, f.args("stale-signstate"))
	root := a
	root.Root = sha65([]byte("conflicting-root"))
	must(os.WriteFile(f.review, enc(root), 0600))
	rejectRecovery66(t, invoke, f.args("wrong-root"))
	must(os.WriteFile(f.review, enc(a), 0600))
	// Same keys cannot be used across different backup classes.
	args = f.args("key-reuse")
	args[5] = f.ck
	rejectRecovery66(t, invoke, args)
}
func TestFailover66RejectAliases(t *testing.T) {
	invoke := invokeRecovery66(t)
	a, r, sign, _ := recoveryFixture65(t)
	f := prep66(t, a)
	f.backups(a, r, sign)
	plan := f.planData
	// Explicit repeated paths cannot manufacture a successful pair count,
	// even if the configured minimum is one.
	duplicate := plan
	duplicate.Replicas = append([]RecoveryReplica66(nil), plan.Replicas...)
	duplicate.Replicas[1].ChainBundle = duplicate.Replicas[0].ChainBundle
	must(os.WriteFile(f.plan, enc(duplicate), 0600))
	rejectRecovery66(t, invoke, f.args("duplicate"))
	must(os.WriteFile(f.plan, enc(plan), 0600))
	// Hard-link alias in different directories is still one inode.
	secondary := plan.Replicas[1].ChainBundle
	copyBytes, _ := os.ReadFile(secondary)
	must(os.Remove(secondary))
	must(os.Link(plan.Replicas[0].ChainBundle, secondary))
	rejectRecovery66(t, invoke, f.args("hardlink"))
	must(os.Remove(secondary))
	must(os.WriteFile(secondary, copyBytes, 0600))
	// Symlink aliases and nested custody paths are refused rather than
	// accidentally counted as distinct copies.
	must(os.Remove(secondary))
	must(os.Symlink(plan.Replicas[0].ChainBundle, secondary))
	rejectRecovery66(t, invoke, f.args("symlink"))
	must(os.Remove(secondary))
	must(os.WriteFile(secondary, copyBytes, 0600))
	nested := plan
	nested.Replicas = append([]RecoveryReplica66(nil), plan.Replicas...)
	nested.Replicas[1].ChainBundle = filepath.Join(filepath.Dir(plan.Replicas[0].ChainBundle), "copy.enc")
	must(os.WriteFile(f.plan, enc(nested), 0600))
	rejectRecovery66(t, invoke, f.args("same-dir"))
	// A plan copied from a replica would not be independent trusted storage.
	must(os.WriteFile(f.plan, enc(plan), 0600))
	inside := filepath.Join(filepath.Dir(plan.Replicas[0].ChainBundle), "current.json")
	must(persist(inside, a))
	args := f.args("review-inside")
	args[2] = inside
	rejectRecovery66(t, invoke, args)
	// Output may not be placed underneath a replica, even as an absent path.
	args = f.args("bad-output")
	args[6] = filepath.Join(filepath.Dir(secondary), "fresh")
	rejectRecovery66(t, invoke, args)
	// A misleading minimum and duplicate fields are invalid.
	plan.MinimumValidPairs = 3
	must(os.WriteFile(f.plan, enc(plan), 0600))
	rejectRecovery66(t, invoke, f.args("bad-minimum"))
	plan.MinimumValidPairs = 1
	raw := enc(plan)
	raw = append(raw[:len(raw)-1], []byte(",\"Version\":1}")...)
	must(os.WriteFile(f.plan, raw, 0600))
	rejectRecovery66(t, invoke, f.args("ambiguous"))
}

// Two individually valid signed records can share a state root yet have
// different signed block IDs. Do not use priority to bypass such equivocation.
func TestFailover66ConflictingValidSignedHeaders(t *testing.T) {
	invoke := invokeRecovery66(t)
	a, r, _, signer, private := recoveryFixtureAll65(t)
	var h cm.SignedHeader
	must(cjson.Unmarshal(r.Header, &h))
	// A legitimate later sign-state is common to both independently signed
	// old checkpoint headers, and is anchored independently in review.
	vote := cm.Vote{Type: pb.PrevoteType, Height: h.Height + 1, Round: 0, Timestamp: time.Now().UTC()}
	msg := cm.VoteSignBytes(h.ChainID, vote.ToProto())
	sig, e := signer.Sign(msg)
	must(e)
	last := privval.FilePVLastSignState{Height: vote.Height, Round: vote.Round, Step: 2, Signature: sig, SignBytes: msg}
	sign, e := cjson.Marshal(last)
	must(e)
	a.SignHeight = last.Height
	a.SignRound = last.Round
	a.SignStep = last.Step
	a.SignDigest = sha65(sign)
	if a.checkSignState(r, sign) != nil {
		t.Fatal("fixture later signstate refused")
	}
	// Produce two conflicting yet fully quorum-signed header commits with
	// the same application root. These are disposable crypto fixtures only.
	var keys [][]byte
	for _, m := range r.State.Members {
		keys = append(keys, m.Validator)
	}
	vs := light6.Set(keys)
	hdr := *h.Header
	hdr.ConsensusHash = random(32)
	id := cm.BlockID{Hash: hdr.Hash(), PartSetHeader: cm.PartSetHeader{Total: 1, Hash: random(32)}}
	commit := &cm.Commit{Height: hdr.Height, Round: h.Commit.Round, BlockID: id}
	for i, val := range vs.Validators {
		v := cm.Vote{Type: pb.PrecommitType, Height: hdr.Height, Round: commit.Round, BlockID: id, Timestamp: hdr.Time, ValidatorAddress: val.Address, ValidatorIndex: int32(i)}
		k := private[string(val.Address)]
		sig, e := k.Sign(cm.VoteSignBytes(hdr.ChainID, v.ToProto()))
		must(e)
		commit.Signatures = append(commit.Signatures, cm.CommitSig{BlockIDFlag: cm.BlockIDFlagCommit, ValidatorAddress: val.Address, Timestamp: hdr.Time, Signature: sig})
	}
	fork := r
	fork.Header, e = cjson.Marshal(cm.SignedHeader{Header: &hdr, Commit: commit})
	must(e)
	if a.checkSignState(fork, sign) != nil {
		t.Fatal("fixture must be individually valid")
	}
	i1, _ := identifyRecovery66(r)
	i2, _ := identifyRecovery66(fork)
	if i1 == i2 || i1.State != i2.State || !bytes.Equal(h.AppHash, hdr.AppHash) {
		t.Fatal("fixture did not create same-state header conflict")
	}
	f := prep66(t, a)
	p := f.planData.Replicas
	must(backup65(a, r, sign, f.chainKey, f.signKey, p[0].ChainBundle, p[0].SignBundle))
	must(backup65(a, fork, sign, f.chainKey, f.signKey, p[1].ChainBundle, p[1].SignBundle))
	rejectRecovery66(t, invoke, f.args("conflict"))
}
