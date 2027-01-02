package pinrotation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	ed "github.com/cometbft/cometbft/crypto/ed25519"
	cjson "github.com/cometbft/cometbft/libs/json"
	proto "github.com/cometbft/cometbft/proto/tendermint/types"
	pv "github.com/cometbft/cometbft/proto/tendermint/version"
	cm "github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
	"msl.local/executor/light6"
)

type signingSet struct {
	keys    [][]byte
	private map[string]ed.PrivKey
	vals    *cm.ValidatorSet
}

func set(label string) signingSet {
	s := signingSet{private: map[string]ed.PrivKey{}}
	for i := 0; i < 4; i++ {
		key := ed.GenPrivKeyFromSecret([]byte("DISPOSABLE TEST ONLY " + label + string(rune('0'+i))))
		pub := key.PubKey()
		s.keys = append(s.keys, pub.Bytes())
		s.private[string(pub.Address())] = key
	}
	s.vals = light6.Set(s.keys)
	return s
}
func sum(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }
func proof(net string, height int64) light6.Proof {
	t := new(light6.Tree)
	t.Build()
	p := t.Path(ProofID)
	p.Meta = light6.Meta{Network: net, Height: height, State: hex.EncodeToString(sum("state")), Fee: "100000", Epoch: 1}
	return p
}
func signed(t *testing.T, net string, height int64, at time.Time, app []byte, cur, nxt signingSet, prev *cm.SignedHeader, threshold int) (cm.SignedHeader, Step) {
	t.Helper()
	h := &cm.Header{Version: pv.Consensus{Block: version.BlockProtocol, App: 1}, ChainID: "msl6-" + net[:32], Height: height, Time: at, ValidatorsHash: cur.vals.Hash(), NextValidatorsHash: nxt.vals.Hash(), AppHash: app, ProposerAddress: cur.vals.Validators[0].Address, ConsensusHash: sum("consensus")}
	if prev != nil {
		h.LastBlockID = prev.Commit.BlockID
		h.LastCommitHash = prev.Commit.Hash()
	}
	id := cm.BlockID{Hash: h.Hash(), PartSetHeader: cm.PartSetHeader{Total: 1, Hash: sum("partset")}}
	c := &cm.Commit{Height: height, BlockID: id, Signatures: make([]cm.CommitSig, len(cur.keys))}
	for i, v := range cur.vals.Validators {
		if i >= threshold {
			c.Signatures[i] = cm.NewCommitSigAbsent()
			continue
		}
		vote := cm.Vote{Type: proto.PrecommitType, Height: height, Round: 0, BlockID: id, Timestamp: at, ValidatorAddress: v.Address, ValidatorIndex: int32(i)}
		b, err := cur.private[string(v.Address)].Sign(cm.VoteSignBytes(h.ChainID, vote.ToProto()))
		if err != nil {
			t.Fatal(err)
		}
		c.Signatures[i] = cm.CommitSig{BlockIDFlag: cm.BlockIDFlagCommit, ValidatorAddress: v.Address, Timestamp: at, Signature: b}
	}
	sh := cm.SignedHeader{Header: h, Commit: c}
	raw, err := cjson.Marshal(sh)
	if err != nil {
		t.Fatal(err)
	}
	return sh, Step{Signed: raw, Keys: cur.keys}
}

func fixture(t *testing.T) (Anchor, Evidence, time.Time, signingSet, signingSet) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	net := strings.Repeat("a", 64)
	old, new := set("old"), set("new")
	p, q := proof(net, 100), proof(net, 103)
	// The independently trusted old checkpoint can be old. The current
	// endpoint is fresh, sequentially committed across two old/new sets.
	h1, s1 := signed(t, net, 101, now.Add(-2*time.Hour), p.Root(ProofID), old, old, nil, 4)
	h2, s2 := signed(t, net, 102, now.Add(-time.Hour), sum("app102"), old, new, &h1, 4)
	h3, s3 := signed(t, net, 103, now.Add(-time.Minute), sum("app103"), new, new, &h2, 4)
	_, s4 := signed(t, net, 104, now.Add(-time.Second), q.Root(ProofID), new, new, &h3, 4)
	p.Signed, p.Keys = s1.Signed, s1.Keys
	q.Signed, q.Keys = s4.Signed, s4.Keys
	a := Anchor{Version: 1, Network: net, OldPin: hex.EncodeToString(old.vals.Hash()), NewPin: hex.EncodeToString(new.vals.Hash()), OldHeight: 100, NewHeight: 103, OldRoot: hex.EncodeToString(p.Root(ProofID)), NewRoot: hex.EncodeToString(q.Root(ProofID))}
	e := Evidence{Version: 1, Old: p, New: q, Intermediate: []Step{s2, s3}}
	return a, e, now, old, new
}

func TestVerifiedContinuousRotation(t *testing.T) {
	a, e, now, _, _ := fixture(t)
	if err := Verify(a, e, now); err != nil {
		t.Fatal(err)
	}
}
func TestRejectEvidenceTampering(t *testing.T) {
	a, e, now, _, _ := fixture(t)
	for name, change := range map[string]func(*Anchor, *Evidence, time.Time){
		"wrong trusted network": func(a *Anchor, e *Evidence, _ time.Time) { a.Network = strings.Repeat("b", 64) },
		"wrong old pin":         func(a *Anchor, e *Evidence, _ time.Time) { a.OldPin = strings.Repeat("b", 64) },
		"wrong new pin":         func(a *Anchor, e *Evidence, _ time.Time) { a.NewPin = strings.Repeat("b", 64) },
		"wrong old checkpoint":  func(a *Anchor, e *Evidence, _ time.Time) { a.OldRoot = strings.Repeat("f", 64) },
		"wrong new checkpoint":  func(a *Anchor, e *Evidence, _ time.Time) { a.NewRoot = strings.Repeat("f", 64) },
		"rollback height":       func(a *Anchor, e *Evidence, _ time.Time) { a.NewHeight = 100 },
		"skipped signed commit": func(a *Anchor, e *Evidence, _ time.Time) { e.Intermediate = e.Intermediate[1:] },
		"reordered commits": func(a *Anchor, e *Evidence, _ time.Time) {
			e.Intermediate[0], e.Intermediate[1] = e.Intermediate[1], e.Intermediate[0]
		},
		"tampered block signature": func(a *Anchor, e *Evidence, _ time.Time) {
			var h cm.SignedHeader
			cjson.Unmarshal(e.Intermediate[0].Signed, &h)
			h.Commit.Signatures[0].Signature[0] ^= 1
			e.Intermediate[0].Signed, _ = cjson.Marshal(h)
		},
		"unknown evidence version": func(a *Anchor, e *Evidence, _ time.Time) { e.Version = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			aa, ee := a, Evidence{}
			raw, _ := json.Marshal(e)
			if json.Unmarshal(raw, &ee) != nil {
				t.Fatal("fixture")
			}
			change(&aa, &ee, now)
			if Verify(aa, ee, now) == nil {
				t.Fatal("accepted invalid evidence")
			}
		})
	}
	if Verify(a, e, now.Add(91*time.Second)) == nil {
		t.Fatal("accepted stale new endpoint")
	}
}
func TestRejectIndependentlySignedButUncommittedSetAndFork(t *testing.T) {
	a, e, now, old, new := fixture(t)
	var h1, h2 cm.SignedHeader
	cjson.Unmarshal(e.Old.Signed, &h1)
	cjson.Unmarshal(e.Intermediate[0].Signed, &h2)
	attacker := set("uncommitted")
	// All attacker signatures are valid, and the header links to the old
	// block, but the old quorum committed to the old set, not attacker.
	_, badSet := signed(t, a.Network, 102, now.Add(-time.Hour), sum("uncommitted"), attacker, new, &h1, 4)
	copyE := e
	copyE.Intermediate = []Step{badSet, e.Intermediate[1]}
	if Verify(a, copyE, now) == nil {
		t.Fatal("accepted self-authenticated uncommitted set")
	}
	// Correct old set signs a different predecessor: reject the fork.
	_, fork := signed(t, a.Network, 102, now.Add(-time.Hour), sum("fork"), old, new, nil, 4)
	copyE.Intermediate = []Step{fork, e.Intermediate[1]}
	if Verify(a, copyE, now) == nil {
		t.Fatal("accepted disconnected fork")
	}
	_, minority := signed(t, a.Network, 102, now.Add(-time.Hour), sum("minority"), old, new, &h1, 2)
	copyE.Intermediate = []Step{minority, e.Intermediate[1]}
	if Verify(a, copyE, now) == nil {
		t.Fatal("accepted minority commit")
	}
	// A locally valid new proof with a wrong committed predecessor stays rejected.
	_, wrongLast := signed(t, a.Network, 104, now.Add(-time.Second), e.New.Root(ProofID), new, new, &h2, 4)
	copyE = e
	copyE.New.Signed = wrongLast.Signed
	if Verify(a, copyE, now) == nil {
		t.Fatal("accepted valid but disconnected new proof")
	}
}
