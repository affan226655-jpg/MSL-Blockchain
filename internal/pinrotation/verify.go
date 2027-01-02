// Package pinrotation verifies an operator-supplied, continuous signed
// checkpoint history without changing any validator pin or persistent state.
package pinrotation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"time"

	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"msl.local/executor/light6"
)

const (
	Version  = 1
	MaxSteps = 2048
	ProofID  = "p5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

var digest = regexp.MustCompile("^[a-f0-9]{64}$")

// Anchor is independently obtained from reviewed operator records, not an
// untrusted evidence provider. Heights refer to application state, not the
// CometBFT header (which signs the preceding application state).
type Anchor struct {
	Version                                   int
	Network, OldPin, NewPin, OldRoot, NewRoot string
	OldHeight, NewHeight                      int64
}

// Step is one intermediate signed CometBFT header and its complete set of
// public validator keys. No private key is read or accepted.
type Step struct {
	Signed json.RawMessage
	Keys   [][]byte
}
type Evidence struct {
	Version      int
	Old, New     light6.Proof
	Intermediate []Step
}

// Verify requires exact independently trusted endpoints and every intervening
// commit in order. An old pinned quorum authenticates the next validator set
// through NextValidatorsHash; only that set may authenticate its successor.
// A pair of independently valid proofs alone is NOT transition evidence.
// The old proof is historical; the newest proof must satisfy the normal
// live-proof freshness rule. Nothing here mutates or automatically trusts a pin.
func Verify(a Anchor, e Evidence, now time.Time) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("invalid transition evidence")
		}
	}()
	if a.Version != Version || e.Version != Version ||
		!digest.MatchString(a.Network) || !digest.MatchString(a.OldPin) ||
		!digest.MatchString(a.NewPin) || a.OldPin == a.NewPin ||
		!digest.MatchString(a.OldRoot) || !digest.MatchString(a.NewRoot) ||
		a.OldHeight < 1 || a.NewHeight <= a.OldHeight || a.NewHeight >= math.MaxInt64-1 ||
		a.NewHeight-a.OldHeight > MaxSteps || int64(len(e.Intermediate)) != a.NewHeight-a.OldHeight-1 {
		return errors.New("invalid reviewed anchors or incomplete transition")
	}
	if e.Old.Meta.Height != a.OldHeight || e.New.Meta.Height != a.NewHeight ||
		hex.EncodeToString(e.Old.Root(ProofID)) != a.OldRoot || hex.EncodeToString(e.New.Root(ProofID)) != a.NewRoot {
		return errors.New("proof does not match reviewed checkpoint")
	}
	chainID := "msl6-" + a.Network[:32]
	old, err := header(chainID, Step{e.Old.Signed, e.Old.Keys})
	if err != nil {
		return errors.New("old signed checkpoint rejected")
	}
	// Historical verification uses the signed timestamp solely for the old
	// endpoint. It remains bound to the independent pin, network, root and height.
	if _, err := e.Old.Verify(a.Network, a.OldPin, ProofID, a.OldHeight, old.Time); err != nil {
		return errors.New("old checkpoint proof rejected")
	}
	if _, err := e.New.Verify(a.Network, a.NewPin, ProofID, a.NewHeight, now); err != nil {
		return errors.New("new checkpoint proof rejected or stale")
	}
	prev := old
	steps := append(append([]Step(nil), e.Intermediate...), Step{e.New.Signed, e.New.Keys})
	for i, s := range steps {
		h, err := header(chainID, s)
		if err != nil || h.Height != prev.Height+1 ||
			!h.LastBlockID.Equals(prev.Commit.BlockID) ||
			!bytes.Equal(h.LastCommitHash, prev.Commit.Hash()) ||
			!bytes.Equal(prev.NextValidatorsHash, h.ValidatorsHash) ||
			!h.Time.After(prev.Time) {
			return fmt.Errorf("signed continuity rejected at step %d", i+1)
		}
		prev = h
	}
	if prev.Height != a.NewHeight+1 || hex.EncodeToString(prev.AppHash) != a.NewRoot ||
		hex.EncodeToString(prev.ValidatorsHash) != a.NewPin {
		return errors.New("transition endpoint mismatch")
	}
	return nil
}

func header(chainID string, s Step) (cm.SignedHeader, error) {
	var h cm.SignedHeader
	vals := light6.Set(s.Keys)
	if vals == nil || cjson.Unmarshal(s.Signed, &h) != nil ||
		h.ValidateBasic(chainID) != nil || !bytes.Equal(vals.Hash(), h.ValidatorsHash) ||
		len(h.NextValidatorsHash) != 32 || len(h.AppHash) != 32 ||
		vals.VerifyCommitLightAllSignatures(chainID, h.Commit.BlockID, h.Height, h.Commit) != nil {
		return h, errors.New("invalid signed header")
	}
	return h, nil
}
