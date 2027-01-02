package main

// Offline, read-only recovery review. Encrypted chain state and the directly
// signed CometBFT last-sign record are distinct backup classes. No private
// validator key is accepted or written; only an observer mirror may be restored.
import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	ed "github.com/cometbft/cometbft/crypto/ed25519"
	cjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/libs/protoio"
	"github.com/cometbft/cometbft/privval"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	cm "github.com/cometbft/cometbft/types"
	"golang.org/x/crypto/hkdf"
)

const recoveryVersion65 = 1
const signStateMax65 = 64 << 10
const recoveryMax65 = 192 << 20

var recoveryDigest65 = regexp.MustCompile("^[a-f0-9]{64}$")
var recoveryDenied65 = errors.New("recovery evidence rejected; do not reset or start a signer")

// The operator independently records the latest chain checkpoint and stopped,
// fenced signer's actual last H/R/S and exact state-file digest. This record
// must be protected and retained separately from both backup storage areas.
type RecoveryReview65 struct {
	Version                     int
	Network, Pin, Root          string
	Height                      int64
	ValidatorPublic, SignDigest string
	SignHeight                  int64
	SignRound                   int32
	SignStep                    int8
}

func (a RecoveryReview65) valid() bool {
	return a.Version == recoveryVersion65 && a.Height > 0 && a.Height < math.MaxInt64-1 &&
		a.SignHeight >= a.Height+1 && a.SignRound >= 0 && a.SignStep >= 1 && a.SignStep <= 3 &&
		recoveryDigest65.MatchString(a.Network) && recoveryDigest65.MatchString(a.Pin) &&
		recoveryDigest65.MatchString(a.Root) && recoveryDigest65.MatchString(a.ValidatorPublic) &&
		recoveryDigest65.MatchString(a.SignDigest)
}

type RecoveryBox65 struct {
	Version          int
	Kind, Review     string
	Salt, Nonce, Box []byte
}

func sha65(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

func (a RecoveryReview65) checkRecord(r Record111) (err error) {
	defer func() {
		if recover() != nil {
			err = recoveryDenied65
		}
	}()
	if !a.valid() || r.State.Height != a.Height || root11(r.State) != a.Root || r.verify(a.Network, a.Pin) != nil {
		return recoveryDenied65
	}
	for _, member := range r.State.Members {
		if hex.EncodeToString(member.Validator) == a.ValidatorPublic {
			return nil
		}
	}
	return recoveryDenied65
}

// Sign bytes and signature are public consensus artifacts, but the mutable
// last-sign record is safety-critical. It is checked byte-for-byte against an
// independent digest, with canonical vote/proposal type, network and H/R/S.
func (a RecoveryReview65) checkSignState(r Record111, raw []byte) (err error) {
	defer func() {
		if recover() != nil {
			err = recoveryDenied65
		}
	}()
	if a.checkRecord(r) != nil || len(raw) == 0 || len(raw) > signStateMax65 || sha65(raw) != a.SignDigest {
		return recoveryDenied65
	}
	var state privval.FilePVLastSignState
	// A valid state has only H/R/S, signature and sign bytes -- never key
	// material. Reject unexpected fields before passing to CometBFT decoder.
	shape, e := uniqueObject65(raw)
	if e != nil || len(shape) != 5 {
		return recoveryDenied65
	}
	for _, k := range []string{"height", "round", "step", "signature", "signbytes"} {
		if shape[k] == nil {
			return recoveryDenied65
		}
	}
	if cjson.Unmarshal(raw, &state) != nil || state.Height != a.SignHeight || state.Round != a.SignRound || state.Step != a.SignStep || len(state.Signature) != 64 || len(state.SignBytes) == 0 || len(state.SignBytes) > signStateMax65 {
		return recoveryDenied65
	}
	pub, err := hex.DecodeString(a.ValidatorPublic)
	if err != nil || len(pub) != 32 || !ed.PubKey(pub).VerifySignature(state.SignBytes, state.Signature) {
		return recoveryDenied65
	}
	chainID := "msl6-" + a.Network[:32]
	if state.Step == 1 {
		var v pb.CanonicalProposal
		if protoio.UnmarshalDelimited(state.SignBytes, &v) != nil || v.Type != pb.ProposalType || v.ChainID != chainID || v.Height != state.Height || v.Round != int64(state.Round) {
			return recoveryDenied65
		}
		b, err := protoio.MarshalDelimited(&v)
		if err != nil || !bytes.Equal(b, state.SignBytes) {
			return recoveryDenied65
		}
	} else {
		var v pb.CanonicalVote
		want := pb.PrevoteType
		if state.Step == 3 {
			want = pb.PrecommitType
		}
		if protoio.UnmarshalDelimited(state.SignBytes, &v) != nil || v.Type != want || v.ChainID != chainID || v.Height != state.Height || v.Round != int64(state.Round) {
			return recoveryDenied65
		}
		b, err := protoio.MarshalDelimited(&v)
		if err != nil || !bytes.Equal(b, state.SignBytes) {
			return recoveryDenied65
		}
	}
	// In addition to the trusted signer anchor, enforce any known vote from
	// that validator in the signed checkpoint. A stale/lower same-height lock
	// must not be accepted just because its signature is independently valid.
	var header cm.SignedHeader
	if cjson.Unmarshal(r.Header, &header) != nil {
		return recoveryDenied65
	}
	if state.Height == header.Height {
		for _, sig := range header.Commit.Signatures {
			if !bytes.Equal(sig.ValidatorAddress, ed.PubKey(pub).Address()) || sig.BlockIDFlag == cm.BlockIDFlagAbsent {
				continue
			}
			if state.Round < header.Commit.Round || state.Round == header.Commit.Round && (state.Step < 3 || !bytes.Equal(sig.Signature, state.Signature)) {
				return recoveryDenied65
			}
		}
	}
	return nil
}

func recoveryContext65(kind string, a RecoveryReview65) []byte {
	return enc([]any{"MSL/recovery65", recoveryVersion65, kind, a})
}
func recoveryCipher65(kind string, a RecoveryReview65, key, salt []byte) (cipher.AEAD, error) {
	if (kind != "chain" && kind != "signstate") || len(key) != 32 || len(salt) != 32 || !a.valid() {
		return nil, recoveryDenied65
	}
	k := make([]byte, 32)
	defer clear(k)
	if _, e := io.ReadFull(hkdf.New(sha256.New, key, salt, recoveryContext65(kind, a)), k); e != nil {
		return nil, e
	}
	b, e := aes.NewCipher(k)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func sealRecovery65(kind string, a RecoveryReview65, key, raw []byte) (RecoveryBox65, error) {
	var box RecoveryBox65
	if len(raw) < 1 || len(raw) >= max9 || kind == "signstate" && len(raw) > signStateMax65 {
		return box, recoveryDenied65
	}
	// Compress public chain snapshots inside encryption; signstate needs no compression.
	if kind == "chain" {
		var compressed bytes.Buffer
		z := gzip.NewWriter(&compressed)
		if _, e := z.Write(raw); e != nil {
			z.Close()
			return box, e
		}
		if e := z.Close(); e != nil {
			return box, e
		}
		raw = compressed.Bytes()
	}
	box = RecoveryBox65{Version: recoveryVersion65, Kind: kind, Review: sha65(recoveryContext65(kind, a)), Salt: random(32), Nonce: random(12)}
	c, e := recoveryCipher65(kind, a, key, box.Salt)
	if e != nil {
		return RecoveryBox65{}, e
	}
	box.Box = c.Seal(nil, box.Nonce, raw, recoveryContext65(kind, a))
	return box, nil
}
func openRecovery65(kind string, a RecoveryReview65, key []byte, box RecoveryBox65) ([]byte, error) {
	if box.Version != recoveryVersion65 || box.Kind != kind || box.Review != sha65(recoveryContext65(kind, a)) || len(box.Nonce) != 12 || len(box.Box) < 16 || len(box.Box) > max9+1024 {
		return nil, recoveryDenied65
	}
	c, e := recoveryCipher65(kind, a, key, box.Salt)
	if e != nil {
		return nil, e
	}
	raw, e := c.Open(nil, box.Nonce, box.Box, recoveryContext65(kind, a))
	if e != nil {
		return nil, recoveryDenied65
	}
	if kind == "chain" {
		z, e := gzip.NewReader(bytes.NewReader(raw))
		if e != nil {
			return nil, recoveryDenied65
		}
		defer z.Close()
		raw, e = io.ReadAll(io.LimitReader(z, max9))
		if e != nil || len(raw) >= max9 {
			return nil, recoveryDenied65
		}
	} else if len(raw) > signStateMax65 {
		return nil, recoveryDenied65
	}
	return raw, nil
}

func recoveryRead65(path string, max int64, private bool) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > max || private && st.Mode().Perm()&0177 != 0 {
		return nil, recoveryDenied65
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	current, e := f.Stat()
	if e != nil || !os.SameFile(st, current) {
		return nil, recoveryDenied65
	}
	raw, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(raw)) > max {
		return nil, recoveryDenied65
	}
	return raw, nil
}
func uniqueObject65(raw []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return nil, recoveryDenied65
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		k, e := d.Token()
		name, ok := k.(string)
		if e != nil || !ok || fields[name] != nil {
			return nil, recoveryDenied65
		}
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, recoveryDenied65
		}
		fields[name] = v
	}
	if token, e = d.Token(); e != nil || token != json.Delim('}') {
		return nil, recoveryDenied65
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, recoveryDenied65
	}
	return fields, nil
}
func recoveryJSON65(path string, max int64, private bool, v any) error {
	raw, e := recoveryRead65(path, max, private)
	if e != nil {
		return e
	}
	if _, e := uniqueObject65(raw); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return recoveryDenied65
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return recoveryDenied65
	}
	return nil
}

// Require a separately staged single-file copy. A live Comet home/data
// contains databases and/or other files and is never traversed by this tool.
func stagedSign65(path string) ([]byte, error) {
	if filepath.Base(path) != "priv_validator_state.json" {
		return nil, recoveryDenied65
	}
	dir, e := parent65(path)
	if e != nil {
		return nil, e
	}
	files, e := os.ReadDir(dir)
	if e != nil || len(files) != 1 || files[0].Name() != filepath.Base(path) {
		return nil, recoveryDenied65
	}
	return recoveryRead65(path, signStateMax65, true)
}
func recoveryKey65(path string) ([]byte, error) {
	k, e := recoveryRead65(path, 32, true)
	if e != nil || len(k) != 32 {
		return nil, recoveryDenied65
	}
	return k, nil
}
func parent65(path string) (string, error) {
	dir, e := filepath.EvalSymlinks(filepath.Dir(path))
	if e != nil {
		return "", recoveryDenied65
	}
	dir, e = filepath.Abs(dir)
	if e != nil {
		return "", recoveryDenied65
	}
	st, e := os.Stat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", recoveryDenied65
	}
	return dir, nil
}
func within65(path, dir string) bool {
	rel, e := filepath.Rel(dir, path)
	return e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
func separateRecovery65(chainPath, signPath string, protected ...string) error {
	c, e := parent65(chainPath)
	if e != nil {
		return e
	}
	s, e := parent65(signPath)
	if e != nil {
		return e
	}
	if within65(c, s) || within65(s, c) {
		return recoveryDenied65
	}
	for _, p := range protected {
		actual, e := filepath.EvalSymlinks(p)
		if e != nil {
			return recoveryDenied65
		}
		actual, e = filepath.Abs(actual)
		if e != nil || within65(actual, c) || within65(actual, s) {
			return recoveryDenied65
		}
	}
	return nil
}
func recoveryTargets65(chainPath, signPath string, protected ...string) error {
	if e := separateRecovery65(chainPath, signPath, protected...); e != nil {
		return e
	}
	for _, p := range []string{chainPath, signPath} {
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			return recoveryDenied65
		}
	}
	return nil
}

// Backup the reviewed state and sign record only. Both targets are new files
// in separate protected directories; independent keys MUST be different.
func backup65(a RecoveryReview65, r Record111, raw, chainKey, signKey []byte, chainPath, signPath string) error {
	if len(chainKey) != 32 || len(signKey) != 32 || bytes.Equal(chainKey, signKey) || a.checkSignState(r, raw) != nil {
		return recoveryDenied65
	}
	if e := recoveryTargets65(chainPath, signPath); e != nil {
		return e
	}
	// Re-serialize only the verified public signed header, dropping arbitrary unknown fields.
	var header cm.SignedHeader
	if cjson.Unmarshal(r.Header, &header) != nil {
		return recoveryDenied65
	}
	canonical, e := cjson.Marshal(header)
	if e != nil {
		return e
	}
	r.Header = canonical
	cb, e := sealRecovery65("chain", a, chainKey, enc(r))
	if e != nil {
		return e
	}
	sb, e := sealRecovery65("signstate", a, signKey, raw)
	if e != nil {
		return e
	}
	// persist uses an atomic hard link and directory fsync; never overwrite.
	if e = persist(chainPath, cb); e != nil {
		return e
	}
	if e = persist(signPath, sb); e != nil {
		return e
	}
	// Do not declare success unless both independent files decrypt and verify.
	_, e = verifyPair65(a, chainKey, signKey, chainPath, signPath)
	return e
}
func verifyChain65(a RecoveryReview65, key []byte, path string) (r Record111, err error) {
	var box RecoveryBox65
	if recoveryJSON65(path, recoveryMax65, true, &box) != nil {
		return r, recoveryDenied65
	}
	raw, e := openRecovery65("chain", a, key, box)
	if e != nil {
		return r, e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || a.checkRecord(r) != nil {
		return Record111{}, recoveryDenied65
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return Record111{}, recoveryDenied65
	}
	return r, nil
}
func verifyPair65(a RecoveryReview65, chainKey, signKey []byte, chainPath, signPath string) (r Record111, err error) {
	if len(chainKey) != 32 || len(signKey) != 32 || bytes.Equal(chainKey, signKey) || separateRecovery65(chainPath, signPath) != nil {
		return r, recoveryDenied65
	}
	r, e := verifyChain65(a, chainKey, chainPath)
	if e != nil {
		return Record111{}, e
	}
	var box RecoveryBox65
	if recoveryJSON65(signPath, recoveryMax65, true, &box) != nil {
		return Record111{}, recoveryDenied65
	}
	raw, e := openRecovery65("signstate", a, signKey, box)
	if e != nil {
		return Record111{}, e
	}
	defer clear(raw)
	if a.checkSignState(r, raw) != nil {
		return Record111{}, recoveryDenied65
	}
	return r, nil
}
func restoreObserver65(a RecoveryReview65, key []byte, path, dir string) error {
	r, e := verifyChain65(a, key, path)
	if e != nil {
		return e
	}
	dest, e := parent65(dir)
	if e != nil {
		return e
	}
	source, e := parent65(path)
	if e != nil || within65(dest, source) || within65(source, dest) {
		return recoveryDenied65
	}
	// O_EXCL creation via Mkdir: never restore over an existing path.
	if e = os.Mkdir(dir, 0700); e != nil {
		return e
	}
	return publish12(dir, config12{Network: a.Network, Pin: a.Pin}, r)
}

func recoveryCLI65(args []string) error {
	if len(args) < 4 {
		return recoveryDenied65
	}
	var a RecoveryReview65
	if recoveryJSON65(args[2], 8192, true, &a) != nil || !a.valid() {
		return recoveryDenied65
	}
	switch args[1] {
	case "backup65":
		if len(args) != 10 || args[9] != "stopped-fenced" || filepath.Base(args[4]) != "priv_validator_state.json" {
			return errors.New("backup65 REVIEW SIGNED_RECORD priv_validator_state.json CHAIN_KEY SIGN_KEY NEW_CHAIN_BUNDLE NEW_SIGN_BUNDLE stopped-fenced")
		}
		if e := recoveryTargets65(args[7], args[8], args[2], args[3], args[4], args[5], args[6]); e != nil {
			return e
		}
		var r Record111
		if recoveryJSON65(args[3], max9, false, &r) != nil {
			return recoveryDenied65
		}
		raw, e := stagedSign65(args[4])
		if e != nil {
			return e
		}
		defer clear(raw)
		ck, e := recoveryKey65(args[5])
		if e != nil {
			return e
		}
		defer clear(ck)
		sk, e := recoveryKey65(args[6])
		if e != nil {
			return e
		}
		defer clear(sk)
		if e = backup65(a, r, raw, ck, sk, args[7], args[8]); e != nil {
			return e
		}
	case "verify-recovery65":
		if len(args) != 7 {
			return errors.New("verify-recovery65 REVIEW CHAIN_BUNDLE SIGN_BUNDLE CHAIN_KEY SIGN_KEY")
		}
		if e := separateRecovery65(args[3], args[4], args[2], args[5], args[6]); e != nil {
			return e
		}
		ck, e := recoveryKey65(args[5])
		if e != nil {
			return e
		}
		defer clear(ck)
		sk, e := recoveryKey65(args[6])
		if e != nil {
			return e
		}
		defer clear(sk)
		if _, e = verifyPair65(a, ck, sk, args[3], args[4]); e != nil {
			return e
		}
	case "restore-observer65":
		if len(args) != 6 {
			return errors.New("restore-observer65 REVIEW CHAIN_BUNDLE CHAIN_KEY NEW_OBSERVER_DIR")
		}
		ck, e := recoveryKey65(args[4])
		if e != nil {
			return e
		}
		defer clear(ck)
		if e = restoreObserver65(a, ck, args[3], args[5]); e != nil {
			return e
		}
	default:
		return recoveryDenied65
	}
	fmt.Printf("Verified recovery checkpoint %d root %s; no validator signing key or sign-state activation.\n", a.Height, a.Root)
	return nil
}
