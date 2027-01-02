package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
)

// Explicit offline observer recovery only. The REVIEW remains independently
// held and is never taken from replicas; the current signer is never started.
const recoveryReplicaVersion66 = 1
const maxRecoveryReplicas66 = 16

var recoveryReplicaUnavailable66 = errors.New("replica path unavailable")
var recoveryReplicaName66 = regexp.MustCompile("^[A-Za-z0-9_-]{1,32}$")

type RecoveryReplica66 struct{ Name, ChainBundle, SignBundle string }
type RecoveryPlan66 struct {
	Version, MinimumValidPairs int
	Replicas                   []RecoveryReplica66
}
type recoveryPath66 struct {
	path       string
	info       os.FileInfo
	parentInfo os.FileInfo
}
type recoveryReady66 struct {
	RecoveryReplica66
	chain, sign recoveryPath66
}

// Require explicit clean absolute paths and reject symlink components even
// when a mounted replica is missing. Missing regular paths remain eligible
// to be skipped; aliasing/ambiguity is a configuration failure, not a vote.
func canonicalRecoveryPath66(path string) error {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) || path == "/" {
		return recoveryDenied65
	}
	cur := "/"
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		cur = filepath.Join(cur, component)
		info, e := os.Lstat(cur)
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return recoveryReplicaUnavailable66
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return recoveryDenied65
		}
		if cur != path && !info.IsDir() {
			return recoveryDenied65
		}
	}
	return nil
}
func inspectRecoveryPath66(path string) (recoveryPath66, error) {
	p := recoveryPath66{path: path}
	if e := canonicalRecoveryPath66(path); e != nil {
		if errors.Is(e, recoveryReplicaUnavailable66) {
			return p, nil
		}
		return p, e
	}
	info, e := os.Lstat(path)
	if e == nil {
		if !info.Mode().IsRegular() {
			return p, recoveryDenied65
		}
		// Hardlinks are not independent replica files, even if only one link
		// happens to be listed; verified backups normally have one final link.
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink != 1 {
			return p, recoveryDenied65
		}
		p.info = info
	} else if !os.IsNotExist(e) {
		return recoveryPath66{path: path}, nil
	}
	parent, e := os.Stat(filepath.Dir(path))
	if e == nil {
		if !parent.IsDir() {
			return p, recoveryDenied65
		}
		p.parentInfo = parent
	} else if !os.IsNotExist(e) {
		return recoveryPath66{path: path}, nil
	}
	return p, nil
}
func sameRecoveryPath66(a, b recoveryPath66) bool {
	return a.path == b.path || a.info != nil && b.info != nil && os.SameFile(a.info, b.info) ||
		a.parentInfo != nil && b.parentInfo != nil && os.SameFile(a.parentInfo, b.parentInfo)
}
func stableRecoveryPath66(p recoveryPath66) bool {
	if p.info == nil || p.parentInfo == nil {
		return false
	}
	if p.info.Mode().Perm()&0177 != 0 || p.parentInfo.Mode().Perm()&0077 != 0 {
		return false
	}
	q, e := inspectRecoveryPath66(p.path)
	return e == nil && q.info != nil && q.parentInfo != nil && os.SameFile(q.info, p.info) && q.info.Size() == p.info.Size() && q.info.ModTime().Equal(p.info.ModTime()) && q.info.Mode() == p.info.Mode() && os.SameFile(q.parentInfo, p.parentInfo) && q.parentInfo.Mode() == p.parentInfo.Mode()
}

// The operator's replica custody must be represented by distinct private
// directories. Path and inode checks cannot prove physical fault-domain
// independence; operators must configure separately protected storage.
func prepareRecoveryPlan66(plan RecoveryPlan66, reviewPath, planPath, chainKeyPath, signKeyPath, dest string) ([]recoveryReady66, error) {
	if plan.Version != recoveryReplicaVersion66 || len(plan.Replicas) < 2 || len(plan.Replicas) > maxRecoveryReplicas66 || plan.MinimumValidPairs < 1 || plan.MinimumValidPairs > len(plan.Replicas) {
		return nil, recoveryDenied65
	}
	protected := []string{reviewPath, planPath, chainKeyPath, signKeyPath}
	// Trust inputs must exist, be unaliased, and must not be under a replica
	// directory or output directory. Key files only: no validator material.
	for i, p := range protected {
		if e := canonicalRecoveryPath66(p); e != nil {
			return nil, e
		}
		fi, e := os.Lstat(p)
		if e != nil || !fi.Mode().IsRegular() {
			return nil, recoveryDenied65
		}
		for _, q := range protected[:i] {
			other, e := os.Lstat(q)
			if e != nil || os.SameFile(fi, other) {
				return nil, recoveryDenied65
			}
		}
	}
	if e := canonicalRecoveryPath66(dest); e != nil {
		return nil, e
	}
	if _, e := os.Lstat(dest); !os.IsNotExist(e) {
		return nil, recoveryDenied65
	}
	dp, e := parent65(dest)
	if e != nil {
		return nil, e
	}
	dInfo, e := os.Stat(dp)
	if e != nil {
		return nil, recoveryDenied65
	}

	var seen []recoveryPath66
	labels := map[string]bool{}
	var ready []recoveryReady66
	for _, r := range plan.Replicas {
		if !recoveryReplicaName66.MatchString(r.Name) || labels[r.Name] {
			return nil, recoveryDenied65
		}
		labels[r.Name] = true
		c, e := inspectRecoveryPath66(r.ChainBundle)
		if e != nil {
			return nil, e
		}
		s, e := inspectRecoveryPath66(r.SignBundle)
		if e != nil {
			return nil, e
		}
		for _, p := range []recoveryPath66{c, s} {
			dir := filepath.Dir(p.path)
			if within65(dp, dir) || within65(dir, dp) || p.parentInfo != nil && os.SameFile(dInfo, p.parentInfo) {
				return nil, recoveryDenied65
			}
			for _, pro := range protected {
				if within65(pro, dir) {
					return nil, recoveryDenied65
				}
				fi, e := os.Lstat(pro)
				if e != nil || p.info != nil && os.SameFile(p.info, fi) {
					return nil, recoveryDenied65
				}
				parentInfo, e := os.Stat(filepath.Dir(pro))
				if e != nil || p.parentInfo != nil && os.SameFile(p.parentInfo, parentInfo) {
					return nil, recoveryDenied65
				}
			}
			for _, q := range seen {
				other := filepath.Dir(q.path)
				if sameRecoveryPath66(p, q) || within65(dir, other) || within65(other, dir) {
					return nil, recoveryDenied65
				}
			}
			seen = append(seen, p)
		}
		ready = append(ready, recoveryReady66{RecoveryReplica66: r, chain: c, sign: s})
	}
	for _, p := range protected {
		// Never place the observer in a directory containing backup keys or
		// independent trusted inputs, nor inside any such protected parent.
		parent := filepath.Dir(p)
		parentInfo, e := os.Stat(parent)
		if e != nil {
			return nil, recoveryDenied65
		}
		if within65(dp, parent) || within65(parent, dp) || os.SameFile(dInfo, parentInfo) {
			return nil, recoveryDenied65
		}
	}
	return ready, nil
}

type recoveryIdentity66 struct {
	State, Founding, Block, PartSet string
}

func identifyRecovery66(r Record111) (recoveryIdentity66, error) {
	var h cm.SignedHeader
	if cjson.Unmarshal(r.Header, &h) != nil || h.Header == nil || h.Commit == nil {
		return recoveryIdentity66{}, recoveryDenied65
	}
	// Different valid commit signature subsets can exist for one block;
	// identity is the signed block and part-set commitment, not serialization
	// of the quorum signature list.
	return recoveryIdentity66{State: hash(r.State), Founding: hash(r.Founding), Block: h.Commit.BlockID.Hash.String(), PartSet: hash(h.Commit.BlockID.PartSetHeader)}, nil
}

func restoreFailover66(a RecoveryReview65, ready []recoveryReady66, minimum int, ck, sk []byte, dest string) error {
	if !a.valid() || len(ck) != 32 || len(sk) != 32 || bytes.Equal(ck, sk) || minimum < 1 || minimum > len(ready) {
		return recoveryDenied65
	}
	var selected Record111
	var identity recoveryIdentity66
	var selectedName string
	valid := 0
	for _, r := range ready {
		if !stableRecoveryPath66(r.chain) || !stableRecoveryPath66(r.sign) {
			fmt.Printf("Replica %s unavailable or changed; skipped.\n", r.Name)
			continue
		}
		record, e := verifyPair65(a, ck, sk, r.ChainBundle, r.SignBundle)
		if e != nil || !stableRecoveryPath66(r.chain) || !stableRecoveryPath66(r.sign) {
			fmt.Printf("Replica %s failed signed checkpoint/sign-state verification; skipped.\n", r.Name)
			continue
		}
		id, e := identifyRecovery66(record)
		if e != nil {
			return recoveryDenied65
		}
		if valid == 0 {
			selected = record
			identity = id
			selectedName = r.Name
		} else if id != identity {
			return errors.New("conflicting valid signed replica checkpoints; stop and review, no observer published")
		}
		valid++
		fmt.Printf("Replica %s passed complete encrypted pair verification.\n", r.Name)
	}
	if valid < minimum {
		return fmt.Errorf("only %d valid independent replica pairs; require %d; no observer published", valid, minimum)
	}
	// Never re-read the chosen replica after verification. Restore exactly the
	// selected immutable in-memory record to a new observer path only.
	if e := os.Mkdir(dest, 0700); e != nil {
		return e
	}
	conf := config12{Network: a.Network, Pin: a.Pin}
	if e := publish12(dest, conf, selected); e != nil {
		return e
	}
	reopened, e := current12(dest, conf)
	if e != nil || a.checkRecord(reopened) != nil {
		return recoveryDenied65
	}
	post, e := identifyRecovery66(reopened)
	if e != nil || post != identity {
		return recoveryDenied65
	}
	fmt.Printf("Verified observer recovery: %d/%d replica pairs, selected %s, height %d, root %s. No signer state or key restored.\n", valid, len(ready), selectedName, a.Height, a.Root)
	return nil
}

func recoveryCLI66(args []string) error {
	if len(args) != 7 || args[1] != "failover-observer66" {
		return errors.New("failover-observer66 REVIEW PLAN CHAIN_BACKUP_KEY SIGNSTATE_BACKUP_KEY NEW_OBSERVER_DIR")
	}
	reviewRaw, e := recoveryRead65(args[2], 8192, true)
	if e != nil {
		return recoveryDenied65
	}
	reviewFields, e := uniqueObject65(reviewRaw)
	if e != nil || len(reviewFields) != 10 {
		return recoveryDenied65
	}
	for _, k := range []string{"Version", "Network", "Pin", "Root", "Height", "ValidatorPublic", "SignDigest", "SignHeight", "SignRound", "SignStep"} {
		if reviewFields[k] == nil {
			return recoveryDenied65
		}
	}
	var a RecoveryReview65
	if json.Unmarshal(reviewRaw, &a) != nil || !a.valid() {
		return recoveryDenied65
	}
	raw, e := recoveryRead65(args[3], 128<<10, true)
	if e != nil {
		return e
	}
	fields, e := uniqueObject65(raw)
	if e != nil || len(fields) != 3 || fields["Version"] == nil || fields["MinimumValidPairs"] == nil || fields["Replicas"] == nil {
		return recoveryDenied65
	}
	var plan RecoveryPlan66
	if json.Unmarshal(raw, &plan) != nil {
		return recoveryDenied65
	}
	var entries []json.RawMessage
	if json.Unmarshal(fields["Replicas"], &entries) != nil || len(entries) != len(plan.Replicas) {
		return recoveryDenied65
	}
	for _, entry := range entries {
		m, e := uniqueObject65(entry)
		if e != nil || len(m) != 3 || m["Name"] == nil || m["ChainBundle"] == nil || m["SignBundle"] == nil {
			return recoveryDenied65
		}
	}
	ready, e := prepareRecoveryPlan66(plan, args[2], args[3], args[4], args[5], args[6])
	if e != nil {
		return e
	}
	ck, e := recoveryKey65(args[4])
	if e != nil {
		return e
	}
	defer clear(ck)
	sk, e := recoveryKey65(args[5])
	if e != nil {
		return e
	}
	defer clear(sk)
	return restoreFailover66(a, ready, plan.MinimumValidPairs, ck, sk, args[6])
}
