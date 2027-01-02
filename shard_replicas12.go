package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

// This optional observer-only archive writes each partition independently to
// preconfigured replica roots. It does not create a new ledger or signer.
type replicaConfig12 struct {
	Network, Pin string
	Roots        [][]string // at least two private directories per shard; may be mounted remote storage
}
type replicaManifest12 struct {
	Height   int64
	Root     string
	Metadata Record111
	Parts    []string
}

func replicaRoots12(c replicaConfig12, n int, live bool) error {
	if n < 1 || n > 8 || n&(n-1) != 0 || len(c.Roots) != n || len(c.Network) != 64 || len(c.Pin) != 64 {
		return denied
	}
	for _, v := range []string{c.Network, c.Pin} {
		for _, x := range v {
			if !((x >= 'a' && x <= 'f') || (x >= '0' && x <= '9')) {
				return denied
			}
		}
	}
	for _, roots := range c.Roots {
		if len(roots) < 2 || len(roots) > 8 {
			return denied
		}
		var infos []os.FileInfo
		seen := map[string]bool{}
		for _, root := range roots {
			if !filepath.IsAbs(root) || filepath.Clean(root) != root || seen[root] {
				return denied
			}
			seen[root] = true
			real, e := filepath.EvalSymlinks(root)
			if e != nil {
				if live {
					return e
				}
				continue
			}
			if real != root {
				return denied
			}
			info, e := os.Stat(root)
			if e != nil {
				if live {
					return e
				}
				continue
			}
			if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
				return denied
			}
			for _, previous := range infos {
				if os.SameFile(previous, info) {
					return denied
				}
			}
			infos = append(infos, info)
		}
	}
	return nil
}
func replicaFile12(root, network, digest string, lane int) string {
	return filepath.Join(root, fmt.Sprintf("msl-shard-%s-%d-%s.json", network, lane, digest))
}
func replicaRead12(file string, to any, remaining *int64) error {
	info, e := os.Lstat(file)
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() <= 0 || info.Size() > *remaining {
		return denied
	}
	f, e := os.Open(file)
	if e != nil {
		return e
	}
	defer f.Close()
	check, e := f.Stat()
	if e != nil || !os.SameFile(info, check) {
		return denied
	}
	raw, e := io.ReadAll(io.LimitReader(f, *remaining+1))
	if e != nil || int64(len(raw)) > *remaining || int64(len(raw)) != info.Size() {
		return denied
	}
	*remaining -= int64(len(raw))
	return json.Unmarshal(raw, to)
}

func writeReplicas12(r Record111, c replicaConfig12, output string) error {
	if r.verify(c.Network, c.Pin) != nil {
		return denied
	}
	parts, e := partition12(r.State)
	if e != nil {
		return e
	}
	if e = replicaRoots12(c, len(parts), true); e != nil {
		return e
	}
	m := replicaManifest12{Height: r.State.Height, Root: root11(r.State), Metadata: r}
	m.Metadata.State.Ledger.Accounts = nil
	for lane, part := range parts {
		digest := hash(part)
		m.Parts = append(m.Parts, digest)
		for _, root := range c.Roots[lane] {
			file := replicaFile12(root, c.Network, digest, lane)
			if _, e = os.Lstat(file); os.IsNotExist(e) {
				if e = persist(file, part); e != nil {
					return e
				}
			} else if e != nil {
				return e
			}
			var got map[string]Account
			budget := int64(max9)
			if e = replicaRead12(file, &got, &budget); e != nil || hash(got) != digest {
				return denied
			}
		}
	}
	// Verify the full signed target before creating the newly named manifest.
	if _, e = readReplicas12(m, c, m.Height, m.Root); e != nil {
		return e
	}
	return persist(output, m)
}

func readReplicas12(m replicaManifest12, c replicaConfig12, expectedHeight int64, expectedRoot string) (r Record111, e error) {
	defer func() {
		if recover() != nil {
			r = Record111{}
			e = denied
		}
	}()
	if expectedHeight <= 0 || m.Height != expectedHeight || m.Root != expectedRoot || len(expectedRoot) != 64 {
		return r, denied
	}
	r = m.Metadata
	if r.State.Height != m.Height || r.State.Plan == nil || r.State.Ledger.Accounts != nil || len(m.Parts) != r.State.Plan.Count {
		return r, denied
	}
	if replicaRoots12(c, len(m.Parts), false) != nil {
		return r, denied
	}
	r.State.Ledger.Accounts = map[string]Account{}
	budget := int64(max9)
	for lane, digest := range m.Parts {
		if len(digest) != 64 {
			return r, denied
		}
		// Only use canonical hex in filenames, even with an untrusted manifest.
		for _, x := range digest {
			if !((x >= 'a' && x <= 'f') || (x >= '0' && x <= '9')) {
				return r, denied
			}
		}
		found := false
		for _, root := range c.Roots[lane] {
			var part map[string]Account
			remain := budget
			if replicaRead12(replicaFile12(root, c.Network, digest, lane), &part, &remain) != nil || hash(part) != digest {
				continue
			}
			for id, a := range part {
				if lane11(id, len(m.Parts)) != lane {
					return r, denied
				}
				if _, ok := r.State.Ledger.Accounts[id]; ok {
					return r, denied
				}
				r.State.Ledger.Accounts[id] = a
			}
			budget = remain
			found = true
			break
		}
		if !found {
			return r, denied
		}
	}
	if root11(r.State) != expectedRoot || r.verify(c.Network, c.Pin) != nil {
		return r, denied
	}
	return r, nil
}

// advanceReplicas12 publishes a NEW immutable manifest. The caller must pin
// the trusted base externally; the target signature is verified using the same
// independently pinned validator set. No validator or consensus state is written.
func advanceReplicas12(base replicaManifest12, old, target replicaConfig12, h int64, root string, u update12, output string) error {
	if old.Network != target.Network || old.Pin != target.Pin {
		return denied
	}
	// Refuse replacing a manifest, even if it describes the same state.
	if _, e := os.Lstat(output); !os.IsNotExist(e) {
		return denied
	}
	from, e := readReplicas12(base, old, h, root)
	if e != nil {
		return e
	}
	to, e := u.verified(from, config12{Network: old.Network, Pin: old.Pin})
	if e != nil || to.State.Height <= from.State.Height {
		return denied
	}
	// Require the canonical patch emitted by delta12. This rejects redundant,
	// conflicting or duplicated removal entries even when the final root matches.
	var canonical Delta11
	if u.Full {
		canonical = Delta11{Base: root, From: h, State: to.State}
	} else {
		canonical = delta11(from.State, to.State)
	}
	if !bytes.Equal(enc(canonical), enc(u.Patch)) {
		return denied
	}
	// Content-addressed writes already reuse every present, verified partition,
	// repair absent copies from the authenticated target, fail on conflicting
	// copies, and publish only after reconstructing the full signed target.
	return writeReplicas12(to, target, output)
}

func replicaCLI12(args []string) error {
	if args[1] == "replicate-delta12" {
		if len(args) != 9 {
			return fmt.Errorf("replicate-delta12 OLD_MANIFEST OLD_CONFIG OLD_HEIGHT OLD_ROOT SIGNED_UPDATE TARGET_CONFIG NEW_MANIFEST")
		}
		var base replicaManifest12
		var old, target replicaConfig12
		var update update12
		for _, in := range []struct {
			path string
			to   any
		}{{args[2], &base}, {args[3], &old}, {args[6], &update}, {args[7], &target}} {
			budget := int64(max9)
			if e := replicaRead12(in.path, in.to, &budget); e != nil {
				return e
			}
		}
		h, e := strconv.ParseInt(args[4], 10, 64)
		if e != nil {
			return e
		}
		return advanceReplicas12(base, old, target, h, args[5], update, args[8])
	}

	if args[1] == "replicate-shards12" {
		if len(args) != 5 {
			return fmt.Errorf("replicate-shards12 SIGNED_RECORD CONFIG NEW_MANIFEST")
		}
		var c replicaConfig12
		var r Record111
		if e := read(args[3], &c); e != nil {
			return e
		}
		if e := read(args[2], &r); e != nil {
			return e
		}
		return writeReplicas12(r, c, args[4])
	}
	if len(args) != 7 {
		return fmt.Errorf("verify-replicas12 MANIFEST CONFIG EXPECTED_HEIGHT EXPECTED_ROOT NEW_SIGNED_RECORD")
	}
	var c replicaConfig12
	var m replicaManifest12
	if e := read(args[3], &c); e != nil {
		return e
	}
	if e := read(args[2], &m); e != nil {
		return e
	}
	height, e := strconv.ParseInt(args[4], 10, 64)
	if e != nil {
		return e
	}
	r, e := readReplicas12(m, c, height, args[5])
	if e != nil {
		return e
	}
	return persist(args[6], r)
}
