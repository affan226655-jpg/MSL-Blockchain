package pinrotation

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"msl.local/executor/light6"
)

func TestRotationJSON(t *testing.T) {
	a, e, now, _, _ := fixture(t)
	ar, _ := json.Marshal(a)
	ev, _ := json.Marshal(e)
	if err := VerifyJSON(ar, ev, now); err != nil {
		t.Fatal(err)
	}
	ambiguous := strings.Replace(string(ar), "\"Version\":1", "\"Version\":1,\"Version\":1", 1)
	if VerifyJSON([]byte(ambiguous), ev, now) == nil {
		t.Fatal("duplicate anchor accepted")
	}
	ambiguous = strings.Replace(string(ev), "\"Version\":1", "\"Version\":1,\"Version\":1", 1)
	if VerifyJSON(ar, []byte(ambiguous), now) == nil {
		t.Fatal("duplicate evidence accepted")
	}
	if VerifyJSON(ar, append(ev, []byte(" {}")...), now) == nil {
		t.Fatal("trailing document accepted")
	}
	if VerifyJSON(ar, ev, now.Add(91*time.Second)) == nil {
		t.Fatal("stale evidence accepted")
	}
}

// Optional test-only public fixture for browser/WASM checks. No signing keys
// or production network information leave the test process.
func TestBrowserRotationFixture(t *testing.T) {
	path := os.Getenv("MSL_ROTATION_FIXTURE")
	if path == "" {
		t.Skip("optional browser fixture")
	}
	now := time.Now().UTC()
	net := strings.Repeat("a", 64)
	old, new := set("browser old"), set("browser new")
	p, q := proof(net, 100), proof(net, 103)
	h1, s1 := signed(t, net, 101, now.Add(-30*time.Second), p.Root(ProofID), old, old, nil, 4)
	h2, s2 := signed(t, net, 102, now.Add(-20*time.Second), sum("app102"), old, new, &h1, 4)
	h3, s3 := signed(t, net, 103, now.Add(-10*time.Second), sum("app103"), new, new, &h2, 4)
	_, s4 := signed(t, net, 104, now.Add(-time.Second), q.Root(ProofID), new, new, &h3, 4)
	p.Signed, p.Keys = s1.Signed, s1.Keys
	q.Signed, q.Keys = s4.Signed, s4.Keys
	a := Anchor{Version: 1, Network: net, OldPin: hex.EncodeToString(old.vals.Hash()), NewPin: hex.EncodeToString(new.vals.Hash()), OldHeight: 100, NewHeight: 103, OldRoot: hex.EncodeToString(p.Root(ProofID)), NewRoot: hex.EncodeToString(q.Root(ProofID))}
	e := Evidence{Version: 1, Old: p, New: q, Intermediate: []Step{s2, s3}}
	tree := &light6.Tree{}
	tree.Build()
	// New proof for any wallet bucket. All share the exact new signed root.
	paths := map[int]light6.Proof{}
	oldPaths := map[int]light6.Proof{}
	for i := 0; len(paths) < 256 && i < 100000; i++ {
		id := string(sum(string(rune(i))))
		index := light6.Index(id)
		if _, ok := paths[index]; ok {
			continue
		}
		x := tree.Path(id)
		x.Meta = q.Meta
		x.Signed = q.Signed
		x.Keys = q.Keys
		paths[index] = x
		x.Meta = p.Meta
		x.Signed = p.Signed
		x.Keys = p.Keys
		oldPaths[index] = x
	}
	if len(paths) != 256 {
		t.Fatal("incomplete bucket fixture")
	}
	raw, err := json.Marshal(map[string]any{"anchor": a, "evidence": e, "paths": paths, "oldPaths": oldPaths})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
