package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"golang.org/x/crypto/nacl/box"
	"maps"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
)

func TestShadow38(t *testing.T) {
	for n := 4; n <= 32; n++ {
		ids, e := draw38(n, quor(n))
		if e != nil || len(ids) != quor(n) {
			t.Fatal(n)
		}
		slices.Sort(ids)
		if ids[0] < 0 || ids[len(ids)-1] >= n || len(slices.Compact(ids)) != quor(n) {
			t.Fatal("draw")
		}
	}
	var r Record111
	must(read("evidence/block140.json", &r))
	out, e := shadow38(r, network111, pin111)
	if e != nil || !out.ShadowOnly || out.Height != 141 {
		t.Fatal(out, e)
	}
	if _, e = shadow38(r, network111, hash("other")); e == nil {
		t.Fatal("bad pin")
	}
	r.Header = nil
	if _, e = shadow38(r, network111, pin111); e == nil {
		t.Fatal("unsigned")
	}
}
func TestMonitor38(t *testing.T) {
	s, _, _ := fixture7()
	var d detector38
	for i := 0; i < 64; i++ {
		n := s
		n.Height++
		n.Reg.Stats = maps.Clone(s.Reg.Stats)
		if n.Reg.Stats == nil {
			n.Reg.Stats = map[string]Record7{}
		}
		for j, m := range n.Members {
			v := n.Reg.Stats[m.Account]
			v.Total++
			if i < 58 || j > 1 {
				v.Signed++
			}
			n.Reg.Stats[m.Account] = v
		}
		d.observe(s, n)
		s = n
		if i == 55 && len(d.findings(s.Members)) != 0 {
			t.Fatal("healthy")
		}
	}
	if len(d.findings(s.Members)) != 3 {
		t.Fatal(d.findings(s.Members))
	}
	a := App5{state: s, detector: d}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/v38/monitor", nil))
	if !bytes.Contains(w.Body.Bytes(), []byte("correlated_misses")) {
		t.Fatal(w.Body)
	}
	n := s
	n.Height++
	n.Version++
	d.observe(s, n)
	if d.Samples != 0 {
		t.Fatal("roster")
	}
}
func TestPIN38(t *testing.T) {
	p := t.TempDir() + "/pin"
	must(os.WriteFile(p, []byte("test-only"), 0600))
	if _, e := readPIN38(p); e != nil {
		t.Fatal(e)
	}
	must(os.Symlink(p, p+".link"))
	if _, e := readPIN38(p + ".link"); e == nil {
		t.Fatal("symlink")
	}
	must(os.Chmod(p, 0644))
	if _, e := readPIN38(p); e == nil {
		t.Fatal("permissions")
	}
}
func TestAdmission38(t *testing.T) {
	s, k, m := livePo(t)
	r := &Reviewers38{Required: 3}
	var secrets []ed25519.PrivateKey
	for range 4 {
		pub, priv, e := ed25519.GenerateKey(nil)
		must(e)
		secrets = append(secrets, priv)
		r.Keys = append(r.Keys, pub)
	}
	slices.SortFunc(r.Keys, bytes.Compare)
	if !r.valid() {
		t.Fatal("policy")
	}
	s.PoES.Policy.Reviewers = r
	s.Height = 255
	s.Reg.Queue = map[string]Candidate7{hash(m): {Member: m, Last: s.Reg.Now, Start: s.Reg.Now - 100*poDay, Count: 9999}}
	c := Change5{Epoch: s.Version, Member: m, Add: true, Review: hash("owner")}
	if _, _, e := s.apply(sign7(s, k, c), 256); e == nil {
		t.Fatal("missing")
	}
	a := Admission38{Sequence: s.PoES.Sequence, Candidate: hash(m), Owner: c.Review, Identity: hash("entity"), From: 250, Until: 260}
	c.Admission = &a
	sign := func(net string) {
		a.Votes = nil
		for _, priv := range secrets[:3] {
			a.Votes = append(a.Votes, Ballot5{priv.Public().(ed25519.PublicKey), ed25519.Sign(priv, a.message(net))})
		}
	}
	sign("other")
	if s.admit38(c, 256) {
		t.Fatal("domain")
	}
	sign(s.Network)
	if s.admit38(c, 261) {
		t.Fatal("expiry")
	}
	a.Votes[1] = a.Votes[0]
	if s.admit38(c, 256) {
		t.Fatal("duplicate")
	}
	sign(s.Network)
	n, _, e := s.apply(sign7(s, k, c), 256)
	if e != nil || n.PoES.Operators[m.Account].Identity != a.Identity {
		t.Fatal("approval", e)
	}
	s.PoES.Operators[s.Members[0].Account].Identity = a.Identity
	if s.admit38(c, 256) {
		t.Fatal("reused identity")
	}
}
func TestInvitations38(t *testing.T) {
	var rec Record111
	must(read("evidence/block140.json", &rec))
	s := rec.State
	pub, key, e := box.GenerateKey(rand.Reader)
	must(e)
	r := Roster38{s.Network, root11(s), s.Height, pub[:], map[string][]byte{}}
	secrets := map[string][]byte{}
	for _, m := range s.Members {
		pk, sk, e := box.GenerateKey(rand.Reader)
		must(e)
		r.Participants[m.Account] = pk[:]
		secrets[m.Account] = sk[:]
	}
	p, e := r.invite(s, key[:])
	if e != nil {
		t.Fatal(e)
	}
	n := 0
	for id, k := range secrets {
		active, e := r.open(s, p, id, k)
		if e != nil || len(p.Mail[id]) != 105 {
			t.Fatal("envelope", e)
		}
		if active {
			n++
		}
		if _, e = r.open(s, p, id, key[:]); e == nil {
			t.Fatal("wrong key")
		}
		p.Mail[id][50] ^= 1
		if _, e = r.open(s, p, id, k); e == nil {
			t.Fatal("tampering")
		}
		p.Mail[id][50] ^= 1
	}
	if n != quor(len(s.Members)) {
		t.Fatal("sample size")
	}
	r.Height++
	if _, e = r.invite(s, key[:]); e == nil {
		t.Fatal("checkpoint")
	}
}
func TestReviewerPolicy38(t *testing.T) {
	s, k, _ := fixture7()
	r := &Reviewers38{Required: 3}
	for range 4 {
		pk, _, err := ed25519.GenerateKey(nil)
		must(err)
		r.Keys = append(r.Keys, pk)
	}
	slices.SortFunc(r.Keys, bytes.Compare)
	q := poPlan(s, k)
	q.Policy.Reviewers = r
	if _, _, e := s.proposePo(q); e == nil {
		t.Fatal("unsigned reviewer change")
	}
	q.Votes = nil
	for i := range quor(len(s.Members)) {
		q.Votes = append(q.Votes, Ballot5{s.Members[i].Admin, k[i].sign(q.message(s.Network))})
	}
	n, _, e := s.apply(enc(Item5{PoES: &q}), 1)
	if e != nil {
		t.Fatal(e)
	}
	for i := 1; i <= 192; i++ {
		n = step8(t, n, int64(i)*86400)
	}
	if n.PoES.Policy.Reviewers == nil || !n.PoES.Policy.Reviewers.valid() {
		t.Fatal("activation")
	}
	raw, e := encode9(n, 3)
	must(e)
	var v Snapshot5
	must(decode9(raw, &v))
	if root11(v) != root11(n) {
		t.Fatal("policy persistence")
	}
	r.Required = 2
	if r.valid() {
		t.Fatal("weak quorum")
	}
	r.Required = 3
	r.Keys[0] = r.Keys[1]
	if r.valid() {
		t.Fatal("duplicate reviewers")
	}
}
