package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// The committed policy schedule is the only way to activate the fallback.
func TestFullRosterGovernance11(t *testing.T) {
	l := newLab15()
	s := l.s
	q := poPlan(s, l.admins)
	if bytes.Contains(enc(q.Policy), []byte("FullRosterPrepare11")) ||
		bytes.Contains(enc(Cert11{Revision: 1}), []byte("FullRoster")) {
		t.Fatal("new options alter legacy wire encoding")
	}
	if s.fullPrepare11() {
		t.Fatal("default enabled")
	}
	q.Policy.FullRosterPrepare11 = true
	// Existing signatures bind the false/omitted option.
	if _, _, e := s.apply(enc(Item5{PoES: &q}), 1); e == nil {
		t.Fatal("old policy signatures authorize new option")
	}
	q.Votes = nil
	for i := range quor(len(s.Members)) {
		q.Votes = append(q.Votes, Ballot5{s.Members[i].Admin, l.admins[i].sign(q.message(s.Network))})
	}
	weak := q
	weak.Votes = weak.Votes[:len(weak.Votes)-1]
	if _, _, e := s.apply(enc(Item5{PoES: &weak}), 1); e == nil {
		t.Fatal("weak governance quorum")
	}
	next, _, e := s.apply(enc(Item5{PoES: &q}), 1)
	if e != nil || next.fullPrepare11() || s.fullPrepare11() {
		t.Fatal("early or failed schedule", e)
	}
	for h := int64(1); h <= q.At; h++ {
		next = step8(t, next, h*86400)
		if next.fullPrepare11() != (h == q.At) {
			t.Fatal("wrong activation boundary", h)
		}
	}
	if next.Network != s.Network || next.PoES.Sequence != 1 {
		t.Fatal("identity or policy sequence changed unexpectedly")
	}
	// Opt-out is also governed, not an environment or runtime toggle.
	off := q
	off.Sequence = 2
	off.At = q.At + 3*poEpoch
	off.Policy.FullRosterPrepare11 = false
	off.Votes = nil
	for i := range quor(len(next.Members)) {
		off.Votes = append(off.Votes, Ballot5{next.Members[i].Admin, l.admins[i].sign(off.message(next.Network))})
	}
	next, _, e = next.apply(enc(Item5{PoES: &off}), next.Height+1)
	if e != nil || !next.fullPrepare11() {
		t.Fatal("early or failed opt-out", e)
	}
	for h := next.Height + 1; h <= off.At; h++ {
		next = step8(t, next, h*86400)
		if next.fullPrepare11() != (h < off.At) {
			t.Fatal("wrong opt-out boundary", h)
		}
	}
}

func fullFixture11(t *testing.T) (Snapshot5, []ed25519.PrivateKey, Item5) {
	t.Helper()
	s := Snapshot5{Network: hash("full-roster fixture"), Plan: &Plan11{Count: 4, Revision: 1}}
	var keys []ed25519.PrivateKey
	for range 8 {
		pub, sk, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		keys = append(keys, sk)
		s.Members = append(s.Members, Founder{Duty: pub})
	}
	pub, sk, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	other := random(32)
	other[0] = pub[0] ^ 1 // deterministic cross-lane payment under both 2 and 4 lane plans
	tx := Transfer{From: b64(pub), To: b64(other), Nonce: new(uint64), Value: "125", Fee: "100"}
	tx.Signature = hex.EncodeToString(ed25519.Sign(sk, body(s.Network, tx)))
	s.Ledger = initial(Genesis{Wallets: []string{tx.From}})
	s.Ledger.Shards = 4
	s.PoES = &PoState{Since: 1, Sequence: 1, Policy: PoPolicy{FullRosterPrepare11: true}}
	return s, keys, Item5{Transfer: &tx}
}

func fullVotes11(s Snapshot5, m Item5, keys []ed25519.PrivateKey) Item5 {
	m.Certificate = &Cert11{Revision: s.Plan.Revision, FullRoster: true}
	for _, key := range keys {
		m.Certificate.Votes = append(m.Certificate.Votes, Ballot5{key[32:], ed25519.Sign(key, s.messageFull11(m))})
	}
	return m
}

func TestFullRosterCertificateSafety11(t *testing.T) {
	s, keys, unsigned := fullFixture11(t)
	_, required, ok := s.fullRoster11(unsigned)
	if !ok || required != 6 {
		t.Fatal("incorrect strict roster threshold", required)
	}
	m := fullVotes11(s, unsigned, keys[:6])
	if !s.check11(m) || !bytes.Equal(s.message11(m), enc([]any{"MSL11/prepare", s.Network, s.Version, s.Plan.Revision, s.Plan.Count, unsigned})) {
		t.Fatal("valid certificate or legacy message compatibility")
	}
	bad := fullVotes11(s, unsigned, keys[:5])
	if s.check11(bad) {
		t.Fatal("insufficient votes")
	}
	if _, n := s.batch6([][]byte{enc(bad), enc(m)}, 1); n != 0 {
		t.Fatal("batch bypass")
	}
	bad = fullVotes11(s, unsigned, keys[:5])
	bad.Certificate.Votes = append(bad.Certificate.Votes, bad.Certificate.Votes[0])
	if s.check11(bad) {
		t.Fatal("duplicate vote")
	}
	bad = fullVotes11(s, unsigned, keys[:5])
	_, outsider, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	bad.Certificate.Votes = append(bad.Certificate.Votes, Ballot5{outsider[32:], ed25519.Sign(outsider, s.messageFull11(bad))})
	if s.check11(bad) {
		t.Fatal("outsider vote")
	}
	bad = fullVotes11(s, unsigned, keys[:6])
	bad.Certificate.Votes[0].Signature = ed25519.Sign(keys[0], s.message11(bad))
	if s.check11(bad) {
		t.Fatal("cross-domain vote")
	}
	bad = fullVotes11(s, unsigned, keys[:6])
	changed := *unsigned.Transfer
	changed.Value = "126"
	bad.Transfer = &changed
	if s.check11(bad) {
		t.Fatal("body substitution")
	}
	disabled := s
	disabled.PoES = nil
	if disabled.check11(m) {
		t.Fatal("full certificate accepted without policy")
	}
	stale := s
	po := *s.PoES
	po.Sequence++
	stale.PoES = &po
	if stale.check11(m) {
		t.Fatal("old policy vote")
	}
	stale = s
	plan := *s.Plan
	plan.Revision++
	stale.Plan = &plan
	if stale.check11(m) {
		t.Fatal("old revision")
	}
	// A 4-node cross-lane payment previously required two votes in each
	// of the two committees. No lowering the total to three on rounding.
	small := s
	small.Members = s.Members[:4]
	p := *s.Plan
	p.Count = 2
	small.Plan = &p
	if _, req, valid := small.fullRoster11(unsigned); !valid || req != 4 {
		t.Fatal("cross-lane threshold lowered", req)
	}
	if small.check11(fullVotes11(small, unsigned, keys[:3])) {
		t.Fatal("rounding-sensitive quorum reduction")
	}
	// Same-lane sender/destination requires exactly one affected group;
	// repeated lanes must not double count the original threshold.
	same := unsigned
	tx := *unsigned.Transfer
	tx.To = tx.From
	same.Transfer = &tx
	if _, req, valid := small.fullRoster11(same); !valid || req != 3 {
		t.Fatal("duplicate lane counted twice", req)
	}
	before := hash(s)
	next, _, e := s.apply(enc(m), 1)
	if e != nil || account(next.Ledger, m.Transfer.To).Balance != "125" || hash(s) != before {
		t.Fatal("atomic verified payment", e)
	}
	if _, _, e = next.apply(enc(m), 2); e == nil {
		t.Fatal("replay")
	}
}

func TestFullRosterOfflineFailover11(t *testing.T) {
	s, keys, m := fullFixture11(t)
	var online [8]atomic.Bool
	var fullHits atomic.Int32
	d := directory12{Network: s.Network}
	for i, key := range keys {
		online[i].Store(true)
		app := &App5{state: s, duty: key}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !online[i].Load() {
				w.WriteHeader(503)
				return
			}
			if r.URL.Path == "/v11/prepare-full" {
				fullHits.Add(1)
			}
			app.ServeHTTP(w, r)
		}))
		t.Cleanup(server.Close)
		d.Peers = append(d.Peers, endpoint12{server.URL, b64(key[32:])})
	}
	path := filepath.Join(t.TempDir(), "directory.json")
	t.Setenv("MSL12_DIRECTORY", path)
	must(persist(path, d))
	a := &App5{state: s}
	var got Item5
	raw := enc(m)
	out, e := a.collect11(raw)
	if e != nil || json.Unmarshal(out, &got) != nil || got.Certificate == nil || got.Certificate.FullRoster || fullHits.Load() != 0 {
		t.Fatal("normal preparation changed", e)
	}
	// Take one member of a two-person affected committee offline: the
	// original per-lane certificate cannot form. Seven roster peers remain.
	offline := -1
	g := s.groups11()[lane11(m.Transfer.From, s.Plan.Count)]
	for i, key := range keys {
		if b64(key[32:]) == g[0] {
			offline = i
			break
		}
	}
	if offline < 0 {
		t.Fatal("fixture")
	}
	online[offline].Store(false)
	legacy := s
	legacy.PoES = nil
	if _, e = (&App5{state: legacy}).collect11(raw); e == nil || fullHits.Load() != 0 {
		t.Fatal("legacy fallback or committee bypass")
	}
	got = Item5{}
	out, e = a.collect11(raw)
	if e != nil || json.Unmarshal(out, &got) != nil || got.Certificate == nil || !got.Certificate.FullRoster || len(got.Certificate.Votes) != 7 || fullHits.Load() != 7 || !s.check11(got) {
		t.Fatal("governed failover unavailable", e)
	}
	if _, _, e = s.apply(out, 1); e != nil {
		t.Fatal("fallback failed settlement", e)
	}
	// Exactly six live peers still meet the strict threshold.
	online[(offline+1)%len(keys)].Store(false)
	got = Item5{}
	out, e = a.collect11(raw)
	if e != nil || json.Unmarshal(out, &got) != nil || got.Certificate == nil ||
		!got.Certificate.FullRoster || len(got.Certificate.Votes) != 6 || !s.check11(got) {
		t.Fatal("six live roster peers must suffice", e)
	}
	// The static peer list is also supported, and the collector still
	// validates admitted duty keys even without a directory binding.
	a.peers11 = nil
	for _, peer := range d.Peers {
		a.peers11 = append(a.peers11, peer.Origin)
	}
	t.Setenv("MSL12_DIRECTORY", "")
	got = Item5{}
	out, e = a.collect11(raw)
	if e != nil || json.Unmarshal(out, &got) != nil || got.Certificate == nil ||
		!got.Certificate.FullRoster || len(got.Certificate.Votes) != 6 || !s.check11(got) {
		t.Fatal("static peer list failover", e)
	}
	t.Setenv("MSL12_DIRECTORY", path)
	// Fewer than six roster votes must fail even if the original affected
	// committee is unavailable.
	online[(offline+2)%len(keys)].Store(false)
	if _, e = a.collect11(raw); e == nil {
		t.Fatal("insufficient live roster accepted")
	}
	// Full-prepare endpoint is unavailable by default and outsiders cannot sign.
	req := func(app *App5, item Item5) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v11/prepare-full", bytes.NewReader(enc(item)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		app.http11(w, r)
		return w
	}
	if w := req(&App5{state: legacy, duty: keys[0]}, m); w.Code != 404 {
		t.Fatal("legacy endpoint enabled", w.Code)
	}
	_, outsider, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	if w := req(&App5{state: s, duty: outsider}, m); w.Code != 403 {
		t.Fatal("outsider prepares", w.Code)
	}
	bad := m
	tx := *m.Transfer
	tx.Value = "126"
	bad.Transfer = &tx
	if w := req(&App5{state: s, duty: keys[0]}, bad); w.Code != 409 {
		t.Fatal("invalid body signed", w.Code)
	}
	hits := fullHits.Load()
	if _, e := a.collect11(enc(bad)); e == nil || fullHits.Load() != hits {
		t.Fatal("invalid local request caused a full-roster retry")
	}
	d.Peers = d.Peers[:5]
	must(replaceSync(path, d))
	if _, e := a.collect11(raw); e == nil || fullHits.Load() != hits {
		t.Fatal("undersized directory caused a full-roster retry")
	}
}

func TestFullRosterWireCompatibility11(t *testing.T) {
	s := adaptive39(t)
	m, _ := payment39(&s)
	s.Plan = &Plan11{Count: 2, Revision: 1}
	s.PoES.Policy.FullRosterPrepare11 = true
	var keys []ed25519.PrivateKey
	for i := range s.Members {
		pub, sk, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		s.Members[i].Duty = pub
		keys = append(keys, sk)
	}
	m = fullVotes11(s, m, keys)
	raw := s.compact39(m)
	// The old compact representation cannot carry the explicit mode;
	// the encoder must preserve JSON instead of dropping it.
	if !bytes.Equal(raw, enc(m)) || bytes.HasPrefix(raw, magic39) {
		t.Fatal("new certificate silently compacted")
	}
	entry, ok := s.inspect39(raw, s.Height+1)
	if !ok || entry.m.Certificate == nil || !s.check11(entry.m) || !entry.m.Certificate.FullRoster {
		t.Fatal("full certificate lost in adaptive wire")
	}
}
