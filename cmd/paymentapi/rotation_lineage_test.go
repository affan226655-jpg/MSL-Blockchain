package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ab "github.com/cometbft/cometbft/abci/types"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"msl.local/executor/internal/paymentarchive"
	"msl.local/executor/internal/pinrotation"
	"msl.local/executor/light6"
)

type rotationFixture struct {
	a                             pinrotation.Anchor
	e                             pinrotation.Evidence
	old, boundary                 archivedReceiptProof
	oldTransfer, boundaryTransfer transfer
}

func rotationFixtureAt(t *testing.T) rotationFixture {
	t.Helper()
	n := strings.Repeat("a", 64)
	chainID := "msl6-" + n[:32]
	old, osig := cm.RandValidatorSet(4, 1)
	next, nsig := cm.RandValidatorSet(4, 1)
	keys := func(v *cm.ValidatorSet) [][]byte {
		var x [][]byte
		for _, s := range v.Validators {
			x = append(x, s.PubKey.Bytes())
		}
		return x
	}
	oldKeys, newKeys := keys(old), keys(next)
	k, from := makeKey(t)
	_, to := makeKey(t)
	pub, _ := k.PublicKey.Bytes()
	tx := func(height int64, nonce uint64) transfer {
		x := transfer{Ed: pub, From: from, To: to, Value: "100000000", Fee: "100000", Nonce: &nonce, Window: &window{Chain: numericID, From: height, Until: height + 5, MaxFee: "100000"}}
		x.Signature = sign(t, k, x.message(n))
		return x
	}
	t1, t2 := tx(49, 1), tx(51, 2)
	oldTx, newTx := cm.Txs{enc(packet{Transfer: t1})}, cm.Txs{enc(packet{Transfer: t2})}
	results := cm.NewResults([]*ab.ExecTxResult{{}})
	rb, _ := results[0].Marshal()
	tree := new(light6.Tree)
	tree.Build()
	proof := func(h int64) light6.Proof {
		p := tree.Path(pinrotation.ProofID)
		p.Meta = light6.Meta{Network: n, Height: h, State: strings.Repeat("d", 64), Fee: "100000", Epoch: 1, Adaptive: true}
		return p
	}
	aProof, bProof := proof(50), proof(51)
	now := time.Now().UTC().Truncate(time.Second)
	block := func(h int64, at time.Time, txs cm.Txs, previous *cm.SignedHeader, cur, nxt *cm.ValidatorSet, signers []cm.PrivValidator, app, rs []byte) cm.SignedHeader {
		c := &cm.Commit{Height: 0}
		if previous != nil {
			c = previous.Commit
		}
		b := cm.MakeBlock(h, txs, c, nil)
		b.ChainID = chainID
		b.Time = at
		b.ValidatorsHash = cur.Hash()
		b.NextValidatorsHash = nxt.Hash()
		b.ProposerAddress = cur.Validators[0].Address
		b.ConsensusHash = bytes.Repeat([]byte{6}, 32)
		b.AppHash = app
		b.LastResultsHash = rs
		if previous != nil {
			b.LastBlockID = previous.Commit.BlockID
		}
		return fixtureSignedHeader(t, b.Header, cur, signers)
	}
	h49 := block(49, now.Add(-12*time.Second), oldTx, nil, old, old, osig, bytes.Repeat([]byte{5}, 32), nil)
	h50 := block(50, now.Add(-10*time.Second), nil, &h49, old, old, osig, bytes.Repeat([]byte{8}, 32), results.Hash())
	h51 := block(51, now.Add(-8*time.Second), newTx, &h50, old, next, osig, aProof.Root(pinrotation.ProofID), nil)
	h52 := block(52, now.Add(-6*time.Second), nil, &h51, next, next, nsig, bProof.Root(pinrotation.ProofID), results.Hash())
	aProof.Signed, _ = cjson.Marshal(h51)
	aProof.Keys = oldKeys
	bProof.Signed, _ = cjson.Marshal(h52)
	bProof.Keys = newKeys
	a := pinrotation.Anchor{Version: 1, Network: n, OldPin: hex.EncodeToString(old.Hash()), NewPin: hex.EncodeToString(next.Hash()), OldHeight: 50, NewHeight: 51, OldRoot: hex.EncodeToString(aProof.Root(pinrotation.ProofID)), NewRoot: hex.EncodeToString(bProof.Root(pinrotation.ProofID))}
	e := pinrotation.Evidence{Version: 1, Old: aProof, New: bProof, Intermediate: []pinrotation.Step{}}
	if err := pinrotation.Verify(a, e, now); err != nil {
		t.Fatal(err)
	}
	return rotationFixture{a, e, archivedReceiptProof{Header: h49, Next: h50, Keys: oldKeys, NextKeys: oldKeys, Tx: oldTx.Proof(0), Result: rb, ResultProof: results.ProveResult(0)}, archivedReceiptProof{Header: h51, Next: h52, Keys: oldKeys, NextKeys: newKeys, Tx: newTx.Proof(0), Result: rb, ResultProof: results.ProveResult(0)}, t1, t2}
}

func TestRotationArchiveLineage(t *testing.T) {
	f := rotationFixtureAt(t)
	l := pinrotation.Empty(f.a.Network, f.a.OldPin)
	if _, e := f.old.verify(f.a.Network, f.a.OldPin, 50); e != nil {
		t.Fatal(e)
	}
	if _, e := f.boundary.verify(f.a.Network, f.a.OldPin, 51); e == nil {
		t.Fatal("cross-set proof without lineage accepted")
	}
	if e := l.Add(f.a, f.e, time.Now()); e != nil {
		t.Fatal(e)
	}
	if v, e := f.boundary.verifyUsing(f.a.Network, l.PinFor, 51); e != nil || v.ID != hash(enc(f.boundaryTransfer)) {
		t.Fatal("boundary proof rejected", e)
	}
	bad := f.boundary
	bad.Keys = f.old.NextKeys
	bad.Next = f.old.Next
	if _, e := bad.verifyUsing(f.a.Network, l.PinFor, 51); e == nil {
		t.Fatal("unrelated header accepted")
	}
	if _, e := f.old.verifyUsing(f.a.Network, l.PinFor, 51); e == nil {
		t.Fatal("unsealed ancient proof accepted")
	}
	raw, _ := cjson.Marshal(f.old)
	seal := paymentarchive.Seal{Digest: hash(raw), Pin: f.a.OldPin, Generation: 1, MaxHeader: 51}
	resolver, e := paymentarchive.StoredPin(l, f.a.NewPin, raw, &seal)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.old.verifyUsing(f.a.Network, resolver, 51); e != nil {
		t.Fatal("already verified retained receipt blocked", e)
	}
	if _, e = paymentarchive.StoredPin(l, f.a.NewPin, append(raw, 1), &seal); e == nil {
		t.Fatal("changed bytes accepted")
	}
	seal.Generation = 2
	if _, e = paymentarchive.StoredPin(l, f.a.NewPin, raw, &seal); e == nil {
		t.Fatal("invalid seal era accepted")
	}
	if checkRotationConfig(l, &rotationConfig{InitialPin: f.a.OldPin, Generation: 1, Height: 51, Root: f.a.NewRoot}) != nil || checkRotationConfig(l, nil) == nil {
		t.Fatal("external rotation floor not enforced")
	}
}

type rotationProofChain struct{ p proofState }

func (c *rotationProofChain) Proof(_ context.Context, _ string, _ int64) (proofState, error) {
	return c.p, nil
}
func (c *rotationProofChain) Resolve(context.Context, string) (string, error) { return "", unavailable }
func (c *rotationProofChain) Submit(context.Context, packet) (int, error)     { return 0, unavailable }

func TestDisposableRotationMigration(t *testing.T) {
	bin := os.Getenv("MSL_ROTATION_PREFLIGHT_BIN")
	if bin == "" {
		t.Skip("disposable PG and preflight binary required")
	}
	source := "postgres://mslqa@127.0.0.1:55438/lineageqa?sslmode=disable"
	restore := "postgres://mslqa@127.0.0.1:55438/lineage_restoreqa?sslmode=disable"
	db, e := sql.Open("postgres", source)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	backup, e := sql.Open("postgres", restore)
	if e != nil {
		t.Fatal(e)
	}
	defer backup.Close()
	ctx := context.Background()
	f := rotationFixtureAt(t)
	raw, _ := cjson.Marshal(f.old)
	id := hash(enc(f.oldTransfer))
	token := strings.Repeat("a", 64)
	now := time.Now().UTC().Truncate(time.Second)
	must := func(db *sql.DB, q string, args ...any) {
		t.Helper()
		if _, e := db.Exec(q, args...); e != nil {
			t.Fatal(e)
		}
	}
	for _, d := range []*sql.DB{db, backup} {
		var count int
		if d.QueryRow("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'").Scan(&count) != nil || count != 0 {
			t.Fatal("QA-only empty databases required")
		}
		if e = initialize(d, f.a.Network, f.a.OldPin); e != nil {
			t.Fatal(e)
		}
		must(d, "INSERT INTO merchants(wallet,id,name,created) VALUES($1,'m_qa','QA store',$2)", f.oldTransfer.To, now)
		must(d, "INSERT INTO invoices(id,merchant,payer,reference,amount,start_height,expiry_height,created) VALUES('i_rotation',$1,$2,'ref',100000000,48,60,$3)", f.oldTransfer.To, f.oldTransfer.From, now)
		must(d, "INSERT INTO submissions(invoice_id,payer,idem,receipt_id,packet_hash,status,created) VALUES('i_rotation',$1,'idem001',$2,$3,'confirmation_unknown',$4)", f.oldTransfer.From, id, strings.Repeat("f", 64), now)
		must(d, "INSERT INTO receipt_archive_evidence(receipt_id,invoice_id,kind,block_height,proof,observed) VALUES($1,'i_rotation','payment',49,$2,$3)", id, raw, now)
		must(d, "INSERT INTO checkpoints(wallet,height,root) VALUES($1,50,$2)", f.oldTransfer.To, f.a.OldRoot)
		must(d, "INSERT INTO auth_sessions(token_hash,wallet,expiry) VALUES($1,$2,$3)", hash([]byte(token)), f.oldTransfer.To, now.Unix()+900)
	}
	path := t.TempDir()
	ap, ep := filepath.Join(path, "anchor.json"), filepath.Join(path, "evidence.json")
	ar, _ := json.Marshal(f.a)
	ev, _ := json.Marshal(f.e)
	os.WriteFile(ap, ar, 0600)
	os.WriteFile(ep, ev, 0600)
	run := func(apply bool) error {
		args := []string{"-anchor", ap, "-evidence", ep, "-writers-stopped"}
		if apply {
			args = append(args, "-apply-rotation", "-expected-generation=0")
		}
		c := exec.Command(bin, args...)
		c.Env = append(os.Environ(), "MSL_PAYMENT_DATABASE_URL="+source, "MSL_PAYMENT_BACKUP_DATABASE_URL="+restore)
		out, e := c.CombinedOutput()
		t.Log(strings.TrimSpace(string(out)))
		return e
	}
	if e = run(false); e != nil {
		t.Fatal(e)
	}
	must(backup, "UPDATE merchants SET name='mismatch'")
	if run(true) == nil {
		t.Fatal("divergent backup accepted")
	}
	must(backup, "UPDATE merchants SET name='QA store'")
	// Even matching corrupt archive bytes in both DBs cannot be grandfathered.
	for _, d := range []*sql.DB{db, backup} {
		must(d, "UPDATE receipt_archive_evidence SET proof=$1", []byte("{}"))
	}
	if run(true) == nil {
		t.Fatal("unverified archive proof sealed")
	}
	for _, d := range []*sql.DB{db, backup} {
		must(d, "UPDATE receipt_archive_evidence SET proof=$1", raw)
	}
	lock, e := db.Conn(ctx)
	if e != nil {
		t.Fatal(e)
	}
	var ok bool
	if lock.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", pinrotation.WriterLockID).Scan(&ok) != nil || !ok {
		t.Fatal("writer fence fixture")
	}
	if run(true) == nil {
		t.Fatal("active writer accepted")
	}
	lock.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", pinrotation.WriterLockID)
	lock.Close()
	if e = run(true); e != nil {
		t.Fatal(e)
	}
	if e = initialize(db, f.a.Network, f.a.OldPin); e == nil {
		t.Fatal("old startup accepted")
	}
	if e = initialize(db, f.a.Network, f.a.NewPin); e == nil {
		t.Fatal("missing external reviewed floor accepted")
	}
	cfg := &rotationConfig{InitialPin: f.a.OldPin, Generation: 1, Height: f.a.NewHeight, Root: f.a.NewRoot}
	if e = initialize(backup, f.a.Network, f.a.NewPin, cfg); e == nil {
		t.Fatal("pre-rotation backup accepted with new config")
	}
	if e = initialize(db, f.a.Network, f.a.NewPin, cfg); e != nil {
		t.Fatal(e)
	}
	l, e := pinrotation.Load(ctx, db, f.a.Network, f.a.NewPin)
	if e != nil {
		t.Fatal(e)
	}
	c := &rotationProofChain{proofState{Net: f.a.Network, Height: f.a.NewHeight, Root: f.a.NewRoot}}
	s := &service{db: db, network: f.a.Network, pin: f.a.NewPin, lineage: l, chain: c}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if _, e = s.authorize(req); e == nil {
		t.Fatal("old bearer session accepted")
	}
	var count int
	if db.QueryRow("SELECT count(*) FROM auth_sessions").Scan(&count) != nil || count != 1 {
		t.Fatal("old auth rows not preserved")
	}
	if db.QueryRow("SELECT count(*) FROM gateway_archive_seals").Scan(&count) != nil || count != 1 {
		t.Fatal("verified proof seal missing")
	}
	got, e := s.recoverArchived(ctx, nil, "i_rotation", c.p)
	if e != nil || len(got.History) != 1 || got.History[0].ID != id {
		t.Fatal("old retained receipt lost after restart", e)
	}
	w := httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/v1/invoices/i_rotation/evidence", nil)
	s.receiptEvidence(w, req, f.oldTransfer.To, "i_rotation")
	if w.Code != 200 || !strings.Contains(w.Body.String(), id) {
		t.Fatal("historical API proof unavailable", w.Code, w.Body.String())
	}
	c.p.Height = f.a.OldHeight
	c.p.Root = f.a.OldRoot
	if _, e = s.verified(ctx, f.oldTransfer.To); e == nil {
		t.Fatal("new pin proof below reviewed floor accepted")
	}
	c.p.Height = f.a.NewHeight
	c.p.Root = f.a.NewRoot
	must(db, "UPDATE receipt_archive_evidence SET proof=$1", []byte("{}"))
	if _, e = s.recoverArchived(ctx, nil, "i_rotation", c.p); e == nil {
		t.Fatal("tampered retained proof accepted")
	}
	must(db, "UPDATE receipt_archive_evidence SET proof=$1", raw)
	must(db, "UPDATE gateway_pin_lineage SET evidence=$1", []byte("{}"))
	if _, e = pinrotation.Load(ctx, db, f.a.Network, f.a.NewPin); e == nil {
		t.Fatal("tampered lineage accepted")
	}
	must(db, "UPDATE gateway_pin_lineage SET evidence=$1", ev)
	if _, e = pinrotation.Load(ctx, db, f.a.Network, f.a.NewPin); e != nil {
		t.Fatal(e)
	}
	t.Log("PASS real PostgreSQL offline CLI, backup rejection, corrupt evidence rejection, explicit writer fence, rotation CAS, external floor, retained archive API, old auth invalidation, tampering/rollback rejection")
}
