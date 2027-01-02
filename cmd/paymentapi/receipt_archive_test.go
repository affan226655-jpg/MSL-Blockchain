package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	ab "github.com/cometbft/cometbft/abci/types"
	cjson "github.com/cometbft/cometbft/libs/json"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cm "github.com/cometbft/cometbft/types"
)

type archiveFixture struct {
	network, pin string
	block        *cm.Block
	proof        archivedReceiptProof
	results      []*ab.ExecTxResult
	validators   *cm.ValidatorSet
	transfer     transfer
}

func fixtureSignedHeader(t *testing.T, h cm.Header, vs *cm.ValidatorSet, priv []cm.PrivValidator) cm.SignedHeader {
	t.Helper()
	id := cm.BlockID{Hash: h.Hash(), PartSetHeader: cm.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{7}, 32)}}
	c := &cm.Commit{Height: h.Height, Round: 0, BlockID: id}
	for i, val := range vs.Validators {
		vote := &cm.Vote{Type: cmtproto.PrecommitType, Height: h.Height, Round: 0, BlockID: id, Timestamp: h.Time, ValidatorAddress: val.Address, ValidatorIndex: int32(i)}
		v := vote.ToProto()
		if e := priv[i].SignVote(h.ChainID, v); e != nil {
			t.Fatal(e)
		}
		vote.Signature = v.Signature
		c.Signatures = append(c.Signatures, vote.CommitSig())
	}
	return cm.SignedHeader{Header: &h, Commit: c}
}
func archiveFixtureAt(t *testing.T, height int64, compact bool) archiveFixture {
	t.Helper()
	net := strings.Repeat("a", 64)
	priv, from := makeKey(t)
	_, to := makeKey(t)
	key, _ := priv.PublicKey.Bytes()
	nonce := uint64(0)
	tr := transfer{Ed: key, From: from, To: to, Value: "100000000", Fee: "100000", Nonce: &nonce}
	if compact {
		tr.Window = &window{Chain: numericID, From: height, Until: height + 5, MaxFee: "100000"}
	}
	tr.Signature = sign(t, priv, tr.message(net))
	raw := enc(packet{Transfer: tr})
	if compact {
		raw = append([]byte{0x89, 'M', 'S', 39}, key...)
		dest, e := base64.RawURLEncoding.DecodeString(to[2:])
		if e != nil {
			t.Fatal(e)
		}
		raw = append(raw, dest...)
		sig, _ := hex.DecodeString(tr.Signature)
		raw = append(raw, sig...)
		for _, n := range []uint64{100000000, 100000, 100000, nonce, uint64(height), uint64(height + 5)} {
			raw = binary.BigEndian.AppendUint64(raw, n)
		}
		raw = binary.BigEndian.AppendUint64(raw, 1)
		raw = append(raw, 0)
		raw = append(raw, bytes.Repeat([]byte{4}, 64)...)
	}
	// Two transactions deliberately exercise result index binding; first exact
	// native succeeds, second included but failed, despite plausible data.
	txs := cm.Txs{raw, []byte("included-but-failed")}
	results := []*ab.ExecTxResult{{}, {Code: 1, GasUsed: 9, Data: []byte("bad")}}
	vs, signers := cm.RandValidatorSet(4, 1)
	keys := [][]byte{}
	for _, v := range vs.Validators {
		keys = append(keys, v.PubKey.Bytes())
	}
	now := time.Now().Add(-6 * time.Minute).UTC().Truncate(time.Second)
	chainID := "msl6-" + net[:32]
	b := cm.MakeBlock(height, txs, &cm.Commit{Height: 0}, nil)
	b.ChainID = chainID
	b.Time = now
	b.ValidatorsHash = vs.Hash()
	b.NextValidatorsHash = vs.Hash()
	b.ProposerAddress = vs.Validators[0].Address
	b.ConsensusHash = bytes.Repeat([]byte{6}, 32)
	b.AppHash = bytes.Repeat([]byte{5}, 32)
	h := fixtureSignedHeader(t, b.Header, vs, signers)
	b2 := cm.MakeBlock(height+1, nil, h.Commit, nil)
	b2.ChainID = chainID
	b2.Time = now.Add(time.Second)
	b2.LastBlockID = h.Commit.BlockID
	b2.ValidatorsHash = vs.Hash()
	b2.NextValidatorsHash = vs.Hash()
	b2.ProposerAddress = vs.Validators[0].Address
	b2.ConsensusHash = b.ConsensusHash
	b2.AppHash = bytes.Repeat([]byte{8}, 32)
	rs := cm.NewResults(results)
	b2.LastResultsHash = rs.Hash()
	n := fixtureSignedHeader(t, b2.Header, vs, signers)
	rb, _ := rs[0].Marshal()
	return archiveFixture{net, hex.EncodeToString(vs.Hash()), b, archivedReceiptProof{Header: h, Next: n, Keys: keys, NextKeys: keys, Tx: txs.Proof(0), Result: rb, ResultProof: rs.ProveResult(0)}, results, vs, tr}
}

func TestReceiptArchivePositiveAndTampering(t *testing.T) {
	for _, compact := range []bool{false, true} {
		f := archiveFixtureAt(t, 50, compact)
		p := f.proof
		v, e := p.verify(f.network, f.pin, 50)
		if e != nil || v.ID != hash(enc(f.transfer)) || v.From != f.transfer.From || v.To != f.transfer.To || v.Amount != "100000000" {
			t.Fatal("valid positive proof rejected", compact, e)
		}
		raw, e := cjson.Marshal(p)
		if e != nil {
			t.Fatal(e)
		}
		var stored archivedReceiptProof
		if cjson.Unmarshal(raw, &stored) != nil {
			t.Fatal("stored proof decode")
		}
		if _, e = stored.verify(f.network, f.pin, 50); e != nil {
			t.Fatal("durable evidence rejected", e)
		}
		if _, e = p.verify(f.network, strings.Repeat("b", 64), 50); e == nil {
			t.Fatal("wrong validator pin")
		}
		if _, e = p.verify(f.network, f.pin, 49); e == nil {
			t.Fatal("above verified current tip")
		}
		bad := p
		bad.Tx.Data = append(bytes.Clone(p.Tx.Data), 0)
		if _, e = bad.verify(f.network, f.pin, 50); e == nil {
			t.Fatal("tampered inclusion accepted")
		}
		bad = p
		bad.Result = []byte{8, 1}
		if _, e = bad.verify(f.network, f.pin, 50); e == nil {
			t.Fatal("forged result accepted")
		}
		results := cm.NewResults(f.results)
		bad = p
		bad.Result, _ = results[1].Marshal()
		bad.ResultProof = results.ProveResult(1)
		if _, e = bad.verify(f.network, f.pin, 50); e == nil {
			t.Fatal("different result index accepted")
		}
		bad.Tx = f.block.Txs.Proof(1)
		if _, e = bad.verify(f.network, f.pin, 50); e == nil {
			t.Fatal("included failed execution accepted")
		}
		bad = p
		bad.Next = p.Header
		if _, e = bad.verify(f.network, f.pin, 50); e == nil {
			t.Fatal("missing consecutive signed header accepted")
		}
		bad = p
		bad.Keys = p.Keys[:3]
		if _, e = bad.verify(f.network, f.pin, 50); e == nil {
			t.Fatal("untrusted validator set accepted")
		}
	}
}

func fixtureRPC(t *testing.T, f archiveFixture) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.URL.Query().Get("height")
		var x any
		switch r.URL.Path {
		case "/block":
			x = struct {
				Block *cm.Block `json:"block"`
			}{f.block}
		case "/commit":
			p := f.proof.Header
			if h == fmt.Sprint(f.proof.Next.Height) {
				p = f.proof.Next
			}
			x = struct {
				SignedHeader cm.SignedHeader `json:"signed_header"`
			}{p}
		case "/block_results":
			x = struct {
				Height     int64              `json:"height"`
				TxsResults []*ab.ExecTxResult `json:"txs_results"`
			}{f.block.Height, f.results}
		case "/validators":
			x = struct {
				BlockHeight int64           `json:"block_height"`
				Validators  []*cm.Validator `json:"validators"`
				Count       int             `json:"count"`
				Total       int             `json:"total"`
			}{f.block.Height, f.validators.Validators, len(f.validators.Validators), len(f.validators.Validators)}
			if h == fmt.Sprint(f.proof.Next.Height) {
				x = struct {
					BlockHeight int64           `json:"block_height"`
					Validators  []*cm.Validator `json:"validators"`
					Count       int             `json:"count"`
					Total       int             `json:"total"`
				}{f.proof.Next.Height, f.validators.Validators, len(f.validators.Validators), len(f.validators.Validators)}
			}
		default:
			w.WriteHeader(404)
			return
		}
		b, e := cjson.Marshal(x)
		if e != nil {
			t.Error(e)
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(append(append([]byte(`{"result":`), b...), '}'))
	}))
}
func TestReceiptArchiveRPCCommittedResults(t *testing.T) {
	f := archiveFixtureAt(t, 60, true)
	serv := fixtureRPC(t, f)
	defer serv.Close()
	a, e := openReceiptArchive(f.network, f.pin, serv.URL)
	if e != nil {
		t.Fatal(e)
	}
	p, next, e := a.block(context.Background(), 60, hash(enc(f.transfer)), "", hex.EncodeToString(f.proof.Next.AppHash), 60)
	if e != nil || p == nil || next != hex.EncodeToString(f.proof.Next.Hash()) {
		t.Fatal("archive RPC rejected signed block and result", e)
	}
	f.results[0].Code = 1
	if p, _, e = a.block(context.Background(), 60, hash(enc(f.transfer)), "", hex.EncodeToString(f.proof.Next.AppHash), 60); e == nil || p != nil {
		t.Fatal("RPC altered result allowed", e)
	}
	f.results[0].Code = 0
	if _, _, e = a.block(context.Background(), 60, hash(enc(f.transfer)), strings.Repeat("2", 64), hex.EncodeToString(f.proof.Next.AppHash), 60); e == nil {
		t.Fatal("divergent archive cursor allowed")
	}
	if _, _, e = a.block(context.Background(), 60, hash(enc(f.transfer)), "", strings.Repeat("3", 64), 60); e == nil {
		t.Fatal("archive disagrees with signed fresh tip")
	}
	if _, e = openReceiptArchive(f.network, f.pin, "https://archive.invalid"); e == nil {
		t.Fatal("nonloopback archive accepted")
	}
}

func TestReceiptArchiveDurabilityQA(t *testing.T) {
	dsn := os.Getenv("MSL_PAYMENT_RECEIPT_QA_DSN")
	if dsn == "" {
		t.Skip("requires empty dedicated receiptqa PostgreSQL database")
	}
	if !regexp.MustCompile(`^host=127\.0\.0\.1 port=[0-9]{1,5} user=mslqa dbname=receiptqa[A-Za-z0-9_]* sslmode=disable$`).MatchString(dsn) {
		t.Fatal("require dedicated local database")
	}
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	var count int
	if db.QueryRow("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'").Scan(&count) != nil || count != 0 {
		t.Fatal("require empty database")
	}
	f := archiveFixtureAt(t, 60, true)
	if e = initialize(db, f.network, f.pin); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(receiptArchiveSchema); e != nil {
		t.Fatal(e)
	}
	must := func(q string, args ...any) {
		t.Helper()
		if _, e = db.Exec(q, args...); e != nil {
			t.Fatal(e)
		}
	}
	must("INSERT INTO merchants(wallet,id,name) VALUES($1,'m_qa','QA shop')", f.transfer.To)
	must("INSERT INTO invoices(id,merchant,payer,reference,amount,start_height,expiry_height) VALUES('i_qa',$1,$2,'ref',100000000,59,65)", f.transfer.To, f.transfer.From)
	receipt := hash(enc(f.transfer))
	must("INSERT INTO submissions(invoice_id,payer,idem,receipt_id,packet_hash,status) VALUES('i_qa',$1,'idem001',$2,$3,'confirmation_unknown')", f.transfer.From, receipt, strings.Repeat("f", 64))
	s := &service{db: db, network: f.network, pin: f.pin}
	p := proofState{Net: f.network, Root: hex.EncodeToString(f.proof.Next.AppHash), Height: 60}
	ctx := context.Background()
	// Missing recent receipt creates durable work; never infers success/absence.
	missing, e := s.recoverArchived(ctx, nil, "i_qa", p)
	if e != nil || len(missing.History) != 0 {
		t.Fatal("missing receipt falsely accepted", e)
	}
	pending, e := s.receiptWorkPending(ctx, "i_qa")
	if e != nil || !pending {
		t.Fatal("reservation dropped")
	}
	if db.QueryRow("SELECT next_height FROM receipt_archive_cursor WHERE invoice_id='i_qa'").Scan(&count) != nil || count != 60 {
		t.Fatal("cursor missing")
	}
	sv := fixtureRPC(t, f)
	defer sv.Close()
	a, e := openReceiptArchive(f.network, f.pin, sv.URL)
	if e != nil {
		t.Fatal(e)
	}
	got, e := s.recoverArchived(ctx, a, "i_qa", p)
	if e != nil || len(got.History) != 1 || got.History[0].ID != receipt {
		t.Fatal("archive recovery failed", e)
	}
	if db.QueryRow("SELECT count(*) FROM receipt_archive_evidence").Scan(&count) != nil || count != 1 {
		t.Fatal("evidence not persisted")
	}
	// Simulate process restart / unavailable RPC: verify stored compact proof again.
	restarted := &service{db: db, network: f.network, pin: f.pin}
	later := proofState{Net: f.network, Root: strings.Repeat("c", 64), Height: 120000}
	got, e = restarted.recoverArchived(ctx, nil, "i_qa", later)
	if e != nil || len(got.History) != 1 || got.History[0].ID != receipt {
		t.Fatal("durable archived receipt lost", e)
	}
	// A legacy reserved transaction can arrive after expiry; quarantine it.
	must("UPDATE invoices SET start_height=58,expiry_height=59 WHERE id='i_qa'")
	late, e := restarted.recoverArchived(ctx, nil, "i_qa", later)
	if e != nil || len(late.History) != 0 {
		t.Fatal("late archived receipt incorrectly credited", e)
	}
	found, e := restarted.receiptLateExists(ctx, "i_qa")
	if e != nil || !found {
		t.Fatal("late receipt quarantine missing", e)
	}
	pending, e = restarted.receiptWorkPending(ctx, "i_qa")
	if e != nil || pending {
		t.Fatal("quarantined reservation not terminal review", e)
	}
}
