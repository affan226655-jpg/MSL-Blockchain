// Historical positive evidence for an exact native payment. A block inclusion
// or an explorer/RPC success code alone is NOT a payment confirmation.
package main

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	ab "github.com/cometbft/cometbft/abci/types"
	ed25519 "github.com/cometbft/cometbft/crypto/ed25519"
	merkle "github.com/cometbft/cometbft/crypto/merkle"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"msl.local/executor/light6"
)

//go:embed receipt_archive.sql
var receiptArchiveSchema string

const receiptArchiveMaxBody = 40 << 20
const receiptArchiveMaxTx = 8192
const receiptArchiveMaxProof = 128 << 10

type receiptArchive struct {
	network, pin, origin string
	client               *http.Client
}

func openReceiptArchive(network, pin, origin string) (*receiptArchive, error) {
	if origin == "" {
		return nil, nil
	}
	if !digest.MatchString(network) || network == mainNetwork || !digest.MatchString(pin) || !localOrigin(origin) {
		return nil, errors.New("archive requires pinned testnet loopback RPC")
	}
	return &receiptArchive{network, pin, origin, &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return unavailable }}}, nil
}
func (a *receiptArchive) get(ctx context.Context, path string, target any) error {
	req, e := http.NewRequestWithContext(ctx, "GET", a.origin+path, nil)
	if e != nil {
		return unavailable
	}
	res, e := a.client.Do(req)
	if e != nil {
		return unavailable
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return unavailable
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, receiptArchiveMaxBody+1))
	if e != nil || len(b) > receiptArchiveMaxBody {
		return unavailable
	}
	var envelope struct {
		Result json.RawMessage
		Error  json.RawMessage
	}
	if json.Unmarshal(b, &envelope) != nil || len(envelope.Result) == 0 || len(envelope.Error) > 0 && string(envelope.Error) != "null" || cjson.Unmarshal(envelope.Result, target) != nil {
		return unavailable
	}
	return nil
}
func (a *receiptArchive) keys(ctx context.Context, h int64) ([][]byte, error) {
	var x struct {
		BlockHeight int64           `json:"block_height"`
		Count       int             `json:"count"`
		Total       int             `json:"total"`
		Validators  []*cm.Validator `json:"validators"`
	}
	// Comet JSON encodes integers as strings; use its codec above.
	if a.get(ctx, fmt.Sprintf("/validators?height=%d&per_page=100", h), &x) != nil || x.BlockHeight != h || x.Count != len(x.Validators) || x.Total != x.Count || x.Count < 4 || x.Count > 32 {
		return nil, unavailable
	}
	keys := [][]byte{}
	for _, v := range x.Validators {
		if v == nil || v.VotingPower != 1 || v.PubKey == nil {
			return nil, unavailable
		}
		key, ok := v.PubKey.(ed25519.PubKey)
		if !ok || len(key) != 32 || !bytes.Equal(v.Address, key.Address()) {
			return nil, unavailable
		}
		keys = append(keys, key)
	}
	return keys, nil
}
func archiveSigned(h cm.SignedHeader, keys [][]byte, network, pin string, height int64) error {
	if !digest.MatchString(network) || network == mainNetwork || !digest.MatchString(pin) || height < 1 || h.Header == nil || h.Commit == nil {
		return unavailable
	}
	vs := light6.Set(keys)
	if vs == nil || hex.EncodeToString(vs.Hash()) != pin {
		return unavailable
	}
	chainID := "msl6-" + network[:32]
	if h.Height != height || h.Time.After(time.Now().Add(15*time.Second)) || h.ValidateBasic(chainID) != nil || !bytes.Equal(h.ValidatorsHash, vs.Hash()) || vs.VerifyCommitLightAllSignatures(chainID, h.Commit.BlockID, height, h.Commit) != nil {
		return unavailable
	}
	return nil
}

// Compact positive evidence anchored to the pinned same-set signed headers at
// H and H+1. Both proofs bind the exact same zero-based transaction index.
type archivedReceiptProof struct {
	Header, Next   cm.SignedHeader
	Keys, NextKeys [][]byte
	Tx             cm.TxProof
	Result         []byte
	ResultProof    merkle.Proof
}

// Decode only plain native P-256 Transfer (including consensus certificate or
// compact wire39 encoding). Reject co-sign, enrollment, large notices,
// governed P2P, VM, and mixed packets: their result codes alone may not imply
// this receipt's monetary semantics. This mirrors the core Transfer wire layout.
func archiveTransfer(raw []byte, network string, h int64) (transfer, bool) {
	var t transfer
	if len(raw) == 0 || len(raw) > 256000 {
		return t, false
	}
	if bytes.HasPrefix(raw, []byte{0x89, 'M', 'S', 39}) {
		if len(raw) < 213 || (len(raw) != 213 && (len(raw) < 221 || (len(raw)-221)%65 != 0 || (len(raw)-221)/65 > 32)) {
			return t, false
		}
		n := binary.BigEndian.Uint64(raw[189:])
		k := raw[4:69]
		f := sha256Bytes(k)
		t = transfer{Ed: k, From: "p5" + base64.RawURLEncoding.EncodeToString(f), To: "p5" + base64.RawURLEncoding.EncodeToString(raw[69:101]), Signature: hex.EncodeToString(raw[101:165]), Value: strconv.FormatUint(binary.BigEndian.Uint64(raw[165:]), 10), Fee: strconv.FormatUint(binary.BigEndian.Uint64(raw[173:]), 10), Nonce: &n, Window: &window{Chain: numericID, From: int64(binary.BigEndian.Uint64(raw[197:])), Until: int64(binary.BigEndian.Uint64(raw[205:])), MaxFee: strconv.FormatUint(binary.BigEndian.Uint64(raw[181:]), 10)}}
	} else {
		var item struct {
			VM, PoES, P2P, Pay, Certificate, Budget, Pulse, Change json.RawMessage
			Transfer                                               *transfer
			Release, Enroll, Bind, CoSig                           string
			CoKey                                                  []byte
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&item) != nil || d.Decode(new(any)) != io.EOF || item.Transfer == nil || item.Release+item.Enroll+item.Bind+item.CoSig != "" || len(item.CoKey) > 0 {
			return t, false
		}
		for _, x := range []json.RawMessage{item.VM, item.PoES, item.P2P, item.Pay, item.Budget, item.Pulse, item.Change} {
			if len(x) > 0 && string(x) != "null" {
				return t, false
			}
		}
		t = *item.Transfer
	}
	v, vok := amount(t.Value)
	fee, fok := amount(t.Fee)
	if !vok || v == 0 || v >= 2500000000 || !fok || fee < 100 || fee > 1000000 || t.Nonce == nil || t.From == t.To || !address(t.To) || len(t.PQ) > 0 || len(t.Proof) > 0 {
		return t, false
	}
	if t.Window != nil {
		w := t.Window
		cap, ok := amount(w.MaxFee)
		if !ok || cap < fee || cap > 1000000 || w.Chain != numericID || w.From < 1 || h < w.From || h > w.Until || w.Until-w.From >= 100 {
			return t, false
		}
	}
	if !verifySig(t.From, t.Ed, t.Signature, t.message(network)) {
		return t, false
	}
	return t, true
}

func (p archivedReceiptProof) verify(network, pin string, maxHeight int64) (out light6.Payment, err error) {
	defer func() {
		if recover() != nil {
			out = light6.Payment{}
			err = unavailable
		}
	}()
	if p.Header.Header == nil || p.Next.Header == nil {
		return out, unavailable
	}
	h := p.Header.Height
	if h < 1 || h > maxHeight || archiveSigned(p.Header, p.Keys, network, pin, h) != nil || archiveSigned(p.Next, p.NextKeys, network, pin, h+1) != nil || !p.Next.LastBlockID.Equals(p.Header.Commit.BlockID) || p.Next.Time.Before(p.Header.Time) {
		return out, unavailable
	}
	if p.Tx.Proof.Total <= 0 || p.Tx.Proof.Total > receiptArchiveMaxTx || p.Tx.Proof.Index < 0 || p.Tx.Proof.Index >= p.Tx.Proof.Total || p.Tx.Proof.Total != p.ResultProof.Total || p.Tx.Proof.Index != p.ResultProof.Index || len(p.Result) > 65536 {
		return out, unavailable
	}
	if p.Tx.Validate(p.Header.DataHash) != nil || p.ResultProof.Verify(p.Next.LastResultsHash, p.Result) != nil {
		return out, unavailable
	}
	var r ab.ExecTxResult
	if r.Unmarshal(p.Result) != nil || r.Code != 0 {
		return out, unavailable
	}
	rb, e := cm.NewResults([]*ab.ExecTxResult{&r})[0].Marshal()
	if e != nil || !bytes.Equal(rb, p.Result) {
		return out, unavailable
	}
	t, ok := archiveTransfer(p.Tx.Data, network, h)
	if !ok {
		return out, unavailable
	}
	return light6.Payment{ID: hash(enc(t)), From: t.From, To: t.To, Amount: t.Value, Fee: t.Fee, Height: h}, nil
}

func (a *receiptArchive) block(ctx context.Context, h int64, expected, nextHash, tipRoot string, tipHeight int64) (out *archivedReceiptProof, following string, err error) {
	defer func() {
		if recover() != nil {
			out = nil
			following = ""
			err = unavailable
		}
	}()
	var b struct {
		Block *cm.Block `json:"block"`
	}
	var c, n struct {
		SignedHeader cm.SignedHeader `json:"signed_header"`
	}
	var r struct {
		Height     int64              `json:"height"`
		TxsResults []*ab.ExecTxResult `json:"txs_results"`
	}
	if h < 1 || h > tipHeight || a.get(ctx, fmt.Sprintf("/block?height=%d", h), &b) != nil || b.Block == nil || a.get(ctx, fmt.Sprintf("/commit?height=%d", h), &c) != nil || a.get(ctx, fmt.Sprintf("/commit?height=%d", h+1), &n) != nil || a.get(ctx, fmt.Sprintf("/block_results?height=%d", h), &r) != nil {
		return nil, "", unavailable
	}
	keys, e := a.keys(ctx, h)
	if e != nil {
		return nil, "", e
	}
	nextKeys, e := a.keys(ctx, h+1)
	if e != nil {
		return nil, "", e
	}
	if archiveSigned(c.SignedHeader, keys, a.network, a.pin, h) != nil || archiveSigned(n.SignedHeader, nextKeys, a.network, a.pin, h+1) != nil || !n.SignedHeader.LastBlockID.Equals(c.SignedHeader.Commit.BlockID) || n.SignedHeader.Time.Before(c.SignedHeader.Time) {
		return nil, "", unavailable
	}
	bh := hex.EncodeToString(c.SignedHeader.Hash())
	if nextHash != "" && bh != nextHash || h == tipHeight && hex.EncodeToString(n.SignedHeader.AppHash) != tipRoot {
		return nil, "", unavailable
	}
	if b.Block.Height != h || b.Block.ValidateBasic() != nil || !bytes.Equal(b.Block.Hash(), c.SignedHeader.Hash()) || len(b.Block.Txs) > receiptArchiveMaxTx || !bytes.Equal(b.Block.Txs.Hash(), c.SignedHeader.DataHash) || r.Height != h || len(r.TxsResults) != len(b.Block.Txs) {
		return nil, "", unavailable
	}
	for _, v := range r.TxsResults {
		if v == nil {
			return nil, "", unavailable
		}
	}
	results := cm.NewResults(r.TxsResults)
	if !bytes.Equal(results.Hash(), n.SignedHeader.LastResultsHash) {
		return nil, "", unavailable
	}
	following = hex.EncodeToString(n.SignedHeader.Hash())
	// Search only the pre-reserved canonical transfer. A failed result or an
	// unrelated transfer is not credited. Never infer absence from this scan.
	for i, raw := range b.Block.Txs {
		t, ok := archiveTransfer(raw, a.network, h)
		if !ok || hash(enc(t)) != expected || r.TxsResults[i].Code != 0 {
			continue
		}
		if out != nil {
			return nil, "", unavailable
		}
		rb, e := results[i].Marshal()
		if e != nil {
			return nil, "", unavailable
		}
		p := archivedReceiptProof{Header: c.SignedHeader, Next: n.SignedHeader, Keys: keys, NextKeys: nextKeys, Tx: b.Block.Txs.Proof(i), Result: rb, ResultProof: results.ProveResult(i)}
		v, e := p.verify(a.network, a.pin, tipHeight)
		if e != nil || v.ID != expected {
			return nil, "", unavailable
		}
		out = &p
	}
	return out, following, nil
}

// helper returns SHA-256 bytes without depending on chain runtime types.
func sha256Bytes(b []byte) []byte { v, _ := hex.DecodeString(hash(b)); return v }

type recoveryIntent struct {
	kind, id, from, to, value string
	start, expiry             int64
}

func (s *service) recoveryIntents(ctx context.Context, i invoice) ([]recoveryIntent, error) {
	list := []recoveryIntent{}
	var id string
	e := s.db.QueryRowContext(ctx, "SELECT receipt_id FROM submissions WHERE invoice_id=$1 AND status<>'confirmed'", i.ID).Scan(&id)
	if e == nil {
		list = append(list, recoveryIntent{"payment", id, i.Payer, i.Merchant, i.Amount, i.Start, i.Expiry})
	} else if !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	var start int64
	e = s.db.QueryRowContext(ctx, "SELECT x.receipt_id,r.start_height FROM refund_submissions x JOIN refunds r USING(invoice_id) WHERE x.invoice_id=$1 AND r.status<>'recorded'", i.ID).Scan(&id, &start)
	if e == nil {
		list = append(list, recoveryIntent{"refund", id, i.Merchant, i.Payer, i.Amount, start, 0})
	} else if !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	return list, nil
}
func (q recoveryIntent) matches(v light6.Payment, tip int64) bool {
	_, ok := amount(v.Fee)
	return digest.MatchString(q.id) && v.ID == q.id && v.From == q.from && v.To == q.to && v.Amount == q.value && v.Height > q.start && v.Height <= tip && ok
}
func (s *service) quarantineReceipt(ctx context.Context, invoiceID string, v light6.Payment, source, root string, height int64) error {
	if !digest.MatchString(root) || height < v.Height {
		return unavailable
	}
	_, e := s.db.ExecContext(ctx, `INSERT INTO receipt_quarantine(receipt_id,invoice_id,block_height,amount,fee,source,verified_height,verified_root) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(receipt_id) DO NOTHING`, v.ID, invoiceID, v.Height, v.Amount, v.Fee, source, height, root)
	if e != nil {
		return e
	}
	var owner, value, fee string
	var h int64
	e = s.db.QueryRowContext(ctx, "SELECT invoice_id,amount::text,fee::text,block_height FROM receipt_quarantine WHERE receipt_id=$1", v.ID).Scan(&owner, &value, &fee, &h)
	if e != nil || owner != invoiceID || value != v.Amount || fee != v.Fee || h != v.Height {
		return unavailable
	}
	return nil
}
func (s *service) recoverArchived(ctx context.Context, a *receiptArchive, id string, p proofState) (proofState, error) {
	i, e := getInvoice(ctx, s.db, id)
	if e != nil {
		return p, e
	}
	if p.Net != s.network || !digest.MatchString(p.Root) || p.Height < i.Start {
		return p, unavailable
	}
	list, e := s.recoveryIntents(ctx, i)
	if e != nil {
		return p, e
	}
	// Each intent gets at most one bounded historical block per worker tick.
	// Recent proofs remain the fast path; no archive calls after a found receipt.
	for _, q := range list {
		found := false
		for _, v := range p.History {
			if q.matches(v, p.Height) {
				found = true
				if q.kind == "payment" && v.Height > q.expiry {
					if e = s.quarantineReceipt(ctx, i.ID, v, "signed_wallet", p.Root, p.Height); e != nil {
						return p, e
					}
				}
			}
		}
		if found {
			continue
		}
		// Durable cursor exists even when the archive origin is disabled/offline.
		// A missing recent wallet receipt cannot prove that execution never happened.
		if _, e = s.db.ExecContext(ctx, `INSERT INTO receipt_archive_cursor(invoice_id,kind,receipt_id,next_height) VALUES($1,$2,$3,$4) ON CONFLICT(invoice_id,kind) DO NOTHING`, i.ID, q.kind, q.id, q.start+1); e != nil {
			return p, e
		}
		var raw []byte
		e = s.db.QueryRowContext(ctx, "SELECT proof FROM receipt_archive_evidence WHERE receipt_id=$1 AND invoice_id=$2 AND kind=$3", q.id, i.ID, q.kind).Scan(&raw)
		if e == nil {
			var ev archivedReceiptProof
			if len(raw) > receiptArchiveMaxProof || cjson.Unmarshal(raw, &ev) != nil {
				return p, unavailable
			}
			v, e := ev.verify(s.network, s.pin, p.Height)
			if e != nil || !q.matches(v, p.Height) || v.Height == p.Height && hex.EncodeToString(ev.Next.AppHash) != p.Root {
				return p, unavailable
			}
			if q.kind == "payment" && v.Height > q.expiry {
				if e = s.quarantineReceipt(ctx, i.ID, v, "signed_archive", hex.EncodeToString(ev.Next.AppHash), v.Height); e != nil {
					return p, e
				}
				continue
			}
			// Do not modify another invoice's shared proof cache.
			p.History = append(append([]light6.Payment{}, p.History...), v)
			continue
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return p, e
		}
		if a == nil {
			continue
		}
		if a.network != s.network || a.pin != s.pin {
			return p, unavailable
		}
		var next int64
		var nextHash, savedID string
		e = s.db.QueryRowContext(ctx, "SELECT next_height,next_hash,receipt_id FROM receipt_archive_cursor WHERE invoice_id=$1 AND kind=$2", i.ID, q.kind).Scan(&next, &nextHash, &savedID)
		if e != nil || savedID != q.id || next <= q.start {
			return p, unavailable
		}
		if next > p.Height {
			continue
		}
		c, cancel := context.WithTimeout(ctx, 12*time.Second)
		ev, following, problem := a.block(c, next, q.id, nextHash, p.Root, p.Height)
		cancel()
		if problem != nil {
			_, e = s.db.ExecContext(ctx, "UPDATE receipt_archive_cursor SET last_error='verified archive unavailable',checked_at=now() WHERE invoice_id=$1 AND kind=$2 AND next_height=$3", i.ID, q.kind, next)
			if e != nil {
				return p, e
			}
			continue // fresh signed wallet proof remains valid; never falsify it
		}
		tx, e := s.db.BeginTx(ctx, nil)
		if e != nil {
			return p, e
		}
		res, e := tx.ExecContext(ctx, `UPDATE receipt_archive_cursor SET next_height=$4,next_hash=$5,last_error=NULL,checked_at=now() WHERE invoice_id=$1 AND kind=$2 AND next_height=$3`, i.ID, q.kind, next, next+1, following)
		if e != nil {
			tx.Rollback()
			return p, e
		}
		n, e := res.RowsAffected()
		if e != nil || n != 1 {
			tx.Rollback()
			continue
		}
		if ev != nil {
			v, e := ev.verify(s.network, s.pin, p.Height)
			if e != nil || !q.matches(v, p.Height) || v.Height == p.Height && hex.EncodeToString(ev.Next.AppHash) != p.Root {
				tx.Rollback()
				return p, unavailable
			}
			body, e := cjson.Marshal(ev)
			if e != nil || len(body) > receiptArchiveMaxProof {
				tx.Rollback()
				return p, unavailable
			}
			if _, e = tx.ExecContext(ctx, `INSERT INTO receipt_archive_evidence(receipt_id,invoice_id,kind,block_height,proof) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, q.id, i.ID, q.kind, v.Height, body); e != nil {
				tx.Rollback()
				return p, e
			}
			if e = tx.Commit(); e != nil {
				return p, e
			}
			if q.kind == "payment" && v.Height > q.expiry {
				if e = s.quarantineReceipt(ctx, i.ID, v, "signed_archive", hex.EncodeToString(ev.Next.AppHash), v.Height); e != nil {
					return p, e
				}
			} else {
				p.History = append(append([]light6.Payment{}, p.History...), v)
			}
		} else if e = tx.Commit(); e != nil {
			return p, e
		}
	}
	return p, nil
}

// An unresolved reserved transaction must not disappear from the worker queue
// when a recent proof has rolled past the invoice deadline. Quarantine is a
// manual-review terminal outcome, not a successful payment.
func (s *service) receiptWorkPending(ctx context.Context, id string) (bool, error) {
	var pending bool
	e := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM submissions x WHERE x.invoice_id=$1 AND x.status<>'confirmed' AND NOT EXISTS(SELECT 1 FROM receipt_quarantine q WHERE q.receipt_id=x.receipt_id AND q.invoice_id=x.invoice_id))
 OR EXISTS(SELECT 1 FROM refund_submissions x JOIN refunds r USING(invoice_id) WHERE x.invoice_id=$1 AND r.status<>'recorded')`, id).Scan(&pending)
	return pending, e
}

func (s *service) receiptLateExists(ctx context.Context, id string) (bool, error) {
	var found bool
	e := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM receipt_quarantine WHERE invoice_id=$1)", id).Scan(&found)
	return found, e
}

// receiptEvidence provides authenticated, read-only historical positive
// evidence. A caller must independently pin the network/validator set, verify
// both signed headers and Merkle paths, and verify the original payment terms.
func (s *service) receiptEvidence(w http.ResponseWriter, r *http.Request, wallet, id string) {
	ctx := r.Context()
	if !refPattern.MatchString(id) {
		fail(w, 400, "invalid invoice ID")
		return
	}
	i, e := getInvoice(ctx, s.db, id)
	if e != nil || wallet != i.Payer && wallet != i.Merchant {
		fail(w, 404, "invoice not found")
		return
	}
	kind := r.URL.Query().Get("kind")
	var q recoveryIntent
	switch kind {
	case "", "payment":
		q = recoveryIntent{kind: "payment", from: i.Payer, to: i.Merchant, value: i.Amount, start: i.Start, expiry: i.Expiry}
		e = s.db.QueryRowContext(ctx, "SELECT receipt_id FROM submissions WHERE invoice_id=$1", i.ID).Scan(&q.id)
	case "refund":
		q = recoveryIntent{kind: "refund", from: i.Merchant, to: i.Payer, value: i.Amount}
		e = s.db.QueryRowContext(ctx, "SELECT x.receipt_id,r.start_height FROM refund_submissions x JOIN refunds r USING(invoice_id) WHERE x.invoice_id=$1", i.ID).Scan(&q.id, &q.start)
	default:
		fail(w, 400, "invalid receipt kind")
		return
	}
	if errors.Is(e, sql.ErrNoRows) {
		fail(w, 404, "historical evidence not found")
		return
	}
	if e != nil {
		fail(w, 503, "historical evidence unavailable")
		return
	}
	var raw []byte
	e = s.db.QueryRowContext(ctx, "SELECT proof FROM receipt_archive_evidence WHERE receipt_id=$1 AND invoice_id=$2 AND kind=$3", q.id, i.ID, q.kind).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		fail(w, 404, "historical evidence not found")
		return
	}
	p, freshErr := s.verified(ctx, i.Merchant)
	var ev archivedReceiptProof
	if e != nil || freshErr != nil || p.Net != s.network || !digest.MatchString(p.Root) || len(raw) > receiptArchiveMaxProof || cjson.Unmarshal(raw, &ev) != nil {
		fail(w, 503, "verified historical evidence unavailable")
		return
	}
	v, e := ev.verify(s.network, s.pin, p.Height)
	if e != nil || !q.matches(v, p.Height) || v.Height == p.Height && hex.EncodeToString(ev.Next.AppHash) != p.Root {
		fail(w, 503, "verified historical evidence unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 200, map[string]any{"format": "msl-testnet-historical-result-v1", "invoice_id": i.ID, "kind": q.kind, "receipt_id": v.ID, "block_height": v.Height, "late": q.kind == "payment" && v.Height > q.expiry, "evidence": json.RawMessage(raw), "verified_tip_height": p.Height, "verified_tip_root": p.Root})
}
