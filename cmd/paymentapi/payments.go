package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"
)

func (s *service) createInvoice(w http.ResponseWriter, r *http.Request, wallet string) {
	var q struct {
		Payer, Reference, Amount string
		TTL                      int64
	}
	if readJSON(r, &q) != nil || !address(q.Payer) || q.Payer == wallet || !refPattern.MatchString(q.Reference) || q.TTL < 1 || q.TTL > 1000 {
		fail(w, 400, "invalid invoice terms")
		return
	}
	n, ok := amount(q.Amount)
	if !ok || n == 0 || n >= 2500000000 {
		fail(w, 400, "native amount must be below 25 MSL")
		return
	}
	p, e := s.verified(r.Context(), wallet)
	if e != nil {
		fail(w, 503, "verified state unavailable")
		return
	}
	if !p.Adaptive {
		fail(w, 409, "signed deadline policy inactive; API checkout paused")
		return
	}
	tx, e := s.db.BeginTx(r.Context(), nil)
	if e != nil {
		fail(w, 503, "database unavailable")
		return
	}
	defer tx.Rollback()
	var owner string
	if e = tx.QueryRowContext(r.Context(), "SELECT wallet FROM merchants WHERE wallet=$1 FOR UPDATE", wallet).Scan(&owner); e != nil {
		fail(w, 403, "merchant profile required")
		return
	}
	var existing string
	e = tx.QueryRowContext(r.Context(), "SELECT id FROM invoices WHERE merchant=$1 AND reference=$2", wallet, q.Reference).Scan(&existing)
	if e == nil {
		i, e := getInvoice(r.Context(), tx, existing)
		if e != nil || i.Payer != q.Payer || i.Amount != q.Amount || i.Expiry-i.Start != q.TTL {
			fail(w, 409, "reference reused with different terms")
			return
		}
		if tx.Commit() != nil {
			fail(w, 503, "database unavailable")
			return
		}
		i, e = s.reconcile(r.Context(), existing, p)
		if e != nil {
			fail(w, 503, "invoice reconciliation unavailable")
			return
		}
		reply(w, 200, invoiceJSON(i, s.network))
		return
	}
	if !errors.Is(e, sql.ErrNoRows) {
		fail(w, 503, "database unavailable")
		return
	}
	var overlap bool
	if e = tx.QueryRowContext(r.Context(), "SELECT EXISTS (SELECT 1 FROM invoices WHERE merchant=$1 AND payer=$2 AND expiry_height>$3)", wallet, q.Payer, p.Height).Scan(&overlap); e != nil {
		fail(w, 503, "database unavailable")
		return
	}
	if overlap {
		fail(w, 409, "payer already has an overlapping invoice window")
		return
	}
	rnd, e := randomID()
	if e != nil {
		fail(w, 503, "unavailable")
		return
	}
	id := "i_" + rnd[:32]
	if _, e = tx.ExecContext(r.Context(), "INSERT INTO invoices(id,merchant,payer,reference,amount,start_height,expiry_height,checked_height,checked_root,checked_at) VALUES($1,$2,$3,$4,$5,$6,$7,$6,$8,now())", id, wallet, q.Payer, q.Reference, q.Amount, p.Height, p.Height+q.TTL, p.Root); e != nil || enqueue(r.Context(), tx, id) != nil || tx.Commit() != nil {
		fail(w, 503, "database unavailable")
		return
	}
	i := invoice{ID: id, Merchant: wallet, Payer: q.Payer, Reference: q.Reference, Amount: q.Amount, Status: "pending", Start: p.Height, Expiry: p.Height + q.TTL}
	reply(w, 201, invoiceJSON(i, s.network))
}
func event(ctx context.Context, tx *sql.Tx, i invoice, kind string) error {
	_, e := tx.ExecContext(ctx, "INSERT INTO outbox(event_id,merchant,kind,invoice_id) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", i.ID+":"+kind, i.Merchant, kind, i.ID)
	return e
}
func (s *service) reconcile(ctx context.Context, id string, p proofState) (invoice, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return invoice{}, e
	}
	defer tx.Rollback()
	var locked, checkedRoot string
	var checkedHeight int64
	if e = tx.QueryRowContext(ctx, "SELECT id,checked_height,checked_root FROM invoices WHERE id=$1 FOR UPDATE", id).Scan(&locked, &checkedHeight, &checkedRoot); e != nil {
		return invoice{}, e
	}
	i, e := getInvoice(ctx, tx, id)
	if e != nil || p.Net != s.network || p.Height < i.Start || p.Height < checkedHeight || p.Height == checkedHeight && p.Root != checkedRoot {
		return i, unavailable
	}
	for _, r := range p.History {
		if r.From != i.Payer || r.To != i.Merchant || r.Height <= i.Start || r.Height > i.Expiry || r.Height > p.Height || !digest.MatchString(r.ID) {
			continue
		}
		n, ok := amount(r.Amount)
		_, feeOK := amount(r.Fee)
		if !ok || !feeOK || n == 0 {
			return i, unavailable
		}
		if _, e = tx.ExecContext(ctx, "INSERT INTO invoice_receipts(receipt_id,invoice_id,amount,block_height,fee) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING", r.ID, i.ID, r.Amount, r.Height, r.Fee); e != nil {
			return i, e
		}
		var owner, a, f string
		var h int64
		if e = tx.QueryRowContext(ctx, "SELECT invoice_id,amount::text,fee::text,block_height FROM invoice_receipts WHERE receipt_id=$1", r.ID).Scan(&owner, &a, &f, &h); e != nil || owner != i.ID || a != r.Amount || f != r.Fee || h != r.Height {
			return i, errors.New("conflicting receipt")
		}
	}
	var count int
	var total, only string
	if e = tx.QueryRowContext(ctx, "SELECT count(*),COALESCE(sum(amount),0)::text,COALESCE(min(receipt_id),'') FROM invoice_receipts WHERE invoice_id=$1", i.ID).Scan(&count, &total, &only); e != nil {
		return i, e
	}
	var expected string
	e = tx.QueryRowContext(ctx, "SELECT receipt_id FROM submissions WHERE invoice_id=$1", i.ID).Scan(&expected)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return i, e
	}
	var late bool
	if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM receipt_quarantine WHERE invoice_id=$1)", i.ID).Scan(&late); e != nil {
		return i, e
	}
	status := "pending"
	receipt := i.ReceiptID
	switch {
	case late:
		status = "review"
	case count == 1 && total == i.Amount && expected != "" && expected == only:
		status = "confirmed"
		receipt = only
	case count > 0:
		status = "review"
	case p.Height >= i.Expiry:
		status = "expired_unconfirmed"
	}
	// A prior credit never disappears merely because the node's recent history was pruned.
	if i.ReceiptID != "" && receipt != i.ReceiptID {
		return i, errors.New("receipt mismatch")
	}
	if status == "confirmed" {
		if _, e = tx.ExecContext(ctx, "UPDATE submissions SET status='confirmed' WHERE invoice_id=$1 AND receipt_id=$2", i.ID, receipt); e != nil {
			return i, e
		}
	}
	if i.Status != status || i.ReceiptID != receipt {
		if _, e = tx.ExecContext(ctx, "UPDATE invoices SET status=$2,receipt_id=NULLIF($3,''),observed=CASE WHEN $2='confirmed' THEN COALESCE(observed,now()) ELSE observed END WHERE id=$1", i.ID, status, receipt); e != nil {
			return i, e
		}
		if e = event(ctx, tx, i, status); e != nil {
			return i, e
		}
	}
	if _, e = tx.ExecContext(ctx, "UPDATE invoices SET checked_height=$2,checked_root=$3,checked_at=now() WHERE id=$1", i.ID, p.Height, p.Root); e != nil {
		return i, e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE reconcile_jobs SET last_error=NULL WHERE invoice_id=$1", i.ID); e != nil {
		return i, e
	}
	if e = tx.Commit(); e != nil {
		return i, e
	}
	i.Status = status
	i.ReceiptID = receipt
	return i, nil
}
func (s *service) invoice(w http.ResponseWriter, r *http.Request, wallet, id string) {
	if !refPattern.MatchString(id) {
		fail(w, 400, "invalid invoice ID")
		return
	}
	i, e := getInvoice(r.Context(), s.db, id)
	if e != nil || wallet != i.Payer && wallet != i.Merchant {
		fail(w, 404, "invoice not found")
		return
	}
	p, e := s.verified(r.Context(), i.Merchant)
	if e != nil {
		fail(w, 503, "fresh invoice proof unavailable; do not treat as paid")
		return
	}
	p, e = s.recoverArchived(r.Context(), s.archive, id, p)
	if e != nil {
		fail(w, 503, "historical reconciliation unavailable")
		return
	}
	i, e = s.reconcile(r.Context(), id, p)
	if e != nil {
		fail(w, 503, "invoice reconciliation unavailable")
		return
	}
	if _, e = s.reconcileRefund(r.Context(), i, p); e != nil {
		fail(w, 503, "refund reconciliation unavailable")
		return
	}
	s.invoiceStatus(w, r, wallet, id)
}
func (s *service) estimate(w http.ResponseWriter, r *http.Request, wallet string) {
	var q struct{ InvoiceID string }
	if readJSON(r, &q) != nil {
		fail(w, 400, "invalid estimate")
		return
	}
	i, e := getInvoice(r.Context(), s.db, q.InvoiceID)
	if e != nil || wallet != i.Payer {
		fail(w, 404, "invoice not found")
		return
	}
	p, e := s.verified(r.Context(), wallet)
	if e != nil {
		fail(w, 503, "verified state unavailable")
		return
	}
	if i.Status != "pending" || p.Height >= i.Expiry || !p.Adaptive {
		fail(w, 409, "invoice no longer open")
		return
	}
	v, ok := amount(i.Amount)
	f, fok := amount(p.Fee)
	b, bok := amount(p.Balance)
	if !ok || !fok || !bok || f < 100 || f > 1000000 || v > b || f > b-v {
		fail(w, 409, "insufficient funds or invalid native fee")
		return
	}
	reply(w, 200, map[string]any{"invoice_id": i.ID, "to": i.Merchant, "amount": i.Amount, "fee": p.Fee, "total": fmt.Sprint(v + f), "remaining": fmt.Sprint(b - v - f), "nonce": p.Nonce, "verified_height": p.Height, "expiry_height": i.Expiry, "network": s.network, "asset": "MSL", "adaptive": p.Adaptive, "window_start": p.Height + 1, "window_until": min(p.Height+100, i.Expiry)})
}
func (s *service) existingSubmission(ctx context.Context, invoiceID, payer, key, packetHash string) (map[string]any, bool, error) {
	var idem, h, state, id string
	e := s.db.QueryRowContext(ctx, "SELECT idem,packet_hash,status,receipt_id FROM submissions WHERE invoice_id=$1 AND payer=$2", invoiceID, payer).Scan(&idem, &h, &state, &id)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, false, nil
	}
	if e != nil {
		return nil, false, e
	}
	if idem != key || h != packetHash {
		return nil, true, errors.New("submission already exists")
	}
	if state == "submitting" {
		state = "confirmation_unknown"
	}
	return map[string]any{"invoice_id": invoiceID, "receipt_id": id, "submission_status": state, "warning": "verify signed history; no automatic replay"}, true, nil
}
func (s *service) submit(w http.ResponseWriter, r *http.Request, wallet string) {
	var q struct {
		InvoiceID string
		Transfer  transfer
	}
	key := r.Header.Get("Idempotency-Key")
	if readJSON(r, &q) != nil || len(key) < 8 || !refPattern.MatchString(key) {
		fail(w, 400, "signed transfer and idempotency key required")
		return
	}
	i, e := getInvoice(r.Context(), s.db, q.InvoiceID)
	if e != nil || i.Payer != wallet {
		fail(w, 404, "invoice not found")
		return
	}
	packetHash := hash(enc(packet{q.Transfer}))
	receiptID := hash(enc(q.Transfer))
	if existing, found, e := s.existingSubmission(r.Context(), i.ID, wallet, key, packetHash); found || e != nil {
		if e != nil {
			fail(w, 409, "submission already exists or unavailable")
			return
		}
		reply(w, 200, existing)
		return
	}
	p, e := s.verified(r.Context(), wallet)
	if e != nil {
		fail(w, 503, "verified sender state unavailable")
		return
	}
	if i.Status != "pending" || !invoiceDeadlineOK(q.Transfer, p, i.Start, i.Expiry) || !validTransfer(q.Transfer, p, s.network, wallet, i.Merchant, i.Amount) {
		fail(w, 400, "signed transfer does not match invoice or fresh chain state")
		return
	}
	// Before reserving an outgoing write, also reconcile direct deposits using
	// a fresh merchant proof. Existing paid or review invoices cannot submit again.
	merchantProof, e := s.verified(r.Context(), i.Merchant)
	if e != nil {
		fail(w, 503, "verified merchant state unavailable")
		return
	}
	i, e = s.reconcile(r.Context(), i.ID, merchantProof)
	if e != nil || i.Status != "pending" || merchantProof.Height >= i.Expiry {
		fail(w, 409, "invoice requires reconciliation")
		return
	}
	tx, e := s.db.BeginTx(r.Context(), nil)
	if e != nil {
		fail(w, 503, "database unavailable")
		return
	}
	defer tx.Rollback()
	var state string
	if e = tx.QueryRowContext(r.Context(), "SELECT status FROM invoices WHERE id=$1 FOR UPDATE", i.ID).Scan(&state); e != nil || state != "pending" {
		fail(w, 409, "invoice not pending")
		return
	}
	// Commit reservation before any network call. Uncertain delivery is never
	// retried automatically, even if the process stops after dispatch.
	if e = reserveTransfer(r.Context(), tx, receiptID, "payment", i.ID); e == nil {
		_, e = tx.ExecContext(r.Context(), "INSERT INTO submissions(invoice_id,payer,idem,receipt_id,packet_hash,status) VALUES($1,$2,$3,$4,$5,'submitting')", i.ID, wallet, key, receiptID, packetHash)
	}
	if e != nil {
		_ = tx.Rollback()
		if existing, found, err := s.existingSubmission(r.Context(), i.ID, wallet, key, packetHash); found && err == nil {
			reply(w, 200, existing)
			return
		}
		fail(w, 409, "submission already reserved or unavailable")
		return
	}
	if enqueue(r.Context(), tx, i.ID) != nil || tx.Commit() != nil {
		fail(w, 503, "reservation unavailable; verify history")
		return
	}
	code, sendErr := s.chain.Submit(r.Context(), packet{q.Transfer})
	status := "confirmation_unknown"
	if sendErr == nil && code == 202 {
		status = "broadcast"
	} else if sendErr == nil && code >= 400 && code < 500 && code != 408 && code != 429 {
		status = "rejected"
	}
	// Persist even if the caller disconnected; if this fails 'submitting' is unknown.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, e = s.db.ExecContext(ctx, "UPDATE submissions SET status=$2 WHERE invoice_id=$1 AND status='submitting'", i.ID, status); e != nil {
		status = "confirmation_unknown"
	}
	reply(w, 202, map[string]any{"invoice_id": i.ID, "receipt_id": receiptID, "submission_status": status, "warning": "not a confirmation; verify signed history"})
}
func (s *service) refund(w http.ResponseWriter, r *http.Request, wallet string) {
	var q struct{ InvoiceID string }
	if readJSON(r, &q) != nil {
		fail(w, 400, "invalid refund request")
		return
	}
	i, e := getInvoice(r.Context(), s.db, q.InvoiceID)
	if e != nil || i.Merchant != wallet {
		fail(w, 404, "invoice not found")
		return
	}
	p, e := s.verified(r.Context(), wallet)
	if e != nil {
		fail(w, 503, "fresh state unavailable")
		return
	}
	i, e = s.reconcile(r.Context(), i.ID, p)
	if e != nil || i.Status != "confirmed" {
		fail(w, 409, "unique verified incoming receipt required")
		return
	}
	tx, e := s.db.BeginTx(r.Context(), nil)
	if e != nil {
		fail(w, 503, "database unavailable")
		return
	}
	defer tx.Rollback()
	var state string
	if e = tx.QueryRowContext(r.Context(), "SELECT status FROM invoices WHERE id=$1 FOR UPDATE", i.ID).Scan(&state); e != nil || state != "confirmed" {
		fail(w, 409, "invoice requires review")
		return
	}
	id, e := randomID()
	if e != nil {
		fail(w, 503, "unavailable")
		return
	}
	if _, e = tx.ExecContext(r.Context(), "INSERT INTO refunds(invoice_id,id,start_height) VALUES($1,$2,$3)", i.ID, "r_"+id[:32], p.Height); e != nil {
		fail(w, 409, "refund already requested or unavailable")
		return
	}
	if e = event(r.Context(), tx, i, "refund_review"); e != nil || enqueue(r.Context(), tx, i.ID) != nil || tx.Commit() != nil {
		fail(w, 503, "database unavailable")
		return
	}
	reply(w, 201, map[string]any{"invoice_id": i.ID, "refund_id": "r_" + id[:32], "to": i.Payer, "amount": i.Amount, "asset": "MSL", "fee": p.Fee, "start_height": p.Height, "status": "review", "warning": "merchant must explicitly review and sign on device; no automatic send"})
}
func (s *service) recordRefund(w http.ResponseWriter, r *http.Request, wallet string) {
	var q struct{ InvoiceID, ReceiptID string }
	if readJSON(r, &q) != nil || !digest.MatchString(q.ReceiptID) {
		fail(w, 400, "invalid receipt")
		return
	}
	i, e := getInvoice(r.Context(), s.db, q.InvoiceID)
	if e != nil || i.Merchant != wallet {
		fail(w, 404, "invoice not found")
		return
	}
	p, e := s.verified(r.Context(), wallet)
	if e != nil {
		fail(w, 503, "fresh state unavailable")
		return
	}
	i, e = s.reconcile(r.Context(), i.ID, p)
	if e != nil || i.Status != "confirmed" {
		fail(w, 409, "invoice requires review")
		return
	}
	tx, e := s.db.BeginTx(r.Context(), nil)
	if e != nil {
		fail(w, 503, "database unavailable")
		return
	}
	defer tx.Rollback()
	var status string
	var start int64
	if e = tx.QueryRowContext(r.Context(), "SELECT status,start_height FROM refunds WHERE invoice_id=$1 FOR UPDATE", i.ID).Scan(&status, &start); e != nil || status != "review" {
		fail(w, 409, "refund unavailable or already recorded")
		return
	}
	var expected string
	e = tx.QueryRowContext(r.Context(), "SELECT receipt_id FROM refund_submissions WHERE invoice_id=$1", i.ID).Scan(&expected)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		fail(w, 503, "refund status unavailable")
		return
	}
	if expected != "" && expected != q.ReceiptID {
		fail(w, 409, "refund receipt differs from reserved transaction")
		return
	}
	found := false
	for _, v := range p.History {
		if v.ID == q.ReceiptID && v.From == wallet && v.To == i.Payer && v.Amount == i.Amount && v.Height > start && v.Height <= p.Height {
			found = true
		}
	}
	if !found {
		fail(w, 409, "matching verified full refund receipt required")
		return
	}
	if _, e = tx.ExecContext(r.Context(), "UPDATE refunds SET status='recorded',receipt_id=$2,observed=now() WHERE invoice_id=$1", i.ID, q.ReceiptID); e != nil {
		fail(w, 409, "refund receipt already used or unavailable")
		return
	}
	if _, e = tx.ExecContext(r.Context(), "UPDATE refund_submissions SET status='confirmed' WHERE invoice_id=$1", i.ID); e != nil {
		fail(w, 503, "refund unavailable")
		return
	}
	if e = event(r.Context(), tx, i, "refund_recorded"); e != nil || tx.Commit() != nil {
		fail(w, 503, "database unavailable")
		return
	}
	reply(w, 200, map[string]string{"invoice_id": i.ID, "receipt_id": q.ReceiptID, "status": "recorded"})
}
func (s *service) report(w http.ResponseWriter, r *http.Request, wallet string) {
	period := r.URL.Query().Get("period")
	layout := "2006-01-02"
	if len(period) == 7 {
		layout = "2006-01"
	}
	start, e := time.Parse(layout, period)
	if e != nil {
		fail(w, 400, "period must be YYYY-MM or YYYY-MM-DD")
		return
	}
	end := start.AddDate(0, 0, 1)
	if len(period) == 7 {
		end = start.AddDate(0, 1, 0)
	}
	var gross, returned string
	var sales, refunds, review int
	if e = s.db.QueryRowContext(r.Context(), `SELECT count(*),COALESCE(sum(amount),0)::text FROM invoices WHERE merchant=$1 AND status='confirmed' AND observed>=$2 AND observed<$3`, wallet, start, end).Scan(&sales, &gross); e != nil {
		fail(w, 503, "report unavailable")
		return
	}
	if e = s.db.QueryRowContext(r.Context(), `SELECT count(*),COALESCE(sum(i.amount),0)::text FROM refunds r JOIN invoices i ON i.id=r.invoice_id WHERE i.merchant=$1 AND r.status='recorded' AND r.observed>=$2 AND r.observed<$3`, wallet, start, end).Scan(&refunds, &returned); e != nil {
		fail(w, 503, "report unavailable")
		return
	}
	if e = s.db.QueryRowContext(r.Context(), "SELECT count(*) FROM invoices WHERE merchant=$1 AND status='review'", wallet).Scan(&review); e != nil {
		fail(w, 503, "report unavailable")
		return
	}
	var net string
	if e = s.db.QueryRowContext(r.Context(), "SELECT ($1::numeric-$2::numeric)::text", gross, returned).Scan(&net); e != nil {
		fail(w, 503, "report unavailable")
		return
	}
	reply(w, 200, map[string]any{"period": period, "sales": sales, "refunds": refunds, "gross": gross, "returned": returned, "net": net, "review": review, "asset": "MSL", "date_basis": "UTC verification observation, not settlement"})
}
func (s *service) events(w http.ResponseWriter, r *http.Request, wallet string) {
	rows, e := s.db.QueryContext(r.Context(), "SELECT event_id,kind,invoice_id,created FROM outbox WHERE merchant=$1 ORDER BY created DESC,event_id LIMIT 100", wallet)
	if e != nil {
		fail(w, 503, "events unavailable")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, k, invoiceID string
		var at time.Time
		if e = rows.Scan(&id, &k, &invoiceID, &at); e != nil {
			fail(w, 503, "events unavailable")
			return
		}
		out = append(out, map[string]any{"id": id, "kind": k, "invoice_id": invoiceID, "observed": at.UTC()})
	}
	if rows.Err() != nil {
		fail(w, 503, "events unavailable")
		return
	}
	reply(w, 200, map[string]any{"events": out, "warning": "authenticated poll; outbound webhook delivery not enabled"})
}
