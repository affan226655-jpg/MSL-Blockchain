package main

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"net/http"
	"time"
)

//go:embed automatic.sql
var automaticSchema string

type reconcileJob struct{ InvoiceID, Merchant, Token string }

func enqueue(ctx context.Context, tx *sql.Tx, id string) error {
	_, e := tx.ExecContext(ctx, `INSERT INTO reconcile_jobs(invoice_id) VALUES($1) ON CONFLICT(invoice_id) DO UPDATE SET due_at=LEAST(reconcile_jobs.due_at,now())`, id)
	return e
}

// Claim a bounded lease. SKIP LOCKED permits concurrent workers without
// concurrent sends; this worker NEVER broadcasts a transaction.
func (s *service) claim(ctx context.Context) ([]reconcileJob, error) {
	token, e := randomID()
	if e != nil {
		return nil, e
	}
	rows, e := s.db.QueryContext(ctx, `WITH picked AS (
 SELECT invoice_id FROM reconcile_jobs WHERE due_at<=now() AND (lease_until IS NULL OR lease_until<now()) ORDER BY due_at,invoice_id LIMIT 8 FOR UPDATE SKIP LOCKED
 ) UPDATE reconcile_jobs j SET lease_token=$1,lease_until=now()+interval '90 seconds'
 FROM picked p WHERE j.invoice_id=p.invoice_id
 RETURNING j.invoice_id,(SELECT i.merchant FROM invoices i WHERE i.id=j.invoice_id)`, token)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	jobs := []reconcileJob{}
	for rows.Next() {
		var j reconcileJob
		j.Token = token
		if e = rows.Scan(&j.InvoiceID, &j.Merchant); e != nil {
			return nil, e
		}
		jobs = append(jobs, j)
	}
	return jobs, rows.Err()
}
func (s *service) finish(ctx context.Context, j reconcileJob, done bool, slow bool, problem error) error {
	if problem != nil {
		// Generic error; don't leak node responses or credential details.
		_, e := s.db.ExecContext(ctx, `UPDATE reconcile_jobs SET attempts=LEAST(attempts+1,10),due_at=now()+make_interval(secs=>LEAST(60,power(2,LEAST(attempts+1,6))::integer)),lease_token=NULL,lease_until=NULL,last_error='fresh verification unavailable' WHERE invoice_id=$1 AND lease_token=$2`, j.InvoiceID, j.Token)
		return e
	}
	if done {
		_, e := s.db.ExecContext(ctx, "DELETE FROM reconcile_jobs WHERE invoice_id=$1 AND lease_token=$2", j.InvoiceID, j.Token)
		return e
	}
	delay := 5
	if slow {
		delay = 30
	}
	_, e := s.db.ExecContext(ctx, `UPDATE reconcile_jobs SET attempts=0,due_at=now()+make_interval(secs=>$3),lease_token=NULL,lease_until=NULL,last_error=NULL WHERE invoice_id=$1 AND lease_token=$2`, j.InvoiceID, j.Token, delay)
	return e
}

// Reconcile authorized refund intents only against the exact pre-reserved
// signed transfer hash. Existing manual receipt recording remains separate.
func (s *service) reconcileRefund(ctx context.Context, i invoice, p proofState) (bool, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	var status, expected string
	var start int64
	e = tx.QueryRowContext(ctx, `SELECT r.status,r.start_height,COALESCE(x.receipt_id,'') FROM refunds r LEFT JOIN refund_submissions x ON x.invoice_id=r.invoice_id WHERE r.invoice_id=$1 FOR UPDATE OF r`, i.ID).Scan(&status, &start, &expected)
	if errors.Is(e, sql.ErrNoRows) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if status == "recorded" || expected == "" {
		return false, nil
	}
	for _, v := range p.History {
		if v.ID != expected || v.From != i.Merchant || v.To != i.Payer || v.Amount != i.Amount || v.Height <= start || v.Height > p.Height {
			continue
		}
		if _, e = tx.ExecContext(ctx, "UPDATE refunds SET status='recorded',receipt_id=$2,observed=now() WHERE invoice_id=$1", i.ID, expected); e != nil {
			return true, e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE refund_submissions SET status='confirmed' WHERE invoice_id=$1", i.ID); e != nil {
			return true, e
		}
		if e = event(ctx, tx, i, "refund_recorded"); e != nil {
			return true, e
		}
		return false, tx.Commit()
	}
	return true, nil
}
func (s *service) runOnce(ctx context.Context) error {
	jobs, e := s.claim(ctx)
	if e != nil {
		return e
	}
	// Fetch one fresh signed proof per merchant in this batch. This is
	// independent of mobile polling and prevents repeated requests per invoice.
	type result struct {
		proof proofState
		err   error
	}
	proofs := map[string]result{}
	for _, j := range jobs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		x, ok := proofs[j.Merchant]
		if !ok {
			c, cancel := context.WithTimeout(ctx, 24*time.Second)
			p, e := s.verified(c, j.Merchant)
			cancel()
			x = result{p, e}
			proofs[j.Merchant] = x
		}
		var i invoice
		var activeRefund, unresolved bool
		p, problem := x.proof, x.err
		if problem == nil {
			p, problem = s.recoverArchived(ctx, s.archive, j.InvoiceID, p)
		}
		if problem == nil {
			i, problem = s.reconcile(ctx, j.InvoiceID, p)
		}
		if problem == nil {
			activeRefund, problem = s.reconcileRefund(ctx, i, p)
		}
		if problem == nil {
			unresolved, problem = s.receiptWorkPending(ctx, j.InvoiceID)
		}
		done := problem == nil && !activeRefund && !unresolved && p.Height >= i.Expiry
		slow := problem == nil && p.Height >= i.Expiry && s.archive == nil
		if e = s.finish(ctx, j, done, slow, problem); e != nil {
			return e
		}
	}
	return nil
}
func (s *service) runReconciliation(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		// Bounded tick. Any uncompleted claim becomes eligible after lease expiry.
		c, cancel := context.WithTimeout(ctx, 90*time.Second)
		_ = s.runOnce(c)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Poll cached, durable verification state without issuing a blockchain RPC.
// It is a status view, not an independently verified proof.
func (s *service) invoiceStatus(w http.ResponseWriter, r *http.Request, wallet, id string) {
	if !refPattern.MatchString(id) {
		fail(w, 400, "invalid invoice ID")
		return
	}
	tx, e := s.db.BeginTx(r.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		fail(w, 503, "status unavailable")
		return
	}
	defer tx.Rollback()
	i, e := getInvoice(r.Context(), tx, id)
	if e != nil || wallet != i.Payer && wallet != i.Merchant {
		fail(w, 404, "invoice not found")
		return
	}
	var h int64
	var root string
	var checked sql.NullTime
	var syncErr sql.NullString
	e = tx.QueryRowContext(r.Context(), `SELECT checked_height,checked_root,checked_at,(SELECT last_error FROM reconcile_jobs WHERE invoice_id=i.id) FROM invoices i WHERE id=$1`, id).Scan(&h, &root, &checked, &syncErr)
	if e != nil {
		fail(w, 503, "status unavailable")
		return
	}
	stale := !checked.Valid || time.Since(checked.Time) > 90*time.Second || syncErr.Valid || s.lineage != nil && (h < s.lineage.Height || h == s.lineage.Height && root != s.lineage.Root)
	v := invoiceJSON(i, s.network)
	if stale || h >= i.Expiry {
		v["qr"] = ""
		v["checkout_qr"] = ""
		v["payment_link"] = ""
	}
	v["last_verified_height"] = h
	v["verified_root"] = root
	v["stale"] = stale
	v["checked_at"] = nil
	if checked.Valid {
		v["checked_at"] = checked.Time.UTC()
	}
	var historical, late bool
	if e = tx.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM receipt_archive_evidence WHERE invoice_id=$1),EXISTS(SELECT 1 FROM receipt_quarantine WHERE invoice_id=$1)", id).Scan(&historical, &late); e != nil {
		fail(w, 503, "status unavailable")
		return
	}
	v["archived_evidence"] = historical
	v["late_review"] = late
	v["sync_status"] = "verified"
	if stale {
		v["sync_status"] = "pending_fresh_proof"
	}
	var state string
	e = tx.QueryRowContext(r.Context(), "SELECT status FROM submissions WHERE invoice_id=$1", id).Scan(&state)
	if e == nil {
		if state == "submitting" {
			state = "confirmation_unknown"
		}
		v["submission_status"] = state
	} else if !errors.Is(e, sql.ErrNoRows) {
		fail(w, 503, "status unavailable")
		return
	}
	var rs, rsid, rsubmit string
	var rstart int64
	e = tx.QueryRowContext(r.Context(), `SELECT r.status,COALESCE(r.receipt_id,''),COALESCE(x.status,''),r.start_height FROM refunds r LEFT JOIN refund_submissions x ON x.invoice_id=r.invoice_id WHERE r.invoice_id=$1`, id).Scan(&rs, &rsid, &rsubmit, &rstart)
	if e == nil {
		if rsubmit == "submitting" {
			rsubmit = "confirmation_unknown"
		}
		v["refund_status"] = rs
		v["refund_start_height"] = rstart
		v["refund_receipt_id"] = rsid
		v["refund_submission_status"] = rsubmit
	} else if !errors.Is(e, sql.ErrNoRows) {
		fail(w, 503, "status unavailable")
		return
	}
	if tx.Commit() != nil {
		fail(w, 503, "status unavailable")
		return
	}
	reply(w, 200, v)
}
