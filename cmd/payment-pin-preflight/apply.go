package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	"github.com/lib/pq"
	"msl.local/executor/internal/paymentarchive"
	"msl.local/executor/internal/pinrotation"
	"os"
	"time"
)

// applyRotation is intentionally offline and separately opt-in. It performs
// the same read-only preflight on source and isolated restore, then rechecks
// the entire locked source before one transaction adds forward-only trust.
func encodeTransition(a pinrotation.Anchor, e pinrotation.Evidence) ([]byte, []byte, error) {
	ar, err := json.Marshal(a)
	if err != nil {
		return nil, nil, err
	}
	ev, err := json.Marshal(e)
	return ar, ev, err
}
func applyRotation(ctx context.Context, anchorPath, evidencePath string, stopped bool, sourceDSN, restoreDSN string, now time.Time, expectedGeneration int) error {
	if expectedGeneration < 0 || expectedGeneration >= pinrotation.MaxRotations {
		return errors.New("explicit independently recorded existing generation required")
	}
	if !stopped || sourceDSN == "" || restoreDSN == "" || sourceDSN == restoreDSN {
		return errors.New("explicit writer shutdown and distinct source/restore required")
	}
	var a pinrotation.Anchor
	var e pinrotation.Evidence
	if readReviewFile(anchorPath, 8192, &a) != nil || readReviewFile(evidencePath, 32<<20, &e) != nil || a.Network == mainNetwork {
		return errors.New("valid reviewed testnet transition required")
	}
	if err := pinrotation.Verify(a, e, now); err != nil {
		return err
	}
	// Marshal already-reviewed typed data so the exact verified bytes stored
	// below cannot change if files are replaced after verification.
	ar, ev, err := encodeTransition(a, e)
	if err != nil {
		return err
	}
	source, err := inspectDB(ctx, sourceDSN, a)
	if err != nil {
		return err
	}
	restore, err := inspectDB(ctx, restoreDSN, a)
	if err != nil {
		return err
	}
	if err = sameBackup(source, restore); err != nil {
		return err
	}
	db, err := sql.Open("postgres", sourceDSN)
	if err != nil {
		return errors.New("database unavailable")
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return errors.New("database unavailable")
	}
	defer conn.Close()
	var locked bool
	if conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", pinrotation.WriterLockID).Scan(&locked) != nil || !locked {
		return errors.New("active gateway writer or maintenance fence; stop it")
	}
	// Explicit transaction and NOWAIT table locks also reject active legacy
	// writers. Legacy binaries still require externally confirmed shutdown.
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range source.tables {
		if _, err = tx.ExecContext(ctx, "LOCK TABLE public."+pq.QuoteIdentifier(table.Name)+" IN ACCESS EXCLUSIVE MODE NOWAIT"); err != nil {
			return errors.New("payment table in use; stop all gateway writers")
		}
	}
	if _, err = tx.ExecContext(ctx, "SET LOCAL TIME ZONE 'UTC'"); err != nil {
		return err
	}
	lockedSource, err := inspectSnapshot(ctx, tx, a)
	if err != nil {
		return err
	}
	if lockedSource.database != source.database || lockedSource.fingerprint() != source.fingerprint() || lockedSource.floor != source.floor {
		return errors.New("source changed after backup review; no rotation")
	}
	// A checked old root must exactly cover the maximum observed checkpoint,
	// rather than skipping ahead to a new unrelated historical branch.
	var observed sql.NullInt64
	if err = tx.QueryRowContext(ctx, `SELECT max(height) FROM (SELECT height FROM public.checkpoints UNION ALL SELECT checked_height FROM public.invoices WHERE checked_height<>0 UNION ALL SELECT verified_height FROM public.receipt_quarantine) q`).Scan(&observed); err != nil {
		return err
	}
	if observed.Valid && observed.Int64 != a.OldHeight {
		return errors.New("review old checkpoint must equal the saved maximum verified height")
	}
	if _, err = tx.ExecContext(ctx, pinrotation.Schema); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE public.gateway_identity SET initial_pin=pin WHERE singleton AND initial_pin='' AND rotation_count=0"); err != nil {
		return err
	}
	l, err := pinrotation.Load(ctx, tx, a.Network, a.OldPin)
	if err != nil {
		return err
	}
	if l.Count != expectedGeneration {
		return errors.New("database rotation generation differs from independent operator record")
	}
	if len(ar)+len(ev) > pinrotation.MaxTotalEvidence {
		return errors.New("rotation evidence too large")
	}
	var total int64
	if err = tx.QueryRowContext(ctx, "SELECT COALESCE(sum(octet_length(anchor)+octet_length(evidence)),0) FROM public.gateway_pin_lineage").Scan(&total); err != nil || total+int64(len(ar)+len(ev)) > pinrotation.MaxTotalEvidence {
		return errors.New("rotation lineage evidence budget exceeded")
	}
	if err = sealVerifiedArchive(ctx, tx, l, a); err != nil {
		return err
	}
	// Recheck freshness after backup comparison and before committing.
	at := time.Now().UTC()
	if err = l.Add(a, e, at); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO public.gateway_pin_lineage(ordinal,anchor,evidence,activated_at,backup_fingerprint) VALUES($1,$2,$3,$4,$5)", l.Count, ar, ev, at, source.fingerprint()); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "UPDATE public.gateway_identity SET pin=$1,rotation_count=$2 WHERE singleton AND network=$3 AND pin=$4 AND rotation_count=$5", a.NewPin, l.Count, a.Network, a.OldPin, l.Count-1)
	if err != nil {
		return err
	}
	count, err := res.RowsAffected()
	if err != nil || count != 1 {
		return errors.New("old pin compare-and-swap failed")
	}
	if _, err = pinrotation.Load(ctx, tx, a.Network, a.NewPin); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Printf("OFFLINE TESTNET ROTATION COMMITTED: network %s, generation %d, new pin %s, signed floor %d, matched backup fingerprint %s\n", a.Network, l.Count, a.NewPin, l.Height, source.fingerprint())
	fmt.Fprintln(os.Stdout, "Payment/receipt records kept; old auth generation invalid. Restart only with independently reviewed matching configuration and fresh chain proof. No chain or production change.")
	return nil
}

// Verify every retained positive archive row using the SAME native signature,
// exact receipt ID, transaction/result Merkle checks and lineage resolver used
// in the gateway. A corrupt or unbound row stops migration; no row is deleted.
func sealVerifiedArchive(ctx context.Context, tx *sql.Tx, l *pinrotation.Lineage, a pinrotation.Anchor) error {
	var count, oversize int64
	if err := tx.QueryRowContext(ctx, "SELECT count(*),count(*) FILTER(WHERE octet_length(proof)>$1) FROM public.receipt_archive_evidence", paymentarchive.MaxProof).Scan(&count, &oversize); err != nil || oversize > 0 || count > 100000 {
		return errors.New("archive verification budget exceeded; retain all records and stop")
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.receipt_id,e.invoice_id,e.kind,e.block_height,e.proof,i.payer,i.merchant,i.amount::text,i.start_height,
 COALESCE((SELECT s.receipt_id FROM public.submissions s WHERE s.invoice_id=e.invoice_id),''),
 COALESCE((SELECT s.receipt_id FROM public.refund_submissions s WHERE s.invoice_id=e.invoice_id),''),
 COALESCE((SELECT r.start_height FROM public.refunds r WHERE r.invoice_id=e.invoice_id),0),
 z.pin,z.evidence_digest,z.max_header,z.generation
 FROM public.receipt_archive_evidence e JOIN public.invoices i ON i.id=e.invoice_id LEFT JOIN public.gateway_archive_seals z ON z.receipt_id=e.receipt_id`)
	if err != nil {
		return err
	}
	type pendingSeal struct{ id, digest string }
	var toSeal []pendingSeal
	for rows.Next() {
		var id, invoice, kind, payer, merchant, value, paymentID, refundID string
		var height, start, refundStart int64
		var raw []byte
		var sealPin, sealDigest sql.NullString
		var maxHeader, generation sql.NullInt64
		if rows.Scan(&id, &invoice, &kind, &height, &raw, &payer, &merchant, &value, &start, &paymentID, &refundID, &refundStart, &sealPin, &sealDigest, &maxHeader, &generation) != nil {
			rows.Close()
			return errors.New("archive row unavailable")
		}
		var seal *paymentarchive.Seal
		if sealPin.Valid {
			if !sealDigest.Valid || !maxHeader.Valid || !generation.Valid {
				rows.Close()
				return errors.New("archive seal incomplete")
			}
			seal = &paymentarchive.Seal{Digest: sealDigest.String, Pin: sealPin.String, MaxHeader: maxHeader.Int64, Generation: int(generation.Int64)}
		}
		var proof paymentarchive.Proof
		resolve, err := paymentarchive.StoredPin(l, a.OldPin, raw, seal)
		if err != nil || len(raw) > paymentarchive.MaxProof || cjson.Unmarshal(raw, &proof) != nil {
			rows.Close()
			return errors.New("archive proof malformed; retain records and stop")
		}
		v, err := proof.VerifyUsing(a.Network, resolve, a.OldHeight)
		if err != nil || v.ID != id || v.Height != height || v.Amount != value ||
			kind == "payment" && (id != paymentID || v.From != payer || v.To != merchant || height <= start) ||
			kind == "refund" && (id != refundID || v.From != merchant || v.To != payer || height <= refundStart) ||
			kind != "payment" && kind != "refund" {
			rows.Close()
			return errors.New("archive receipt or reservation verification failed; retain records and stop")
		}
		// Existing exact historical range remains authenticated; previously
		// sealed rows remain immutable. Only the closing current era is sealed.
		if seal == nil && (l.Count == 0 || height >= l.Height+1) {
			sum := sha256.Sum256(raw)
			toSeal = append(toSeal, pendingSeal{id, hex.EncodeToString(sum[:])})
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, v := range toSeal {
		if _, err = tx.ExecContext(ctx, "INSERT INTO public.gateway_archive_seals(receipt_id,evidence_digest,pin,max_header,generation) VALUES($1,$2,$3,$4,$5)", v.id, v.digest, a.OldPin, a.OldHeight+1, l.Count+1); err != nil {
			return err
		}
	}
	return nil
}
