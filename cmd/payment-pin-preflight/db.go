package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/lib/pq"
	"msl.local/executor/internal/pinrotation"
)

var digest = regexp.MustCompile("^[a-f0-9]{64}$")
var requiredTables = []string{"gateway_identity", "auth_challenges", "auth_sessions", "merchants", "checkpoints", "invoices", "submissions", "invoice_receipts", "refunds", "outbox", "reconcile_jobs", "refund_submissions", "transfer_reservations", "webhook_subscriptions", "webhook_deliveries", "receipt_archive_cursor", "receipt_archive_evidence", "receipt_quarantine"}

type tableFingerprint struct {
	Name         string
	Rows         uint64
	Data, Schema string
}
type snapshot struct {
	database string
	floor    int64
	tables   []tableFingerprint
}

func (s snapshot) fingerprint() string {
	// Only already-computed digests, table names and row counts enter this.
	raw, _ := json.Marshal(s.tables)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func sameBackup(src, dst snapshot) error {
	if src.database == dst.database {
		return errors.New("restore must use a separately named isolated database")
	}
	if src.floor != dst.floor || !slices.Equal(src.tables, dst.tables) {
		return errors.New("backup differs: do not restore, rotate or reset any state")
	}
	return nil
}
func inspectDB(ctx context.Context, dsn string, a pinrotation.Anchor) (snapshot, error) {
	var result snapshot
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return result, errors.New("database configuration invalid")
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return result, errors.New("cannot open read-only repeatable snapshot")
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SET LOCAL TIME ZONE 'UTC'"); err != nil {
		return result, errors.New("database session setup failed")
	}
	var readOnly string
	if err = tx.QueryRowContext(ctx, "SHOW transaction_read_only").Scan(&readOnly); err != nil || readOnly != "on" {
		return result, errors.New("database transaction is not read-only")
	}
	return inspectSnapshot(ctx, tx, a)
}
func inspectSnapshot(ctx context.Context, tx *sql.Tx, a pinrotation.Anchor) (snapshot, error) {
	var result snapshot
	var err error
	if err = tx.QueryRowContext(ctx, "SELECT pg_catalog.current_database()").Scan(&result.database); err != nil {
		return result, errors.New("database identity unavailable")
	}
	var network, pin string
	var n int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM public.gateway_identity").Scan(&n); err != nil || n != 1 ||
		tx.QueryRowContext(ctx, "SELECT network,pin FROM public.gateway_identity WHERE singleton").Scan(&network, &pin) != nil || network != a.Network || pin != a.OldPin {
		return result, errors.New("database not bound to reviewed old network and validator pin")
	}
	if result.floor, err = checkFloor(ctx, tx, a); err != nil {
		return result, err
	}
	// Enumerate all public base tables so new payment tables are not silently
	// excluded from backup comparison. Do not query views or foreign tables.
	rows, err := tx.QueryContext(ctx, "SELECT c.relname,c.relkind::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid WHERE n.nspname='public' AND c.relkind IN ('r','p','f') ORDER BY c.relname")
	if err != nil {
		return result, errors.New("cannot enumerate payment tables")
	}
	var names []string
	for rows.Next() {
		var name, kind string
		if rows.Scan(&name, &kind) != nil || kind != "r" || len(names) >= 128 {
			rows.Close()
			return result, errors.New("unsupported payment schema table type or count")
		}
		names = append(names, name)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return result, errors.New("cannot enumerate payment tables")
	}
	for _, name := range requiredTables {
		if !slices.Contains(names, name) {
			return result, errors.New("payment schema incomplete")
		}
	}
	for _, name := range names {
		f, err := fingerprintTable(ctx, tx, name)
		if err != nil {
			return result, fmt.Errorf("table fingerprint failed for %s", name)
		}
		result.tables = append(result.tables, f)
	}
	return result, nil
}

// Verify persistent observed checkpoint floors before comparing backups.
func checkFloor(ctx context.Context, tx *sql.Tx, a pinrotation.Anchor) (int64, error) {
	var floor, previous int64
	var prevRoot string
	rows, err := tx.QueryContext(ctx, "SELECT height,root FROM (SELECT height,root FROM public.checkpoints UNION ALL SELECT checked_height,checked_root FROM public.invoices WHERE checked_height<>0 OR checked_root<>'' UNION ALL SELECT verified_height,verified_root FROM public.receipt_quarantine) q ORDER BY height,root")
	if err != nil {
		return 0, errors.New("checkpoint floor unavailable")
	}
	for rows.Next() {
		var height int64
		var root string
		if rows.Scan(&height, &root) != nil || height < 1 || height > a.OldHeight || !digest.MatchString(root) || height == a.OldHeight && root != a.OldRoot || height == previous && root != prevRoot {
			rows.Close()
			return 0, errors.New("checkpoint floor is newer, invalid or conflicting")
		}
		floor = max(floor, height)
		previous, prevRoot = height, root
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, errors.New("checkpoint floor unavailable")
	}
	var latest int64
	if err = tx.QueryRowContext(ctx, "SELECT greatest(COALESCE((SELECT max(block_height) FROM public.invoice_receipts),0),COALESCE((SELECT max(start_height) FROM public.invoices),0),COALESCE((SELECT max(start_height) FROM public.refunds),0),COALESCE((SELECT max(block_height) FROM public.receipt_archive_evidence),0),COALESCE((SELECT max(block_height) FROM public.receipt_quarantine),0))").Scan(&latest); err != nil || latest < 0 || latest > a.OldHeight {
		return 0, errors.New("payment records exceed the reviewed checkpoint floor")
	}
	return max(floor, latest), nil
}

// Individual SHA-256 row digests are computed inside PostgreSQL. Only hashes
// are streamed to this process; wallet/session/merchant data never enter logs.
func fingerprintTable(ctx context.Context, tx *sql.Tx, name string) (tableFingerprint, error) {
	f := tableFingerprint{Name: name}
	query := "SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.to_jsonb(t)::text,'UTF8')),'hex') FROM public." + pq.QuoteIdentifier(name) + " t ORDER BY 1"
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return f, err
	}
	h := sha256.New()
	for rows.Next() {
		var digestHex string
		if rows.Scan(&digestHex) != nil || !digest.MatchString(digestHex) {
			rows.Close()
			return f, errors.New("invalid row digest")
		}
		h.Write([]byte(digestHex + "\n"))
		f.Rows++
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return f, err
	}
	f.Data = hex.EncodeToString(h.Sum(nil))
	// Include column/default/constraint/index definitions even for empty tables.
	// Canonical definitions here are scoped to this schema, not a full cluster.
	rows, err = tx.QueryContext(ctx,
		"SELECT definition FROM ("+
			" SELECT 'column:'||a.attnum::text||':'||a.attname||':'||pg_catalog.format_type(a.atttypid,a.atttypmod)||':'||a.attnotnull::text||':'||a.attidentity::text||':'||a.attgenerated::text||':'||COALESCE(pg_catalog.pg_get_expr(d.adbin,d.adrelid),'') AS definition"+
			" FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON a.attrelid=c.oid JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid LEFT JOIN pg_catalog.pg_attrdef d ON a.attrelid=d.adrelid AND a.attnum=d.adnum WHERE n.nspname='public' AND c.relname=$1 AND a.attnum>0 AND NOT a.attisdropped"+
			" UNION ALL SELECT 'constraint:'||c.conname||':'||pg_catalog.pg_get_constraintdef(c.oid,true) FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_class t ON c.conrelid=t.oid JOIN pg_catalog.pg_namespace n ON t.relnamespace=n.oid WHERE n.nspname='public' AND t.relname=$1"+
			" UNION ALL SELECT 'index:'||pg_catalog.pg_get_indexdef(i.indexrelid) FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON i.indrelid=c.oid JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid WHERE n.nspname='public' AND c.relname=$1"+
			" ) definitions ORDER BY definition", name)
	if err != nil {
		return f, err
	}
	h = sha256.New()
	for rows.Next() {
		var definition string
		if rows.Scan(&definition) != nil {
			rows.Close()
			return f, errors.New("invalid schema definition")
		}
		raw, _ := json.Marshal(definition)
		h.Write(raw)
		h.Write([]byte{0})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return f, err
	}
	f.Schema = hex.EncodeToString(h.Sum(nil))
	return f, nil
}
