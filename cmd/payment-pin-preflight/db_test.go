package main

import (
	"context"
	"database/sql"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"msl.local/executor/internal/pinrotation"
)

func TestPreflightRequiresMaintenanceAndStrictInput(t *testing.T) {
	ctx := context.Background()
	if run(ctx, "", "", false, "", "", time.Now()) == nil {
		t.Fatal("maintenance acknowledgement omitted")
	}
	p := filepath.Join(t.TempDir(), "malformed.json")
	if os.WriteFile(p, []byte("{\"Version\":1,\"Unknown\":true}"), 0600) != nil {
		t.Fatal("fixture")
	}
	var a pinrotation.Anchor
	if readReviewFile(p, 1000, &a) == nil {
		t.Fatal("unknown field accepted")
	}
	if os.WriteFile(p, []byte("{\"Version\":1} {}"), 0600) != nil {
		t.Fatal("fixture")
	}
	if readReviewFile(p, 1000, &a) == nil {
		t.Fatal("trailing input accepted")
	}
	if os.WriteFile(p, []byte("{\"Version\":1,\"Version\":2}"), 0600) != nil {
		t.Fatal("fixture")
	}
	if readReviewFile(p, 1000, &a) == nil {
		t.Fatal("duplicate field accepted")
	}
	if readReviewFile(p, 1, &a) == nil {
		t.Fatal("oversized input accepted")
	}
	if sameBackup(snapshot{database: "same"}, snapshot{database: "same"}) == nil {
		t.Fatal("same DB accepted as backup")
	}
}

// TestOnlyDisposablePostgres requires a freshly initialized QA-only cluster,
// never production DSNs. The test clones a known database and intentionally
// corrupts only that clone. Run with MSL_PIN_QA_PG_DATA pointing to that
// private data directory and user agent, TCP loopback port 38574.
func TestOnlyDisposablePostgres(t *testing.T) {
	data := os.Getenv("MSL_PIN_QA_PG_DATA")
	if data == "" {
		t.Skip("disposable PostgreSQL fixture not configured")
	}
	if !strings.Contains(data, "/p1-recovery/pg/data") {
		t.Fatal("QA-only data directory required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	base := "host=127.0.0.1 port=38574 user=agent sslmode=disable dbname="
	admin, err := sql.Open("postgres", base+"postgres")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	var actual string
	if admin.QueryRowContext(ctx, "SHOW data_directory").Scan(&actual) != nil || actual != data {
		t.Fatal("wrong QA-only PostgreSQL cluster")
	}
	exec := func(db *sql.DB, q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(admin, "CREATE DATABASE pin_preflight_live")
	defer admin.Exec("DROP DATABASE pin_preflight_restore")
	defer admin.Exec("DROP DATABASE pin_preflight_live")
	src, err := sql.Open("postgres", base+"pin_preflight_live")
	if err != nil {
		t.Fatal(err)
	}
	a := pinrotation.Anchor{Version: 1, Network: strings.Repeat("a", 64), OldPin: strings.Repeat("b", 64), NewPin: strings.Repeat("c", 64), OldHeight: 100, NewHeight: 102, OldRoot: strings.Repeat("d", 64), NewRoot: strings.Repeat("e", 64)}
	for _, file := range []string{"schema.sql", "automatic.sql", "webhook.sql", "receipt_archive.sql"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "cmd", "paymentapi", file))
		if err != nil {
			t.Fatal(err)
		}
		exec(src, string(raw))
	}
	exec(src, "INSERT INTO public.gateway_identity(singleton,network,pin) VALUES(true,$1,$2)", a.Network, a.OldPin)
	exec(src, "INSERT INTO public.merchants(wallet,id,name) VALUES('test-sender','merchant-one','QA only')")
	exec(src, "INSERT INTO public.checkpoints(wallet,height,root) VALUES('test-sender',100,$1)", a.OldRoot)
	exec(src, "INSERT INTO public.invoices(id,merchant,payer,reference,amount,start_height,expiry_height,checked_height,checked_root) VALUES('invoice-one','test-sender','test-receiver','ref',100,90,110,100,$1)", a.OldRoot)
	exec(src, "INSERT INTO public.invoice_receipts(receipt_id,invoice_id,amount,block_height,fee) VALUES('receipt-one','invoice-one',100,98,100)")
	exec(src, "INSERT INTO public.receipt_archive_cursor(invoice_id,kind,receipt_id,next_height) VALUES('invoice-one','payment','archived-receipt',99)")
	exec(src, "INSERT INTO public.receipt_archive_evidence(receipt_id,invoice_id,kind,block_height,proof) VALUES('archived-receipt','invoice-one','payment',97,$1)", []byte("disposable archived proof fixture"))
	exec(src, "INSERT INTO public.receipt_quarantine(receipt_id,invoice_id,block_height,amount,fee,source,verified_height,verified_root) VALUES('late-receipt','invoice-one',99,100,100,'signed_wallet',100,$1)", a.OldRoot)
	src.Close()
	bin := os.Getenv("MSL_PIN_QA_PG_BIN")
	if bin == "" {
		t.Fatal("QA PostgreSQL pg_dump/pg_restore directory required")
	}
	exec(admin, "CREATE DATABASE pin_preflight_restore")
	dump := filepath.Join(t.TempDir(), "disposable-payment-backup.dump")
	for _, command := range [][]string{
		{filepath.Join(bin, "pg_dump"), "--host=127.0.0.1", "--port=38574", "--username=agent", "--format=custom", "--file=" + dump, "pin_preflight_live"},
		{filepath.Join(bin, "pg_restore"), "--host=127.0.0.1", "--port=38574", "--username=agent", "--exit-on-error", "--dbname=pin_preflight_restore", dump},
	} {
		if _, err := osexec.CommandContext(ctx, command[0], command[1:]...).CombinedOutput(); err != nil {
			t.Fatal("disposable dump/restore failed", err)
		}
	}
	t.Log("Disposable source database backed up using pg_dump and restored using pg_restore")
	b, err := inspectDB(ctx, base+"pin_preflight_live", a)
	if err != nil {
		t.Fatal(err)
	}
	r, err := inspectDB(ctx, base+"pin_preflight_restore", a)
	if err != nil {
		t.Fatal(err)
	}
	if b.floor != 100 || sameBackup(b, r) != nil || len(b.tables) < 18 {
		t.Fatal("matching restored copy not accepted")
	}
	t.Logf("Matching restored backup verified across %d tables", len(b.tables))
	dst, err := sql.Open("postgres", base+"pin_preflight_restore")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	exec(dst, "UPDATE public.invoices SET amount=101 WHERE id='invoice-one'")
	r, err = inspectDB(ctx, base+"pin_preflight_restore", a)
	if err != nil {
		t.Fatal(err)
	}
	if sameBackup(b, r) == nil {
		t.Fatal("changed backup row accepted")
	}
	exec(dst, "UPDATE public.invoices SET amount=100 WHERE id='invoice-one'")
	exec(dst, "UPDATE public.receipt_archive_evidence SET proof=$1", []byte("altered"))
	r, err = inspectDB(ctx, base+"pin_preflight_restore", a)
	if err != nil {
		t.Fatal(err)
	}
	if sameBackup(b, r) == nil {
		t.Fatal("changed archived evidence accepted")
	}
	exec(dst, "UPDATE public.receipt_archive_evidence SET proof=$1", []byte("disposable archived proof fixture"))
	exec(dst, "UPDATE public.receipt_quarantine SET verified_height=101")
	if _, err = inspectDB(ctx, base+"pin_preflight_restore", a); err == nil {
		t.Fatal("later quarantined signed proof accepted")
	}
	exec(dst, "UPDATE public.receipt_quarantine SET verified_height=100")
	exec(dst, "UPDATE public.receipt_archive_evidence SET block_height=101")
	if _, err = inspectDB(ctx, base+"pin_preflight_restore", a); err == nil {
		t.Fatal("later archived receipt accepted")
	}
	exec(dst, "UPDATE public.receipt_archive_evidence SET block_height=97")
	exec(dst, "ALTER TABLE public.auth_challenges ADD COLUMN qa_mismatch integer")
	r, err = inspectDB(ctx, base+"pin_preflight_restore", a)
	if err != nil {
		t.Fatal(err)
	}
	if sameBackup(b, r) == nil {
		t.Fatal("empty table schema mismatch accepted")
	}
	exec(dst, "ALTER TABLE public.auth_challenges DROP COLUMN qa_mismatch")
	exec(dst, "UPDATE public.checkpoints SET height=101")
	if _, err = inspectDB(ctx, base+"pin_preflight_restore", a); err == nil {
		t.Fatal("newer persisted floor accepted")
	}
	exec(dst, "UPDATE public.checkpoints SET height=100,root=$1", strings.Repeat("f", 64))
	if _, err = inspectDB(ctx, base+"pin_preflight_restore", a); err == nil {
		t.Fatal("conflicting persisted root accepted")
	}
	exec(dst, "UPDATE public.checkpoints SET root=$1", a.OldRoot)
	exec(dst, "UPDATE public.invoice_receipts SET block_height=101")
	if _, err = inspectDB(ctx, base+"pin_preflight_restore", a); err == nil {
		t.Fatal("later receipt accepted")
	}
	exec(dst, "UPDATE public.invoice_receipts SET block_height=98")
	exec(dst, "UPDATE public.gateway_identity SET pin=$1", a.NewPin)
	if _, err = inspectDB(ctx, base+"pin_preflight_restore", a); err == nil {
		t.Fatal("new unreviewed DB pin accepted")
	}
	b2, err := inspectDB(ctx, base+"pin_preflight_live", a)
	if err != nil || b.fingerprint() != b2.fingerprint() {
		t.Fatal("source mutated")
	}
	t.Log("Rejected backup row/schema/archive evidence mismatch, newer/conflicting checkpoint, later receipt, later archive/quarantine observation, and unexpected DB pin; source unchanged")
}
