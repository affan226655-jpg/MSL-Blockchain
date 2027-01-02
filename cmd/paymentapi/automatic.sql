-- Backward-compatible migration for automatic, read-only reconciliation.
ALTER TABLE invoices ADD COLUMN IF NOT EXISTS checked_height bigint NOT NULL DEFAULT 0;
ALTER TABLE invoices ADD COLUMN IF NOT EXISTS checked_root text NOT NULL DEFAULT '';
ALTER TABLE invoices ADD COLUMN IF NOT EXISTS checked_at timestamptz;
CREATE TABLE IF NOT EXISTS reconcile_jobs(
 invoice_id text PRIMARY KEY REFERENCES invoices(id),
 due_at timestamptz NOT NULL DEFAULT now(), attempts integer NOT NULL DEFAULT 0,
 lease_token text, lease_until timestamptz, last_error text
);
CREATE INDEX IF NOT EXISTS reconcile_due_idx ON reconcile_jobs(due_at,lease_until);
CREATE TABLE IF NOT EXISTS refund_submissions(
 invoice_id text PRIMARY KEY REFERENCES refunds(invoice_id), merchant text NOT NULL,
 idem text NOT NULL, receipt_id text NOT NULL UNIQUE, packet_hash text NOT NULL,
 status text NOT NULL, created timestamptz NOT NULL DEFAULT now(),
 UNIQUE(merchant,idem)
);
-- Existing in-flight invoices re-enter the verified reconciliation queue.
INSERT INTO reconcile_jobs(invoice_id)
 SELECT i.id FROM invoices i WHERE (i.checked_height<=i.expiry_height AND i.status IN ('pending','review','confirmed','expired_unconfirmed')) OR EXISTS(SELECT 1 FROM refunds r JOIN refund_submissions x ON x.invoice_id=r.invoice_id WHERE r.invoice_id=i.id AND r.status='review')
 ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS transfer_reservations(
 receipt_id text PRIMARY KEY, kind text NOT NULL CHECK(kind IN ('payment','refund')),
 intent_id text NOT NULL, UNIQUE(kind,intent_id)
);
INSERT INTO transfer_reservations(receipt_id,kind,intent_id)
 SELECT receipt_id,'payment',invoice_id FROM submissions ON CONFLICT DO NOTHING;
INSERT INTO transfer_reservations(receipt_id,kind,intent_id)
 SELECT receipt_id,'refund',invoice_id FROM refund_submissions ON CONFLICT DO NOTHING;
