-- Archive recovery stores compact signed evidence separately from the payment
-- ledger. Missing evidence is never interpreted as success or as proof of absence.
CREATE TABLE IF NOT EXISTS receipt_archive_cursor(
 invoice_id text NOT NULL REFERENCES invoices(id), kind text NOT NULL CHECK(kind IN ('payment','refund')),
 receipt_id text NOT NULL UNIQUE, next_height bigint NOT NULL CHECK(next_height>0),
 next_hash text NOT NULL DEFAULT '', last_error text, checked_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(invoice_id,kind)
);
CREATE TABLE IF NOT EXISTS receipt_archive_evidence(
 receipt_id text PRIMARY KEY, invoice_id text NOT NULL REFERENCES invoices(id),
 kind text NOT NULL CHECK(kind IN ('payment','refund')), block_height bigint NOT NULL,
 proof bytea NOT NULL, observed timestamptz NOT NULL DEFAULT now(), UNIQUE(invoice_id,kind)
);
CREATE TABLE IF NOT EXISTS receipt_quarantine(
 receipt_id text PRIMARY KEY, invoice_id text NOT NULL REFERENCES invoices(id),
 block_height bigint NOT NULL, amount numeric(18,0) NOT NULL, fee numeric(18,0) NOT NULL,
 source text NOT NULL CHECK(source IN ('signed_wallet','signed_archive')),
 verified_height bigint NOT NULL, verified_root text NOT NULL,
 observed timestamptz NOT NULL DEFAULT now(), reason text NOT NULL DEFAULT 'reserved receipt after invoice expiry'
);
CREATE INDEX IF NOT EXISTS receipt_quarantine_invoice_idx ON receipt_quarantine(invoice_id);
-- Requeue unresolved signed reservations, even if the old worker closed an
-- expired invoice after a receipt was already pruned from the wallet proof.
INSERT INTO reconcile_jobs(invoice_id)
 SELECT invoice_id FROM submissions WHERE status<>'confirmed'
 UNION SELECT invoice_id FROM refund_submissions WHERE status<>'confirmed'
 ON CONFLICT DO NOTHING;
