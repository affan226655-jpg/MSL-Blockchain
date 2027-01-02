-- Separate payment service database. No authoritative balances or signing keys.
CREATE TABLE IF NOT EXISTS gateway_identity(singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), network text NOT NULL, pin text NOT NULL);
CREATE TABLE IF NOT EXISTS auth_challenges(id text PRIMARY KEY, wallet text NOT NULL, expiry bigint NOT NULL, consumed boolean NOT NULL DEFAULT false);
CREATE TABLE IF NOT EXISTS auth_sessions(token_hash text PRIMARY KEY, wallet text NOT NULL, expiry bigint NOT NULL);
CREATE TABLE IF NOT EXISTS merchants(wallet text PRIMARY KEY, id text NOT NULL UNIQUE, name text NOT NULL, created timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS checkpoints(wallet text PRIMARY KEY, height bigint NOT NULL, root text NOT NULL);
CREATE TABLE IF NOT EXISTS invoices(
 id text PRIMARY KEY, merchant text NOT NULL REFERENCES merchants(wallet), payer text NOT NULL, reference text NOT NULL,
 amount numeric(18,0) NOT NULL CHECK(amount>0 AND amount<2500000000), start_height bigint NOT NULL,
 expiry_height bigint NOT NULL CHECK(expiry_height>start_height),
 status text NOT NULL DEFAULT 'pending', receipt_id text UNIQUE, observed timestamptz,
 created timestamptz NOT NULL DEFAULT now(), UNIQUE(merchant,reference)
);
CREATE INDEX IF NOT EXISTS invoice_payer_idx ON invoices(merchant,payer,expiry_height);
CREATE TABLE IF NOT EXISTS submissions(
 invoice_id text PRIMARY KEY REFERENCES invoices(id), payer text NOT NULL, idem text NOT NULL, receipt_id text NOT NULL UNIQUE,
 packet_hash text NOT NULL, status text NOT NULL, created timestamptz NOT NULL DEFAULT now(), UNIQUE(payer,idem)
);
CREATE TABLE IF NOT EXISTS invoice_receipts(
 receipt_id text PRIMARY KEY, invoice_id text NOT NULL REFERENCES invoices(id), amount numeric(18,0) NOT NULL,
 block_height bigint NOT NULL, fee numeric(18,0) NOT NULL, observed timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS refunds(
 invoice_id text PRIMARY KEY REFERENCES invoices(id), id text NOT NULL UNIQUE, start_height bigint NOT NULL,
 status text NOT NULL DEFAULT 'review', receipt_id text UNIQUE, observed timestamptz
);
CREATE TABLE IF NOT EXISTS outbox(
 event_id text PRIMARY KEY, merchant text NOT NULL REFERENCES merchants(wallet), kind text NOT NULL,
 invoice_id text NOT NULL REFERENCES invoices(id), created timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS outbox_merchant_idx ON outbox(merchant,created,event_id);
