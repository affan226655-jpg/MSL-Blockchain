-- Delivery metadata only; the existing outbox remains the sole event source.
CREATE TABLE IF NOT EXISTS webhook_subscriptions(
 merchant text PRIMARY KEY REFERENCES merchants(wallet),
 endpoint_id text NOT NULL, fingerprint text NOT NULL,
 enabled boolean NOT NULL, enabled_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS webhook_deliveries(
 event_id text PRIMARY KEY REFERENCES outbox(event_id),
 endpoint_id text NOT NULL, fingerprint text NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','leased','delivered','dead','cancelled')),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0 AND attempts<=6),
 next_attempt timestamptz NOT NULL DEFAULT now(), lease_until timestamptz,
 last_code integer, finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS webhook_delivery_due_idx ON webhook_deliveries(status,next_attempt,lease_until);
