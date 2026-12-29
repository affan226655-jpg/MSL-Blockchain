CREATE SCHEMA IF NOT EXISTS scan40;
CREATE TABLE IF NOT EXISTS scan40.blocks (
 height bigint PRIMARY KEY, hash text UNIQUE NOT NULL, parent text NOT NULL,
 stamp timestamptz NOT NULL, body jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS scan40.transactions (
 hash text PRIMARY KEY, height bigint REFERENCES scan40.blocks,
 sender text, recipient text, amount_raw numeric(78,0), fee_raw numeric(78,0),
 result text NOT NULL, body jsonb NOT NULL);
CREATE INDEX IF NOT EXISTS scan40_sender ON scan40.transactions(sender,height DESC);
CREATE INDEX IF NOT EXISTS scan40_recipient ON scan40.transactions(recipient,height DESC);
CREATE INDEX IF NOT EXISTS scan40_tx_height ON scan40.transactions(height DESC);
CREATE TABLE IF NOT EXISTS scan40.addresses(address text PRIMARY KEY,balance_raw numeric(78,0) NOT NULL, indexed_height bigint NOT NULL);
CREATE TABLE IF NOT EXISTS scan40.validators(id text PRIMARY KEY, proposed bigint NOT NULL);
CREATE TABLE IF NOT EXISTS scan40.checkpoints(height bigint PRIMARY KEY REFERENCES scan40.blocks,network text NOT NULL,pin text NOT NULL,archive boolean NOT NULL,hash text NOT NULL,root text NOT NULL,updated_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS scan40.logs(block_hash text REFERENCES scan40.blocks(hash),tx_hash text REFERENCES scan40.transactions,log_index int, topics jsonb,data bytea,PRIMARY KEY(block_hash,tx_hash,log_index));
CREATE TABLE IF NOT EXISTS scan40.tokens(contract text PRIMARY KEY,symbol text,decimals smallint CHECK(decimals BETWEEN 0 AND 255));
CREATE TABLE IF NOT EXISTS scan40.transfers(tx_hash text REFERENCES scan40.transactions,log_index int,token text REFERENCES scan40.tokens,amount_raw numeric(78,0),height bigint,PRIMARY KEY(tx_hash,log_index));
CREATE INDEX IF NOT EXISTS scan40_token_height ON scan40.transfers(token,height DESC);
