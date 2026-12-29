package main

import (
	"context"
	"database/sql"
	_ "embed"
	_ "github.com/lib/pq"
	sc "msl.local/executor/scan40"
	"time"
)

//go:embed ops40/schema.sql
var schema40 string

// One database per network. Never give the serving process these credentials.
func saveSQL40(dsn string, x *sc.Snapshot) error {
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		return e
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	exec := func(q string, args ...any) error { _, e := tx.ExecContext(ctx, q, args...); return e }
	if e = exec("SELECT pg_advisory_xact_lock(9193823640)"); e != nil {
		return e
	}
	if e = exec(schema40); e != nil {
		return e
	}
	var n int
	var net, pin, hash, root string
	var archive bool
	e = tx.QueryRowContext(ctx, "SELECT height,network,pin,archive,hash,root FROM scan40.checkpoints ORDER BY height DESC LIMIT 1").Scan(&n, &net, &pin, &archive, &hash, &root)
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if n > 0 {
		if net != x.Network || pin != x.Pin || archive != x.Archive || n > len(x.Blocks) || x.Blocks[n-1].Hash != hash || n == len(x.Blocks) && root != x.Root {
			return dispute40
		}
		if n == len(x.Blocks) {
			return tx.Commit()
		}
	}
	if e = exec(`INSERT INTO scan40.blocks SELECT (b->>'Height')::bigint,b->>'Hash',b->>'Parent',(b->>'Time')::timestamptz,b FROM jsonb_array_elements($1::jsonb) b`, string(enc(x.Blocks[n:]))); e != nil {
		return e
	}
	batch := make([]sc.Tx, 0, 512)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := exec(`INSERT INTO scan40.transactions
 SELECT t->>'Hash',(t->>'Height')::bigint,t->>'From',t->>'To',
 NULLIF(t->>'Amount','')::numeric,NULLIF(t->>'Fee','')::numeric,t->>'Result',t
 FROM jsonb_array_elements($1::jsonb) t`, string(enc(batch)))
		batch = batch[:0]
		return err
	}
	for _, t := range x.Transactions {
		if t.Height <= int64(n) {
			continue
		}
		batch = append(batch, t)
		if len(batch) == cap(batch) {
			if e = flush(); e != nil {
				return e
			}
		}
	}
	if e = flush(); e != nil {
		return e
	}
	if e = exec("DELETE FROM scan40.addresses; DELETE FROM scan40.validators"); e != nil {
		return e
	}
	if e = exec(`INSERT INTO scan40.addresses SELECT a->>'Address',(a->>'Balance')::numeric,$2 FROM jsonb_array_elements($1::jsonb) a`, string(enc(x.Accounts)), len(x.Blocks)); e != nil {
		return e
	}
	if e = exec(`INSERT INTO scan40.validators SELECT a->>'ID',(a->>'Proposed')::bigint FROM jsonb_array_elements($1::jsonb) a`, string(enc(x.Validators))); e != nil {
		return e
	}
	if e = exec("INSERT INTO scan40.checkpoints(height,network,pin,archive,hash,root) VALUES($1,$2,$3,$4,$5,$6)", len(x.Blocks), x.Network, x.Pin, x.Archive, x.Tip().Hash, x.Root); e != nil {
		return e
	}
	return tx.Commit()
}
