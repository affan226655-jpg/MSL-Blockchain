package pinrotation

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"time"
)

// WriterLockID is a per-database session advisory lock. New gateway processes
// and maintenance must hold it for their entire lifetime, on a dedicated
// connection. Legacy writers must also be stopped by the operator.
const WriterLockID int64 = 0x4d534c504159
const MaxRotations = 64
const MaxTotalEvidence = 128 << 20

// Schema is additive; existing records and old pin bindings remain unchanged.
const Schema = `
ALTER TABLE public.gateway_identity ADD COLUMN IF NOT EXISTS initial_pin text NOT NULL DEFAULT '';
ALTER TABLE public.gateway_identity ADD COLUMN IF NOT EXISTS rotation_count integer NOT NULL DEFAULT 0 CHECK(rotation_count>=0 AND rotation_count<=64);
ALTER TABLE public.auth_challenges ADD COLUMN IF NOT EXISTS pin_generation integer NOT NULL DEFAULT 0;
ALTER TABLE public.auth_sessions ADD COLUMN IF NOT EXISTS pin_generation integer NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS public.gateway_pin_lineage(
 ordinal integer PRIMARY KEY CHECK(ordinal>0 AND ordinal<=64), anchor bytea NOT NULL,
 evidence bytea NOT NULL, activated_at timestamptz NOT NULL, backup_fingerprint text NOT NULL);
CREATE TABLE IF NOT EXISTS public.gateway_archive_seals(
 receipt_id text PRIMARY KEY REFERENCES public.receipt_archive_evidence(receipt_id),
 evidence_digest text NOT NULL, pin text NOT NULL, max_header bigint NOT NULL, generation integer NOT NULL CHECK(generation>0 AND generation<=64));
`

type HeaderAnchor struct{ Pin, Hash string }

type Lineage struct {
	Network, InitialPin, CurrentPin string
	Count                           int
	Height                          int64
	Root                            string
	Headers                         map[int64]HeaderAnchor
	Transitions                     []Anchor
}

func Empty(network, pin string) *Lineage {
	return &Lineage{Network: network, InitialPin: pin, CurrentPin: pin, Headers: map[int64]HeaderAnchor{}}
}

// Decode verifies strict wire and signatures/freshness. Existing operator
// review remains required; this never obtains a suggested pin from a server.
func Decode(anchor, evidence []byte, at time.Time) (Anchor, Evidence, error) {
	var a Anchor
	var e Evidence
	if err := VerifyJSON(anchor, evidence, at); err != nil {
		return a, e, err
	}
	if json.Unmarshal(anchor, &a) != nil || json.Unmarshal(evidence, &e) != nil {
		return a, e, errors.New("invalid lineage")
	}
	return a, e, nil
}

// Add incorporates only the exact signed header commitments of a verified
// transition and preserves all earlier ranges. Gaps retain no implied trust.
func (l *Lineage) Add(a Anchor, e Evidence, at time.Time) error {
	if l.Count >= MaxRotations || a.Network != l.Network || a.OldPin != l.CurrentPin || a.OldHeight < l.Height || a.OldHeight == l.Height && a.OldRoot != l.Root {
		return errors.New("lineage does not extend current trust")
	}
	if err := Verify(a, e, at); err != nil {
		return err
	}
	steps := append([]Step{{Signed: e.Old.Signed, Keys: e.Old.Keys}}, e.Intermediate...)
	steps = append(steps, Step{Signed: e.New.Signed, Keys: e.New.Keys})
	additions := map[int64]HeaderAnchor{}
	for _, s := range steps {
		var h cm.SignedHeader
		if cjson.Unmarshal(s.Signed, &h) != nil || h.Header == nil {
			return errors.New("invalid header")
		}
		record := HeaderAnchor{hex.EncodeToString(h.ValidatorsHash), hex.EncodeToString(h.Hash())}
		if prev, ok := l.Headers[h.Height]; ok && prev != record {
			return errors.New("conflicting historical header")
		}
		additions[h.Height] = record
	}
	for h, v := range additions {
		l.Headers[h] = v
	}
	l.Transitions = append(l.Transitions, a)
	l.Count++
	l.CurrentPin = a.NewPin
	l.Height = a.NewHeight
	l.Root = a.NewRoot
	return nil
}

type Queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Load revalidates every persisted public signature at its recorded activation
// time, using the first explicitly configured pin, not evidence-selected trust.
// Database/config mismatches and incomplete or oversized histories fail closed.
func Load(ctx context.Context, q Queryer, network, pin string) (*Lineage, error) {
	var n, p, initial string
	var count int
	if err := q.QueryRowContext(ctx, "SELECT network,pin,initial_pin,rotation_count FROM public.gateway_identity WHERE singleton").Scan(&n, &p, &initial, &count); err != nil || n != network || p != pin || !digest.MatchString(initial) || count < 0 || count > MaxRotations {
		return nil, errors.New("gateway binding or lineage missing")
	}
	l := Empty(network, initial)
	var storedCount, storedBytes, oversize int64
	if err := q.QueryRowContext(ctx, "SELECT count(*),COALESCE(sum(octet_length(anchor)+octet_length(evidence)),0),count(*) FILTER(WHERE octet_length(anchor)>8192 OR octet_length(evidence)>$1) FROM public.gateway_pin_lineage", MaxEvidenceBytes).Scan(&storedCount, &storedBytes, &oversize); err != nil || storedCount != int64(count) || storedBytes > MaxTotalEvidence || oversize > 0 {
		return nil, errors.New("lineage evidence count or size invalid")
	}
	rows, err := q.QueryContext(ctx, "SELECT ordinal,anchor,evidence,activated_at,backup_fingerprint FROM public.gateway_pin_lineage ORDER BY ordinal")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	total := 0
	for rows.Next() {
		var ordinal int
		var a, e []byte
		var at time.Time
		var fp string
		if rows.Scan(&ordinal, &a, &e, &at, &fp) != nil || ordinal != l.Count+1 || ordinal > count || !digest.MatchString(fp) || at.After(time.Now().Add(15*time.Second)) {
			return nil, errors.New("invalid lineage record")
		}
		total += len(a) + len(e)
		if total > MaxTotalEvidence {
			return nil, errors.New("lineage evidence budget exceeded")
		}
		anchor, ev, err := Decode(a, e, at)
		if err != nil {
			return nil, fmt.Errorf("invalid stored transition %d", ordinal)
		}
		if err = l.Add(anchor, ev, at); err != nil {
			return nil, err
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if l.Count != count || l.CurrentPin != pin {
		return nil, errors.New("stored lineage incomplete")
	}
	return l, nil
}

// PinFor returns historical exact commitment trust or the current set for
// heights beyond its authenticated endpoint. No inferred old trust across gaps.
func (l *Lineage) PinFor(height int64, hash string) (string, bool) {
	if l == nil || height < 1 || !digest.MatchString(hash) {
		return "", false
	}
	if a, ok := l.Headers[height]; ok {
		return a.Pin, a.Hash == hash
	}
	if l.Count == 0 || height > l.Height+1 {
		return l.CurrentPin, true
	}
	return "", false
}

// SealRange binds a stored receipt seal to the exact completed transition
// closing its previously current roster. Never authorize older gaps.
func (l *Lineage) SealRange(generation int, pin string, maxHeader int64) (int64, bool) {
	if l == nil || generation < 1 || generation > len(l.Transitions) {
		return 0, false
	}
	a := l.Transitions[generation-1]
	low := int64(1)
	if generation > 1 {
		low = l.Transitions[generation-2].NewHeight + 2
	}
	return low, a.OldPin == pin && a.OldHeight+1 == maxHeader && low <= maxHeader
}
