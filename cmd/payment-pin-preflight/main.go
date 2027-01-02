// Offline operator review only: validates signed pin rotation evidence and
// read-only fingerprints of an existing payment DB and an isolated restore.
// This tool never changes a pin, a payment row, or a chain checkpoint.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"msl.local/executor/internal/pinrotation"
)

const mainNetwork = "891403c3ba9438ab0b930019b60e2cc6fe152c1a2bba8d6839348611801d2ad5"

// Reject duplicate member names before typed decoding. The review anchor is
// operator-visible evidence; ambiguous JSON must never change its meaning.
func scanUnique(d *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("review JSON too deeply nested")
	}
	value, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := value.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return errors.New("duplicate or invalid review JSON member")
			}
			seen[name] = true
			if err := scanUnique(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := scanUnique(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected review JSON delimiter")
	}
	_, err = d.Token()
	return err
}

func readReviewFile(path string, max int64, out any) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("review file unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > max {
		return errors.New("invalid review file")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) > max {
		return errors.New("invalid review file size")
	}
	scan := json.NewDecoder(bytes.NewReader(data))
	scan.UseNumber()
	if scanUnique(scan, 0) != nil {
		return errors.New("invalid or duplicate review JSON")
	}
	if _, err = scan.Token(); err != io.EOF {
		return errors.New("unexpected review JSON content")
	}
	// Anchor/evidence outer field names must use the documented casing.
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return errors.New("invalid review JSON structure")
	}
	var expected []string
	switch out.(type) {
	case *pinrotation.Anchor:
		expected = []string{"Version", "Network", "OldPin", "NewPin", "OldRoot", "NewRoot", "OldHeight", "NewHeight"}
	case *pinrotation.Evidence:
		expected = []string{"Version", "Old", "New", "Intermediate"}
	}
	if len(fields) != len(expected) {
		return errors.New("missing or unexpected review JSON member")
	}
	for _, key := range expected {
		if _, ok := fields[key]; !ok {
			return errors.New("missing or unexpected review JSON member")
		}
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return errors.New("invalid review JSON")
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return errors.New("unexpected review JSON content")
	}
	return nil
}
func run(ctx context.Context, anchorPath, evidencePath string, stopped bool, sourceDSN, restoreDSN string, now time.Time) error {
	if !stopped {
		return errors.New("stop gateway/reconciliation/webhook writers and explicitly acknowledge maintenance first")
	}
	var a pinrotation.Anchor
	var e pinrotation.Evidence
	if readReviewFile(anchorPath, 8192, &a) != nil || readReviewFile(evidencePath, 32<<20, &e) != nil {
		return errors.New("invalid reviewed anchor or signed evidence")
	}
	if a.Network == mainNetwork {
		return errors.New("payment API preflight is testnet-only")
	}
	if err := pinrotation.Verify(a, e, now); err != nil {
		return err
	}
	if sourceDSN == "" || restoreDSN == "" || sourceDSN == restoreDSN {
		return errors.New("two distinct payment and restored-backup database configurations required")
	}
	source, err := inspectDB(ctx, sourceDSN, a)
	if err != nil {
		return fmt.Errorf("source preflight rejected: %w", err)
	}
	restore, err := inspectDB(ctx, restoreDSN, a)
	if err != nil {
		return fmt.Errorf("restored backup preflight rejected: %w", err)
	}
	if err := sameBackup(source, restore); err != nil {
		return err
	}
	fmt.Printf("READ-ONLY REVIEW PASSED: network %s, signed checkpoint %d -> %d, old pin %s, proposed pin %s, verified DB floor %d, %d matching tables, backup fingerprint %s\n", a.Network, a.OldHeight, a.NewHeight, a.OldPin, a.NewPin, source.floor, len(source.tables), source.fingerprint())
	fmt.Println("No pin, configuration, database, ledger or auth state was changed. Separate operator review and coordinated deployment required.")
	return nil
}
func main() {
	anchor := flag.String("anchor", "", "independently reviewed anchor JSON, not supplied by proof endpoint")
	evidence := flag.String("evidence", "", "continuous signed proof evidence JSON")
	stopped := flag.Bool("writers-stopped", false, "operator confirms all payment API/reconciliation/webhook writers are stopped")
	apply := flag.Bool("apply-rotation", false, "explicitly commit the reviewed testnet rotation offline after backup and writer-fence checks")
	generation := flag.Int("expected-generation", -1, "independently recorded existing validator rotation generation (required to apply)")
	flag.Parse()
	if *anchor == "" || *evidence == "" || flag.NArg() != 0 {
		log.Fatal("usage: payment-pin-preflight -anchor REVIEW.json -evidence EVIDENCE.json -writers-stopped; use separate current and restored backup DB environment variables")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	action := run
	if *apply {
		action = func(ctx context.Context, a, e string, stopped bool, src, dst string, now time.Time) error {
			return applyRotation(ctx, a, e, stopped, src, dst, now, *generation)
		}
	}
	if err := action(ctx, *anchor, *evidence, *stopped, os.Getenv("MSL_PAYMENT_DATABASE_URL"), os.Getenv("MSL_PAYMENT_BACKUP_DATABASE_URL"), time.Now()); err != nil {
		log.Fatal(err)
	}
}
