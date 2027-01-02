package pinrotation

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const MaxEvidenceBytes = 32 << 20

// VerifyJSON is the bounded, strict wire entry point for a reviewed anchor and
// operator-supplied signed transition evidence. Nothing is persisted here.
func VerifyJSON(anchor, evidence []byte, now time.Time) error {
	var a Anchor
	var e Evidence
	if decodeReview(anchor, 8192, &a, []string{"Version", "Network", "OldPin", "NewPin", "OldRoot", "NewRoot", "OldHeight", "NewHeight"}) != nil ||
		decodeReview(evidence, MaxEvidenceBytes, &e, []string{"Version", "Old", "New", "Intermediate"}) != nil {
		return errors.New("invalid or ambiguous rotation JSON")
	}
	return Verify(a, e, now)
}

func decodeReview(raw []byte, max int, out any, keys []string) error {
	bad := errors.New("invalid rotation JSON")
	if len(raw) == 0 || len(raw) > max {
		return bad
	}
	scan := json.NewDecoder(bytes.NewReader(raw))
	scan.UseNumber()
	if uniqueJSON(scan, 0) != nil {
		return bad
	}
	if _, err := scan.Token(); err != io.EOF {
		return bad
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(keys) {
		return bad
	}
	for _, k := range keys {
		if _, ok := fields[k]; !ok {
			return bad
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(out)
}
func uniqueJSON(d *json.Decoder, depth int) error {
	bad := errors.New("invalid or duplicate rotation JSON")
	if depth > 64 {
		return bad
	}
	v, e := d.Token()
	if e != nil {
		return e
	}
	switch v {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			s, ok := k.(string)
			if e != nil || !ok || seen[s] {
				return bad
			}
			seen[s] = true
			if e := uniqueJSON(d, depth+1); e != nil {
				return e
			}
		}
	case json.Delim('['):
		for d.More() {
			if e := uniqueJSON(d, depth+1); e != nil {
				return e
			}
		}
	default:
		return nil
	}
	_, e = d.Token()
	return e
}
