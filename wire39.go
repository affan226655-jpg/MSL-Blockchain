package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

var magic39 = []byte{0x89, 'M', 'S', 39}

// Compact P-256 payments retain every signature. Reconstruct public keys from
// the committed roster. Never discard fields that do not round-trip.
func (s Snapshot5) compact39(m Item5) []byte {
	raw := enc(m)
	x := m.Transfer
	if x == nil || x.Window == nil || x.Nonce == nil || len(x.Ed) != 65 || !bytes.Equal(raw, enc(Item5{Transfer: x, Certificate: m.Certificate})) {
		return raw
	}
	dest, ok := public(x.To)
	sig, e := hex.DecodeString(x.Signature)
	if !ok || len(sig) != 64 || e != nil {
		return raw
	}
	buf := append(bytes.Clone(magic39), x.Ed...)
	buf = append(buf, dest...)
	buf = append(buf, sig...)
	for _, v := range []string{x.Value, x.Fee, x.Window.MaxFee} {
		n, ok := money(v)
		if !ok {
			return raw
		}
		buf = binary.BigEndian.AppendUint64(buf, n)
	}
	for _, n := range []uint64{*x.Nonce, uint64(x.Window.From), uint64(x.Window.Until)} {
		buf = binary.BigEndian.AppendUint64(buf, n)
	}
	if c := m.Certificate; c != nil {
		buf = binary.BigEndian.AppendUint64(buf, uint64(c.Revision))
		for _, v := range c.Votes {
			j := -1
			for i, f := range s.Members {
				if bytes.Equal(v.Key, f.Duty) {
					j = i
					break
				}
			}
			if j < 0 || len(v.Signature) != 64 {
				return raw
			}
			buf = append(buf, byte(j))
			buf = append(buf, v.Signature...)
		}
	}
	var check Item5
	if !s.decode39(buf, &check) || !bytes.Equal(raw, enc(check)) {
		return raw
	}
	return buf
}
func (s Snapshot5) decode39(b []byte, m *Item5) bool {
	if len(b) < 213 || !bytes.HasPrefix(b, magic39) {
		return false
	}
	key := b[4:69]
	id := sha256.Sum256(key)
	read := binary.BigEndian.Uint64
	amount := func(i int) string { return strconv.FormatUint(read(b[i:]), 10) }
	n := read(b[189:])
	m.Transfer = &Transfer{Ed: key, From: "p5" + b64(id[:]), To: "p5" + b64(b[69:101]), Signature: hex.EncodeToString(b[101:165]), Value: amount(165), Fee: amount(173), Nonce: &n, Window: &Window39{poChain, int64(read(b[197:])), int64(read(b[205:])), amount(181)}}
	if len(b) == 213 {
		return true
	}
	if len(b) < 221 || (len(b)-221)%65 != 0 || (len(b)-221)/65 > len(s.Members) {
		return false
	}
	c := &Cert11{Revision: int(read(b[213:]))}
	for i := 221; i < len(b); i += 65 {
		j := int(b[i])
		if j >= len(s.Members) {
			return false
		}
		c.Votes = append(c.Votes, Ballot5{s.Members[j].Duty, b[i+1 : i+65]})
	}
	m.Certificate = c
	return true
}
func (s Snapshot5) wire39(raw []byte) ([]byte, error) {
	if s.Capacity == nil {
		return raw, nil
	}
	var m Item5
	if json.Unmarshal(raw, &m) != nil {
		return nil, denied
	}
	return s.compact39(m), nil
}
