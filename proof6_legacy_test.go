package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	bolt "go.etcd.io/bbolt"
)

// The v6 mirror writer and mutable loader exist only to exercise legacy
// test fixtures; production restores/migrates old stores via legacy9 and
// inflate6. Keep these helpers out of the runtime package.
func compressed(s Snapshot5) ([]byte, error) {
	var b bytes.Buffer
	z, e := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	if e != nil {
		return nil, e
	}
	if e = json.NewEncoder(z).Encode(s); e != nil {
		return nil, e
	}
	if e = z.Close(); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}
func (a *App5) save6(s Snapshot5) error {
	raw, e := compressed(s)
	if e != nil {
		return e
	}
	digest := digest5(s)
	if e = a.db.Update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists(bucket6)
		if e != nil {
			return e
		}
		for _, key := range []string{"state", "mirror"} {
			if e = b.Put([]byte(key), raw); e != nil {
				return e
			}
		}
		return b.Put([]byte("root"), digest)
	}); e != nil {
		return e
	}
	return nil
}
func (a *App5) load6() error {
	return a.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket6)
		if b == nil {
			return nil
		}
		for _, key := range []string{"state", "mirror"} {
			var s Snapshot5
			raw := b.Get([]byte(key))
			if inflate6(raw, &s) != nil || !valid8(s) || s.Network != a.state.Network || !roster5(s.Members) || !bytes.Equal(digest5(s), b.Get([]byte("root"))) {
				continue
			}
			a.state = s
			if key == "mirror" {
				return b.Put([]byte("state"), bytes.Clone(raw))
			}
			return nil
		}
		return denied
	})
}
