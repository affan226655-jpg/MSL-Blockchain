package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

type vault49 struct {
	dir   string
	aead  cipher.AEAD
	names []byte
	w     watcher40
}
type manifest49 struct {
	Record Record111
	Shards []string
	Votes  []Ballot5
}

func vaultOpen49(dir, path string, w watcher40) (vault49, error) {
	var v vault49
	f, e := os.Lstat(path)
	if e != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 || f.Size() != 32 {
		return v, denied
	}
	key, e := os.ReadFile(path)
	if e != nil || len(key) != 32 {
		return v, denied
	}
	keys, e := hkdf.Key(sha256.New, key, []byte(w.Network), "MSL/49/mirror", 64)
	if e != nil {
		return v, e
	}
	block, e := aes.NewCipher(keys[:32])
	if e != nil {
		return v, e
	}
	a, e := cipher.NewGCMWithRandomNonce(block)
	return vault49{dir, a, keys[32:], w}, e
}
func (v vault49) id(kind string, data []byte) string {
	m := hmac.New(sha256.New, v.names)
	m.Write([]byte(kind))
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}
func (v vault49) get(kind, id string) ([]byte, error) {
	if b, e := hex.DecodeString(id); e != nil || len(b) != 32 {
		return nil, denied
	}
	var sealed []byte
	if e := read(filepath.Join(v.dir, id), &sealed); e != nil {
		return nil, e
	}
	data, e := v.aead.Open(nil, nil, sealed, []byte(kind+id))
	if e != nil || v.id(kind, data) != id {
		return nil, denied
	}
	return data, nil
}
func (v vault49) put(kind string, data []byte) (string, error) {
	id := v.id(kind, data)
	path := filepath.Join(v.dir, id)
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		if e = persist(path, v.aead.Seal(nil, nil, data, []byte(kind+id))); e != nil && !os.IsExist(e) {
			return "", e
		}
	}
	b, e := v.get(kind, id)
	if e != nil || !bytes.Equal(b, data) {
		return "", denied
	}
	return id, nil
}
func (v vault49) save(r Record111) (string, error) {
	w := v.w
	if r.verify(w.Network, w.Pin) != nil {
		return "", denied
	}
	parts, e := partition12(r.State)
	if e != nil {
		return "", e
	}
	m := manifest49{Record: r}
	if w.HybridPin42 != "" || w.Approvals42 != "" || r.State.enabled42() {
		if w.HybridPin42 != operatorPin42(r.State) || w.Approvals42 == "" || read(filepath.Join(w.Approvals42, root11(r.State)+".json"), &m.Votes) != nil || !approved12(r.State, m.Votes) {
			return "", denied
		}
	}
	m.Record.State.Ledger.Accounts = nil
	for _, part := range parts {
		id, e := v.put("shard", enc(part))
		if e != nil {
			return "", e
		}
		m.Shards = append(m.Shards, id)
	}
	id, e := v.put("manifest", enc(m))
	if e != nil {
		return "", e
	}
	_, e = v.load(id)
	return id, e
}
func (v vault49) load(id string) (Record111, error) {
	var m manifest49
	b, e := v.get("manifest", id)
	if e != nil || json.Unmarshal(b, &m) != nil {
		return Record111{}, denied
	}
	s := &m.Record.State
	if s.Plan == nil || len(m.Shards) != s.Plan.Count || len(m.Shards) < 1 || len(m.Shards) > 8 {
		return Record111{}, denied
	}
	s.Ledger.Accounts = map[string]Account{}
	for i, key := range m.Shards {
		data, e := v.get("shard", key)
		var part map[string]Account
		if e != nil || json.Unmarshal(data, &part) != nil {
			return Record111{}, denied
		}
		for k, a := range part {
			if lane11(k, len(m.Shards)) != i {
				return Record111{}, denied
			}
			s.Ledger.Accounts[k] = a
		}
	}
	w := v.w
	if m.Record.verify(w.Network, w.Pin) != nil {
		return Record111{}, denied
	}
	if s.enabled42() || w.HybridPin42 != "" || w.Approvals42 != "" || len(m.Votes) > 0 {
		if operatorPin42(*s) != w.HybridPin42 || !approved12(*s, m.Votes) {
			return Record111{}, denied
		}
	}
	return m.Record, nil
}
func (v vault49) restore(id, dir string) error {
	r, e := v.load(id)
	if e != nil {
		return e
	}
	return publish12(dir, config12{Network: v.w.Network, Pin: v.w.Pin}, r)
}
