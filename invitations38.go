package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"golang.org/x/crypto/nacl/box"
	"os"
)

// Dedicated rehearsal keys only. Never use validator signing or exchange keys here.
type Roster38 struct {
	Network, Checkpoint string
	Height              int64
	Coordinator         []byte
	Participants        map[string][]byte
}
type Packet38 struct {
	Context string
	Mail    map[string][]byte
}

func (r Roster38) valid(s Snapshot5) bool {
	if r.Network != s.Network || r.Checkpoint != root11(s) || s.Height != r.Height || len(r.Participants) != len(s.Members) || len(r.Coordinator) != 32 {
		return false
	}
	used := map[string]bool{string(r.Coordinator): true}
	for _, m := range s.Members {
		key := r.Participants[m.Account]
		if len(key) != 32 || used[string(key)] {
			return false
		}
		used[string(key)] = true
	}
	return true
}
func pair38(secret, pub, peer []byte) bool {
	if len(secret) != 32 || len(peer) != 32 || peer[31]&128 != 0 {
		return false
	}
	own, e := ecdh.X25519().NewPrivateKey(secret)
	if e != nil || !bytes.Equal(own.PublicKey().Bytes(), pub) {
		return false
	}
	other, e := ecdh.X25519().NewPublicKey(peer)
	if e != nil {
		return false
	}
	shared, e := own.ECDH(other)
	clear(shared)
	return e == nil
}
func context38(r Roster38) string { return hash([]any{"MSL/38/shadow", r}) }
func (r Roster38) invite(s Snapshot5, secret []byte) (Packet38, error) {
	if !r.valid(s) {
		return Packet38{}, denied
	}
	sample, e := draw38(len(s.Members), quor(len(s.Members)))
	if e != nil {
		return Packet38{}, e
	}
	selected := make([]byte, len(s.Members))
	for _, i := range sample {
		selected[i] = 1
	}
	p := Packet38{context38(r), map[string][]byte{}}
	for i, m := range s.Members {
		key := r.Participants[m.Account]
		if !pair38(secret, r.Coordinator, key) {
			return Packet38{}, denied
		}
		var nonce [24]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return Packet38{}, e
		}
		msg := append([]byte(hash([]string{p.Context, m.Account})), selected[i])
		p.Mail[m.Account] = box.Seal(nonce[:], msg, &nonce, (*[32]byte)(key), (*[32]byte)(secret))
	}
	return p, nil
}
func (r Roster38) open(s Snapshot5, p Packet38, id string, secret []byte) (bool, error) {
	b := p.Mail[id]
	if !r.valid(s) || p.Context != context38(r) || len(p.Mail) != len(s.Members) || len(b) != 24+box.Overhead+65 || !pair38(secret, r.Participants[id], r.Coordinator) {
		return false, denied
	}
	msg, ok := box.Open(nil, b[24:], (*[24]byte)(b), (*[32]byte)(r.Coordinator), (*[32]byte)(secret))
	if !ok || len(msg) != 65 || msg[64] > 1 || !bytes.Equal(msg[:64], []byte(hash([]string{p.Context, id}))) {
		return false, denied
	}
	return msg[64] == 1, nil
}
func inviteCLI38(args []string) {
	if args[1] == "shadow-key38" {
		if len(args) != 3 {
			panic("shadow-key38 NEW_PRIVATE_FILE")
		}
		pub, key, e := box.GenerateKey(rand.Reader)
		must(e)
		defer clear(key[:])
		must(persist(args[2], key[:]))
		fmt.Println(string(enc(pub[:])))
		return
	}
	if args[1] == "shadow-invite38" && len(args) != 8 || args[1] == "shadow-open38" && len(args) != 9 {
		panic("COMMAND RECORD NETWORK PIN TRUSTED_ROSTER PRIVATE_FILE PACKET [ACCOUNT]")
	}
	var rec Record111
	must(read(args[2], &rec))
	must(rec.verify(args[3], args[4]))
	var r Roster38
	must(read(args[5], &r))
	info, e := os.Lstat(args[6])
	must(e)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		panic("require private rehearsal key file")
	}
	var key []byte
	must(read(args[6], &key))
	defer clear(key)
	if args[1] == "shadow-invite38" {
		p, e := r.invite(rec.State, key)
		must(e)
		must(persist(args[7], p))
		return
	}
	var p Packet38
	must(read(args[7], &p))
	active, e := r.open(rec.State, p, args[8], key)
	must(e)
	fmt.Println(string(enc(map[string]bool{"shadowOnly": true, "selected": active})))
}
