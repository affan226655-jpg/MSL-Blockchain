package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type Endorsement struct {
	ID        int
	Signature []byte
}

func artifact(path string) string {
	f, e := os.Open(path)
	must(e)
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	must(e)
	return hex.EncodeToString(h.Sum(nil))
}
func releaseMessage(g Genesis, epoch int, digest string) []byte {
	return enc([]any{"MSL4/release", hash(g), epoch, digest})
}
func quorumRelease(g Genesis, epoch int, digest string, votes []Endorsement) bool {
	if epoch < 1 || len(digest) != 64 || !uniqueRoster(g) {
		return false
	}
	seen := map[int]bool{}
	for _, v := range votes {
		if v.ID >= 0 && v.ID < 6 && ed25519.Verify(g.Transport[v.ID], releaseMessage(g, epoch, digest), v.Signature) {
			seen[v.ID] = true
		}
	}
	return len(seen) >= 4
}
func releaseCLI(dir string) {
	args := os.Args
	var g Genesis
	must(read(filepath.Join(dir, "network.json"), &g))
	epoch, e := strconv.Atoi(args[3])
	must(e)
	digest := artifact(args[4])
	if args[1] == "release-vote" {
		if len(args) != 7 || args[6] != digest || epoch <= 0 {
			panic("release-vote DIR EPOCH BINARY NODE APPROVED_SHA256")
		}
		i, e := strconv.Atoi(args[5])
		must(e)
		d := filepath.Join(dir, name(i))
		var id Identity
		must(read(filepath.Join(d, "identity"), &id))
		if i < 0 || i >= 6 || id.Index != i || paused(d) || !uniqueRoster(g) || len(id.Key) != 64 || !equalBytes(id.Key[32:], g.Transport[i]) {
			panic("invalid release voter")
		}
		v := Endorsement{i, ed25519.Sign(id.Key, releaseMessage(g, epoch, digest))}
		path := filepath.Join(d, fmt.Sprintf("release-%d.vote", epoch))
		must(persist(path, v))
		fmt.Println(path)
		return
	}
	var votes []Endorsement
	for _, path := range args[5:] {
		var v Endorsement
		must(read(path, &v))
		votes = append(votes, v)
	}
	if !quorumRelease(g, epoch, digest, votes) {
		panic("release quorum missing")
	}
	fmt.Println("Four operator approvals verified", epoch, digest)
}

// Separate read-only process. Only certified state can be presented.
func explorer(dir string) {
	var g Genesis
	must(read(filepath.Join(dir, "network.json"), &g))
	i, e := strconv.Atoi(os.Args[3])
	must(e)
	if i < 0 || i >= 6 || !uniqueRoster(g) {
		panic("bad observer input")
	}
	addr := "127.0.0.1:" + strconv.Itoa(26000+i)
	srv := http.Server{Addr: addr, ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Host != addr || r.URL.Path != "/" {
			w.WriteHeader(403)
			return
		}
		var c Checkpoint
		if read(filepath.Join(dir, name(i), "checkpoint.json"), &c) != nil || c.verify(g) != nil {
			http.Error(w, "Waiting for a verified checkpoint", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(enc(map[string]any{"network": hash(g), "height": c.State.Height, "tip": c.State.Tip, "commitVotes": len(c.Seal.Votes), "accounts": c.State.Accounts, "shards": c.State.Shards, "registry": c.State.Registry}))
	})}
	fmt.Println(addr)
	must(srv.ListenAndServe())
}
