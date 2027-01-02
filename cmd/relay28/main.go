// Optional fixed-destination connector for the disposable 9-node MSL Pay lab.
// Run only from a dedicated private lab directory. No validator credentials.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"msl.local/executor/light6"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const site = "https://msl-pay-testnet-28.resilientdot128.chatgpt.site"
const netID = "da772e68752bafc3dc248fc5dc889a288ab20bc27b2219fbb361e3b715185e3b"
const pin = "485799f1ef4b7d05d3c3ce6d1998401c217ac57cd8b38dbeea7c9f99408c639b"
const amount = "2000000000"

var local = &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{}, CheckRedirect: reject}
var remote = &http.Client{Timeout: 12 * time.Second, CheckRedirect: reject}

func reject(*http.Request, []*http.Request) error { return fmt.Errorf("redirect") }
func encode(x any) []byte                         { b, _ := json.Marshal(x); return b }
func addr(s string) bool {
	if len(s) != 45 || !strings.HasPrefix(s, "p5") {
		return false
	}
	v, e := base64.RawURLEncoding.Strict().DecodeString(s[2:])
	return e == nil && len(v) == 32
}
func get(port int, path string, v any) bool {
	res, e := local.Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, path))
	if e != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode == 200 && json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(v) == nil
}

type sponsor struct {
	k       *ecdsa.PrivateKey
	address string
	pub     []byte
}

var sponsors []sponsor

func load() {
	for i := 1; i <= 7; i++ {
		b, e := os.ReadFile(fmt.Sprint("wallet", i))
		if e != nil {
			log.Fatal(e)
		}
		k, e := ecdsa.ParseRawPrivateKey(elliptic.P256(), b)
		if e != nil {
			log.Fatal(e)
		}
		pub, _ := k.PublicKey.Bytes()
		h := sha256.Sum256(pub)
		sponsors = append(sponsors, sponsor{k, "p5" + base64.RawURLEncoding.EncodeToString(h[:]), pub})
	}
}

// Each node must independently prove the pinned testnet before its data
// is returned or a signed transfer can be forwarded.
func verifiedAt(port int, a string) (light6.Proof, []byte, bool) {
	var p light6.Proof
	if !addr(a) || !get(port, "/v6/proof?id="+url.QueryEscape(a), &p) {
		return p, nil, false
	}
	derived, e := p.Verify(netID, pin, a, 1, time.Now())
	return p, derived, e == nil
}
func proof(a string) (light6.Proof, bool) {
	for _, port := range []int{38183, 38143, 38103} {
		if p, _, ok := verifiedAt(port, a); ok {
			return p, true
		}
	}
	return light6.Proof{}, false
}

type claim struct {
	To, Client string
	Start      int64
	Nonce      uint64
	Slot       int
	Done       bool
}

var claims []claim

func save() error {
	f, e := os.OpenFile("claims.tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(encode(claims))
	if e == nil {
		e = f.Sync()
	}
	f.Close()
	if e != nil {
		return e
	}
	return os.Rename("claims.tmp", "claims.json")
}
func submit(body []byte) (int, string) {
	var tx struct {
		Transfer struct {
			From      string
			Signature string
		}
	}
	if len(body) > 24000 || json.Unmarshal(body, &tx) != nil || !addr(tx.Transfer.From) || tx.Transfer.Signature == "" {
		return 400, `{"error":"Signed payments only"}`
	}
	if _, _, ok := verifiedAt(38103, tx.Transfer.From); !ok {
		return 503, `{"error":"Pinned testnet proof unavailable; no transfer forwarded"}`
	}

	res, e := local.Post("http://127.0.0.1:38103/v5/submit", "application/json", bytes.NewReader(body))
	if e != nil {
		return 503, "{}"
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	if !json.Valid(b) {
		b = []byte("{}")
	}
	return res.StatusCode, string(b)
}
func fund(to, client string) (int, string) {
	now := time.Now().Unix()
	used := map[int]bool{}
	if !addr(to) || len(client) < 10 {
		return 400, `{"error":"Invalid claim"}`
	}
	for _, s := range sponsors {
		if s.address == to {
			return 403, `{"error":"Reserved account"}`
		}
	}
	for _, c := range claims {
		if !c.Done || now-c.Start < 86400 {
			if c.To == to || c.Client == client {
				return 429, `{"error":"One claim per wallet and connection every 24 hours. Check your activity."}`
			}
			used[c.Slot] = true
		}
	}
	for i, s := range sponsors {
		if used[i] {
			continue
		}
		p, ok := proof(s.address)
		if !ok {
			continue
		}
		row := p.Rows[s.address]
		if row.Limit.Used > 0 && row.Limit.Day == p.Meta.Day {
			continue
		}
		claims = append(claims, claim{to, client, now, row.Nonce, i, false})
		if save() != nil {
			claims = claims[:len(claims)-1]
			return 503, "{}"
		}
		return 202, `{"message":"Claim accepted. Sync in 2 minutes to check five payments of 20 test MSL."}`
	}
	return 429, `{"error":"Daily faucet capacity reached. Try tomorrow."}`
}

var sent = map[int]string{}

func step() {
	for i, c := range claims {
		if c.Done {
			continue
		}
		s := sponsors[c.Slot]
		p, ok := proof(s.address)
		if !ok {
			continue
		}
		row := p.Rows[s.address]
		n := row.Nonce
		if n < c.Nonce || n > c.Nonce+5 {
			continue
		}
		matched := uint64(0)
		for _, t := range row.History {
			if t.From == s.address && t.To == c.To && t.Amount == amount {
				matched++
			}
		}
		if matched < n-c.Nonce {
			continue
		}
		if n == c.Nonce+5 {
			claims[i].Done = true
			save()
			log.Print("Faucet payout confirmed")
			continue
		}
		tag := fmt.Sprint(n, "/", p.Meta.Height)
		if sent[i] == tag {
			continue
		}
		fee := p.Meta.Fee
		f, e := strconv.ParseUint(fee, 10, 64)
		if e != nil || f > 1000000 || !p.Meta.Adaptive && f > 100000 {
			continue
		}
		msg := encode([]any{netID, s.address, c.To, amount, n, fee})
		tx := map[string]any{"from": s.address, "to": c.To, "nonce": n, "value": amount, "fee": fee, "Ed": s.pub}
		if p.Meta.Adaptive {
			first, last := p.Meta.Height+1, p.Meta.Height+100
			msg = encode([]any{"MSL39", 91938236, netID, s.address, c.To, amount, n, fee, first, last, fee})
			tx["window"] = map[string]any{"Chain": 91938236, "From": first, "Until": last, "MaxFee": fee}
		}
		h := sha256.Sum256(msg)
		x, y, e := ecdsa.Sign(rand.Reader, s.k, h[:])
		if e != nil {
			continue
		}
		tx["signature"] = fmt.Sprintf("%064x%064x", x, y)
		code, _ := submit(encode(map[string]any{"Transfer": tx}))
		if code == 202 {
			sent[i] = tag
		}
	}
}

type job struct{ ID, Req string }
type task struct{ Path, ID, To, Body, Client string }
type result struct {
	ID     string `json:"id"`
	Status int    `json:"status"`
	Body   string `json:"body"`
}

var name = regexp.MustCompile(`^([a-z][a-z0-9_]{3,23}@msl|[0-9]{9})$`)

func handle(j job) result {
	v := result{j.ID, 400, "{}"}
	var t task
	if json.Unmarshal([]byte(j.Req), &t) != nil {
		return v
	}
	switch t.Path {
	case "/claim":
		v.Status, v.Body = fund(t.ID, t.Client)
	case "/v5/submit":
		var item map[string]json.RawMessage
		if len(t.Body) > 24000 || json.Unmarshal([]byte(t.Body), &item) != nil || item["Transfer"] == nil {
			return v
		}
		for k := range item {
			if !slices.Contains([]string{"Transfer", "P2P", "CoKey", "CoSig", "Release", "Enroll", "Bind"}, k) {
				return v
			}
		}
		v.Status, v.Body = submit([]byte(t.Body))
	case "/v6/proof", "/v5/account", "/v22/resolve", "/v22/risk":
		if t.Path == "/v22/resolve" {
			if !name.MatchString(t.ID) {
				return v
			}
		} else if !addr(t.ID) {
			return v
		}
		path := t.Path + "?id=" + url.QueryEscape(t.ID)
		if t.Path == "/v22/risk" {
			if !addr(t.To) {
				return v
			}
			path += "&to=" + t.To
		}
		v.Status = 503
		for _, port := range []int{38183, 38143, 38103} {
			switch t.Path {
			case "/v6/proof", "/v5/account":
				p, derived, ok := verifiedAt(port, t.ID)
				if !ok {
					continue
				}
				raw := derived
				if t.Path == "/v6/proof" {
					raw = encode(p)
				}
				if len(raw) >= 500000 {
					continue
				}
				v.Status, v.Body = 200, string(raw)
				return v
			case "/v22/resolve":
				var r struct{ Address, Network string }
				if !get(port, path, &r) || r.Network != netID || !addr(r.Address) {
					continue
				}
				p, _, ok := verifiedAt(port, r.Address)
				if !ok {
					continue
				}
				var person struct{ Name, Number string }
				if json.Unmarshal(p.Rows[r.Address].Person, &person) != nil || (person.Name != t.ID && person.Number != t.ID) {
					continue
				}
				v.Status, v.Body = 200, string(encode(map[string]string{"address": r.Address, "network": netID}))
				return v
			case "/v22/risk":
				if _, _, ok := verifiedAt(port, t.ID); !ok {
					continue
				}
				var raw json.RawMessage
				if get(port, path, &raw) && len(raw) < 500000 {
					v.Status, v.Body = 200, string(raw)
					return v
				}
			}
		}
	}
	return v
}

type block struct {
	H    int64     `json:"h"`
	Hash string    `json:"hash"`
	Time time.Time `json:"time"`
	N    int       `json:"n"`
	Sec  float64   `json:"sec"`
}

var blocks []block
var transfers []light6.Payment

func pulse() (any, int64) {
	var s struct {
		Height               int64
		Network, Cap, Liquid string
	}
	if !get(38183, "/v11/shards", &s) || s.Network != netID || s.Height < 2 {
		return nil, 0
	}
	var meta struct {
		Result struct {
			Block_metas []struct {
				Block_id struct{ Hash string }
				Header   struct {
					Time   time.Time
					Height string
				}
				Num_txs string
			}
		}
	}
	if !get(38181, "/blockchain?maxHeight="+fmt.Sprint(s.Height), &meta) || len(meta.Result.Block_metas) == 0 {
		return nil, 0
	}
	var next []block
	for _, m := range meta.Result.Block_metas {
		h, _ := strconv.ParseInt(m.Header.Height, 10, 64)
		n, _ := strconv.Atoi(m.Num_txs)
		next = append(next, block{h, m.Block_id.Hash, m.Header.Time, n, 0})
	}
	for _, b := range blocks {
		if b.H < next[len(next)-1].H && len(next) < 160 {
			next = append(next, b)
		}
	}
	blocks = next
	total := 0
	for i := 1; i < len(blocks); i++ {
		blocks[i-1].Sec = blocks[i-1].Time.Sub(blocks[i].Time).Seconds()
		if i <= 19 {
			total += blocks[i-1].N
		}
	}
	elapsed := blocks[0].Time.Sub(blocks[min(len(blocks)-1, 19)].Time).Seconds()
	tps := fmt.Sprintf("%.3f", float64(total)/max(1, elapsed))
	var nodes [9]map[string]any
	var wg sync.WaitGroup
	for i := range 9 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var st struct {
				Result struct {
					Sync_info      struct{ Latest_block_height string }
					Validator_info struct{ Voting_power string }
				}
			}
			var peers struct{ Result struct{ N_peers string } }
			port := 38101 + 10*i
			get(port, "/status", &st)
			get(port, "/net_info", &peers)
			h, _ := strconv.Atoi(st.Result.Sync_info.Latest_block_height)
			power, _ := strconv.Atoi(st.Result.Validator_info.Voting_power)
			nodes[i] = map[string]any{"i": i, "peers": peers.Result.N_peers, "height": h, "power": power}
		}()
	}
	wg.Wait()
	p, ok := proof(sponsors[0].address)
	if !ok {
		return nil, 0
	}
	seen := map[string]bool{}
	for _, t := range transfers {
		seen[t.ID] = true
	}
	var accounts []string
	for _, sp := range sponsors {
		accounts = append(accounts, sp.address)
	}
	// Include recent faucet users so direct payments appear even without a sponsor endpoint.
	for i := len(claims) - 1; i >= 0 && len(accounts) < len(sponsors)+14; i-- {
		a := claims[i].To
		if addr(a) && !slices.Contains(accounts, a) {
			accounts = append(accounts, a)
		}
	}
	for _, address := range accounts {
		var ac struct{ History []light6.Payment }
		if get(38183, "/v5/account?id="+address, &ac) {
			for _, t := range ac.History {
				if !seen[t.ID] {
					transfers = append(transfers, t)
					seen[t.ID] = true
				}
			}
		}
	}
	slices.SortStableFunc(transfers, func(a, b light6.Payment) int { return int(b.Height - a.Height) })
	if len(transfers) > 150 {
		transfers = transfers[:150]
	}
	return map[string]any{"network": netID, "pin": pin, "height": s.Height, "blocks": blocks, "payments": transfers, "nodes": nodes, "fee": p.Meta.Fee, "tps": tps, "cap": s.Cap, "liquid": s.Liquid}, s.Height
}

// A read-only readiness check: no relay token, sponsor key, faucet,
// transaction submission, or node modification is needed.
func checkReadiness() bool {
	address := "p5" + strings.Repeat("A", 43)
	ready := false
	for _, port := range []int{38183, 38143, 38103} {
		p, _, ok := verifiedAt(port, address)
		if ok {
			fmt.Printf("Local port %d: verified pinned testnet at block %d\n", port, p.Meta.Height)
		} else {
			fmt.Printf("Local port %d: no valid pinned proof\n", port)
		}
		if port == 38103 {
			ready = ok
		}
	}
	var state struct {
		Network, Pin string
		Live         bool
		Height       int64
	}
	res, e := remote.Get(site + "/status")
	public := false
	if e == nil {
		defer res.Body.Close()
		if res.StatusCode == 200 && json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&state) == nil && state.Network == netID && state.Pin == pin {
			public = state.Live
			fmt.Printf("Public gateway: live=%t, reported height=%d\n", public, state.Height)
		} else {
			fmt.Println("Public gateway: unavailable or wrong identity")
		}
	} else {
		fmt.Println("Public gateway: unavailable")
	}
	if !public {
		return false
	}
	proofResponse, e := remote.Get(site + "/v6/proof?id=" + url.QueryEscape(address))
	if e != nil {
		fmt.Println("Public proof unavailable")
		return false
	}
	defer proofResponse.Body.Close()
	var p light6.Proof
	if proofResponse.StatusCode != 200 || json.NewDecoder(io.LimitReader(proofResponse.Body, 4<<20)).Decode(&p) != nil {
		fmt.Println("Public proof unavailable")
		return false
	}
	if _, e = p.Verify(netID, pin, address, 1, time.Now()); e != nil {
		fmt.Println("Public proof rejected")
		return false
	}
	fmt.Printf("Public HTTPS proof verified at block %d\n", p.Meta.Height)
	return ready
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--check" {
		if !checkReadiness() {
			os.Exit(2)
		}
		return
	}
	lock, e := os.OpenFile("relay.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return
	}
	defer lock.Close()
	b, e := os.ReadFile("relay.key")
	if e != nil {
		log.Fatal(e)
	}
	secret := strings.TrimSpace(string(b))
	if len(secret) != 64 {
		log.Fatal("missing credential")
	}
	load()
	if b, e := os.ReadFile("claims.json"); e == nil {
		if json.Unmarshal(b, &claims) != nil {
			log.Fatal("claim storage")
		}
	} else if !os.IsNotExist(e) {
		log.Fatal(e)
	}
	var results []result
	var last int64
	var check time.Time
	for {
		if _, e := os.Stat("STOP"); e == nil {
			return
		}
		x := map[string]any{"results": results}
		height := last
		if time.Since(check) > 5*time.Second {
			var s struct{ Height int64 }
			if get(38183, "/v11/shards", &s) && s.Height > last {
				step()
				if data, h := pulse(); data != nil {
					x["pulse"] = data
					height = h
				}
			}
			check = time.Now()
		}
		req, _ := http.NewRequest("POST", site+"/link", bytes.NewReader(encode(x)))
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "MSL-Testnet-Connector/28")
		res, e := remote.Do(req)
		var jobs []job
		if e != nil {
			log.Print(e)
		} else {
			if res.StatusCode == 200 && json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&jobs) == nil {
				if last != height {
					log.Println("Published", height)
				}
				last = height
				results = nil
				for _, j := range jobs {
					results = append(results, handle(j))
				}
			} else {
				log.Print("relay ", res.StatusCode)
			}
			res.Body.Close()
		}
		if len(results) == 0 {
			time.Sleep(2 * time.Second)
		}
	}
}
