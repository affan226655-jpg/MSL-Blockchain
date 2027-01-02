package main

import (
	_ "embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed wallet.html
var page string
var view = template.Must(template.New("wallet").Funcs(template.FuncMap{
	"short": func(id string) string { return id[:7] + "…" + id[len(id)-6:] },
	"amount": func(v string) string {
		a, _ := strconv.ParseUint(v, 10, 64)
		return fmt.Sprintf("%d.%08d", a/100000000, a%100000000)
	},
}).Parse(page))

func (n *Node) web(dir, addr string) http.Handler {
	token := b64(random(32))
	busy := make(chan bool, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		if r.Host != addr {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/security" {
			n.command(w, r, token, addr)
			return
		}
		if r.URL.Path == "/consensus" && r.Method == "GET" {
			n.mu.Lock()
			defer n.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			status := n.status().(map[string]any)
			status["safeMode"] = paused(n.dir)
			status["traffic"] = n.guard.stats()
			if n.mesh != nil {
				status["network"] = n.mesh.status()
			}
			status["remoteSigner"] = n.remote != nil
			status["registry"] = n.S.Registry
			status["rotations"] = len(n.S.Changes)
			status["shards"] = n.S.Shards
			status["signature"] = "Ed25519 + ML-DSA-65"
			w.Write(enc(status))
			return
		}
		if r.URL.Path == "/status" && r.Method == "GET" {
			n.mu.Lock()
			defer n.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Write(enc(n.S))
			return
		}
		if r.URL.Path == "/submit" {
			n.acceptSigned(w, r)
			return
		}
		if r.URL.Path == "/v1/simulate" {
			handler(w, r)
			return
		}
		if r.URL.Path != "/" {
			w.WriteHeader(404)
			return
		}
		n.mu.Lock()
		s := n.S
		queued := len(n.pool)
		n.mu.Unlock()
		msg := ""
		if r.Method == "POST" && n.mesh != nil {
			http.Error(w, "Use the signed transfer endpoint", 403)
			return
		}
		if r.Method == "POST" && paused(n.dir) {
			http.Error(w, "safe mode", 503)
			return
		}
		if r.Method == "POST" {
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			if r.Header.Get("Origin") != "http://"+addr || r.ParseForm() != nil || r.PostForm.Get("token") != token {
				w.WriteHeader(403)
				return
			}
			select {
			case busy <- true:
				defer func() { <-busy }()
			default:
				w.WriteHeader(429)
				return
			}
			from, to := r.PostForm.Get("from"), r.PostForm.Get("to")
			var v Vault
			if !slices.Contains(n.G.Wallets, from) || read(filepath.Join(dir, from+".wallet"), &v) != nil {
				w.WriteHeader(400)
				return
			}
			key, e := v.open(from, r.PostForm.Get("password"))
			if e == nil && len(key.Phone) > 0 {
				http.Error(w, "Phone approval required. Use msl send.", 403)
				return
			}
			if e == nil {
				tx := key.send(n.net, to, r.PostForm.Get("value"), s.Fee, *s.Accounts[from].Nonce)
				e = n.submit(tx)
			}
			if e != nil {
				msg = e.Error()
			} else {
				http.Redirect(w, r, "/?queued=1", 303)
				return
			}
		} else if r.Method != "GET" {
			w.WriteHeader(405)
			return
		} else if r.URL.Query().Get("queued") == "1" {
			msg = "Submitted. Refresh and check the confirmed balances before retrying."
		}
		var recent []Block
		for i := s.Height; i > 0 && i > s.Height-5; i-- {
			var b Block
			if read(path(n.dir, i), &b) == nil {
				recent = append(recent, b)
			}
		}
		if paused(n.dir) {
			msg = "Emergency safe mode. Signing and new transfers are paused."
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if e := view.Execute(w, map[string]any{"Mesh": n.mesh != nil, "State": s, "IDs": n.G.Wallets, "Token": token, "Message": msg, "Recent": recent, "Queued": queued, "Index": n.id}); e != nil {
			log.Print(e)
		}
	})
}
func node(dir string, i int) {
	n := start(dir, i)
	_, port, ok := strings.Cut(n.G.Peers[i], ":")
	if !ok {
		log.Fatal("invalid port")
	}
	p, e := strconv.Atoi(port)
	must(e)
	addr := fmt.Sprintf("127.0.0.1:%d", p+1000)
	fmt.Println(name(i), "wallet http://"+addr)
	must(listen(server(addr, n.guard.wrap(n.web(dir, addr), nil))))
}
func lab(dir string) {
	exe, e := os.Executable()
	must(e)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	done := make(chan error, 6)
	var children []*exec.Cmd
	exited := 0
	defer func() {
		for _, c := range children {
			c.Process.Signal(syscall.SIGTERM)
		}
		for range len(children) - exited {
			select {
			case <-done:
			case <-time.After(time.Second):
				return
			}
		}
	}()
	for i := 0; i < 6; i++ {
		c := exec.Command(exe, "node", dir, strconv.Itoa(i))
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		c.Env = []string{"GOMAXPROCS=2"}
		for _, k := range []string{"MSL_BACKUP_KEY", "MSL_REPLICAS"} {
			if v := os.Getenv(k); v != "" {
				c.Env = append(c.Env, k+"="+v)
			}
		}
		if e = c.Start(); e != nil {
			log.Print(e)
			return
		}
		children = append(children, c)
		go func() { done <- c.Wait() }()
	}
	for exited < len(children) {
		select {
		case <-stop:
			return
		case e := <-done:
			exited++
			log.Printf("node exited (%v), %d processes remain", e, len(children)-exited)
		}
	}
}
func main() {
	if len(os.Args) < 3 {
		log.Fatal("msl init or mesh-init DIR [base-port] | lab DIR | node DIR INDEX | bundle DIR INDEX CONFIG DEST | send DIR NODE FROM TO UNITS | verify DIR INDEX")
	}
	dir := os.Args[2]
	switch os.Args[1] {
	case "business23":
		if err := cli23(os.Args); err != nil {
			log.Fatal("business23 failed: ", err)
		}
	case "pay-bytes15", "pay-review15", "pay-proof15":
		runPay15()
	case "register", "approve", "admit":
		governCLI(dir)
	case "pair", "rebind":
		phoneCLI(dir)
	case "release-vote", "release-check":
		releaseCLI(dir)
	case "failover-observer66":
		must(recoveryCLI66(os.Args))
	case "backup65", "verify-recovery65", "restore-observer65":
		must(recoveryCLI65(os.Args))
	case "backup13", "restore13", "scrub13":
		recoveryCLI13(os.Args)
	case "budget14":
		budgetCLI14(dir)
	case "scan-archive40", "scan-watch40":
		scanCLI40(os.Args)
	case "archive13":
		export13(dir)
	case "explorer":
		explorer(dir)
	case "founder", "roster", "ceremony", "join":
		foundCLI(dir)
	case "model81":
		trainingReport81()
	case "endorse12", "approvals12":
		attestCLI12(os.Args)
	case "mirror12":
		mirrorCLI12(dir)
	case "replicate-shards12", "verify-replicas12", "replicate-delta12":
		must(replicaCLI12(os.Args))
	case "network-info":
		fmt.Println(string(enc(networkIdentity(Snapshot5{Network: load5(dir).net()}))))
	case "profile39", "blocks39":
		storageCLI39(os.Args)
	case "shadow-key38", "shadow-invite38", "shadow-open38":
		inviteCLI38(os.Args)
	case "vm-rpc50":
		must(serveVM50(os.Args))
	case "guard46", "backup49", "restore49":
		must(ops49(os.Args))
	case "operator-pin42", "committee42", "draw-message42", "draw-combine42", "recovery-message42":
		cli42(os.Args)
	case "shadow38":
		shadowCLI38(os.Args)
	case "admission-message":
		admissionCLI38(os.Args)
	case "poes-preflight", "poes-message", "poes-signals", "poes-economic-gate":
		poCLI(os.Args)
	case "inspect11", "certify11", "verify11":
		continuity111(os.Args)
	case "delta11", "sync11":
		deltaCLI11(dir)
	case "migrate9":
		migrateCLI9(dir)
	case "storage9", "prune9", "verify9", "archive9":
		storageCLI9(dir)
	case "sandbox81":
		sandbox81(dir)
	case "budget8", "combine8":
		econCLI(dir)
	case "pulse7":
		pulseCLI(dir)
	case "candidate-id":
		fmt.Println(candidateID(dir))
	case "pin", "chain", "endorse", "motion", "network-id":
		chainCLI(dir)
	case "hsm-init", "remote6", "hardware6", "tunnel6":
		remoteCLI(dir)
	case "vote6", "accept6", "current-pin":
		ops6(dir)
	case "observe6":
		observe6(dir)
	case "restore6":
		restore6(dir)
	case "ek-check":
		ekCLI()
	case "send":
		sendCLI(dir)
	case "bundle":
		bundleCLI(dir)
	case "pause", "resume":
		safeCLI(dir)
	case "stage-device", "baseline", "admin-key", "enroll", "incident", "consent", "unlock":
		trustCLI(dir)
	case "signer", "trusted-signer":
		serveSigner(dir)
	case "receipt", "check":
		proofCLI(dir)
	case "init", "mesh-init":
		base := 21000
		if len(os.Args) > 3 {
			var e error
			base, e = strconv.Atoi(os.Args[3])
			must(e)
		}
		pass, e := os.ReadFile(os.Getenv("MSL_PASS_FILE"))
		must(e)
		setup(dir, strings.TrimSpace(string(pass)), base)
		if os.Args[1] == "mesh-init" {
			demoConfigs(dir, base)
		}
	case "lab":
		lab(dir)
	case "node", "verify":
		if len(os.Args) != 4 {
			log.Fatal("index required")
		}
		i, e := strconv.Atoi(os.Args[3])
		must(e)
		if os.Args[1] == "node" {
			node(dir, i)
			return
		}
		n := Node{dir: filepath.Join(dir, name(i)), id: i}
		must(read(filepath.Join(dir, "network.json"), &n.G))
		must(n.recover())
		fmt.Println("verified", n.S.Height, n.S.Tip)
	default:
		log.Fatal("unknown command")
	}
}
