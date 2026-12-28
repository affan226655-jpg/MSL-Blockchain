package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestPublicCandidate(t *testing.T) {
	if _, e := os.Stat("msl"); e != nil {
		t.Skip("make test builds binary")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "fleet")
	pass := b64(random(24))
	pw := filepath.Join(root, "pwd")
	must(os.WriteFile(pw, []byte(pass), 0600))
	t.Setenv("MSL_PASS_FILE", pw)
	for i := range 6 {
		t.Setenv(fmt.Sprintf("MSL_REMOTE_%d", i), "")
	}
	t.Setenv("MSL_HSM_INDEX", "")
	base := 12000 + int(random(1)[0])*40
	setup(dir, pass, base)
	var g Genesis
	must(read(filepath.Join(dir, "network.json"), &g))
	applicant := filepath.Join(root, "applicant")
	publicDir := filepath.Join(root, "public")
	must(os.Mkdir(publicDir, 0700))
	must(persist(filepath.Join(publicDir, "network.json"), g))
	run := func(args ...string) {
		t.Helper()
		out, e := exec.Command("./msl", args...).CombinedOutput()
		if e != nil {
			t.Fatal(args, e, string(out))
		}
	}
	startChild := func(args ...string) {
		c := exec.Command("./msl", args...)
		c.Stderr = os.Stderr
		if e := c.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	}
	run("register", publicDir, "5", fmt.Sprintf("127.0.0.1:%d", base+3000), applicant)
	var c Candidate
	file := filepath.Join(applicant, "application.json")
	must(read(file, &c))
	startChild("signer", applicant)
	var ballots []string
	motion := Motion{c, map[int][]byte{}}
	for i := range 4 {
		vote := filepath.Join(root, fmt.Sprintf("vote%d", i))
		run("approve", dir, strconv.Itoa(i), file, hash(c), vote)
		ballots = append(ballots, vote)
		if i < 3 {
			var b Ballot
			must(read(vote, &b))
			motion.Approvals[i] = b.Signature
		}
	}
	if _, _, e := execute(hash(g), initial(g), []Transfer{motion.transfer()}); e == nil {
		t.Fatal("accepted minority governance")
	}
	var nodes [6]*exec.Cmd
	launch := func(i int) {
		cmd := exec.Command("./msl", "node", dir, strconv.Itoa(i))
		cmd.Stderr = os.Stderr
		must(cmd.Start())
		nodes[i] = cmd
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	for i := range 6 {
		launch(i)
	}
	client := http.Client{Timeout: time.Second}
	wait := func(height int) {
		for range 160 {
			time.Sleep(120 * time.Millisecond)
			ok := 0
			tip := ""
			for i := range 6 {
				r, e := client.Get(localEndpoint(g, i) + "/status")
				if e != nil {
					continue
				}
				var s State
				e = json.NewDecoder(r.Body).Decode(&s)
				r.Body.Close()
				if e == nil && s.Height == height && (height == 0 || s.Registry == hash(c)) && (tip == "" || s.Tip == tip) {
					ok++
					tip = s.Tip
				}
			}
			if ok == 6 {
				return
			}
		}
		t.Fatalf("failed to agree at height %d", height)
	}
	wait(0)
	run(append([]string{"admit", dir, "0", file}, ballots...)...)
	wait(1)
	if e := exec.Command("./msl", append([]string{"admit", dir, "1", file}, ballots...)...).Run(); e == nil {
		t.Fatal("replayed registration")
	}
	nodes[5].Process.Kill()
	nodes[5].Wait()
	launch(5)
	wait(1)
	run("send", dir, "0", "1", "2", "1000")
	wait(2)
	var b Block
	must(read(path(filepath.Join(dir, name(0)), 2), &b))
	if len(b.Votes[5]) == 0 || validSig(g, 5, msg("commit", b.Header, b.Round), b.Votes[5]) || !validSig(c.apply(g), 5, msg("commit", b.Header, b.Round), b.Votes[5]) {
		t.Fatal("new signer not participating")
	}
	var state SignState
	must(read(filepath.Join(applicant, "sign.state"), &state))
	if state.View.Height != 2 {
		t.Fatal("candidate did not sign")
	}
	var receipt Receipt
	raw, e := exec.Command("./msl", "receipt", dir, "0", "2", "0").Output()
	if e != nil || json.Unmarshal(bytes.TrimSpace(raw), &receipt) != nil || receipt.check(g) != nil {
		t.Fatal("receipt under new keys")
	}
	receipt.History = nil
	if receipt.check(g) == nil {
		t.Fatal("untrusted receipt")
	}
	t.Log("candidate approved, reloaded, signed height 2 and verified against genesis")
}
