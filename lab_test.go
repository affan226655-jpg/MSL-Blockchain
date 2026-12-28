package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestSixProcesses(t *testing.T) {
	if _, e := os.Stat("./msl"); e != nil {
		t.Skip("make test builds the binary")
	}
	d := filepath.Join(t.TempDir(), "net")
	pass := b64(random(24))
	base := 12000 + int(random(1)[0])*50
	for i := range 6 {
		t.Setenv(fmt.Sprintf("MSL_REMOTE_%d", i), "")
	}
	t.Setenv("MSL_HSM_INDEX", "")
	t.Setenv("MSL_REMOTE_0", fmt.Sprintf("127.0.0.1:%d", base+2000))
	if os.Getenv("MSL_TEST_TOKEN") == "yes" {
		t.Setenv("MSL_HSM_INDEX", "0")
	}
	setup(d, pass, base)
	signerDir := filepath.Join(d, signerName(0))
	signer := exec.Command("./msl", "signer", signerDir)
	signer.Stderr = os.Stderr
	if e := signer.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { signer.Process.Kill(); signer.Wait() }()
	if _, e := os.Stat(filepath.Join(d, name(0), "vote.key")); !os.IsNotExist(e) {
		t.Fatal("unexpected local signing key")
	}
	var g Genesis
	if e := read(filepath.Join(d, "network.json"), &g); e != nil {
		t.Fatal(e)
	}
	var nodes [6]*exec.Cmd
	stop := func(i int) {
		if nodes[i] != nil {
			nodes[i].Process.Kill()
			nodes[i].Wait()
			nodes[i] = nil
		}
	}
	defer func() {
		for i := range 6 {
			stop(i)
		}
	}()
	launch := func(i int) {
		c := exec.Command("./msl", "node", d, fmt.Sprint(i))
		c.Stderr = os.Stderr
		if e := c.Start(); e != nil {
			t.Fatal(e)
		}
		nodes[i] = c
	}
	for i := range 6 {
		launch(i)
	}
	addr := func(i int) string { return fmt.Sprintf("http://127.0.0.1:%d", base+1000+i) }
	client := http.Client{Timeout: time.Second * 3, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	wait := func(height, count int) State {
		var s State
		for trial := 0; trial < 100; trial++ {
			time.Sleep(time.Millisecond * 80)
			tip := ""
			good := 0
			for i := range 6 {
				if nodes[i] == nil {
					continue
				}
				r, e := client.Get(addr(i) + "/status")
				if e != nil {
					continue
				}
				e = json.NewDecoder(r.Body).Decode(&s)
				r.Body.Close()
				if e != nil || s.Height != height {
					continue
				}
				if tip == "" {
					tip = s.Tip
				}
				if tip == s.Tip {
					good++
				}
			}
			if good == count {
				return s
			}
		}
		t.Fatalf("nodes did not agree at height %d", height)
		return s
	}
	wait(0, 6)
	for _, cmd := range []string{"pause", "resume"} {
		if out, e := exec.Command("./msl", cmd, d).CombinedOutput(); e != nil {
			t.Fatal(e, string(out))
		}
		r, e := client.Post(addr(1), "application/x-www-form-urlencoded", nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Body.Close()
		if cmd == "pause" && r.StatusCode != 503 || cmd == "resume" && r.StatusCode != 403 {
			t.Fatal("safe mode check", r.StatusCode)
		}
		wait(0, 6)
	}
	v := View{hash(g), hash(g), 1, 0}
	offline := v.leader()
	stop(offline)
	t.Log("stopped elected leader", offline)
	// Keep three nodes online through at least one timeout.
	stop((offline + 4) % 6)
	stop((offline + 5) % 6)
	for i := range 6 {
		u := addr((offline + 1 + i%5) % 6)
		r, e := client.Get(u)
		if e != nil {
			t.Fatal(e)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		m := regexp.MustCompile(`name="token" value="([^"]+)`).FindSubmatch(b)
		if len(m) != 2 || bytes.Contains(b, []byte("<script")) {
			t.Fatal("invalid form")
		}
		form := url.Values{"token": {string(m[1])}, "from": {g.Wallets[i]}, "to": {g.Wallets[(i+1)%6]}, "password": {pass}, "value": {"1234567"}}
		for _, origin := range []string{"http://invalid.test", u} {
			req, _ := http.NewRequest("POST", u, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", origin)
			res, e := client.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			res.Body.Close()
			if origin == u && res.StatusCode != 303 || origin != u && res.StatusCode != 403 {
				t.Fatal("unexpected form response", res.StatusCode)
			}
		}
		if i == 0 {
			time.Sleep(timeout + 350*time.Millisecond)
			wait(0, 3)
			t.Log("three nodes could not finalize")
			launch((offline + 4) % 6)
			launch((offline + 5) % 6)
		}
		wait(i+1, 5)
	}
	var first Block
	if read(path(filepath.Join(d, name((offline+1)%6)), 1), &first) != nil || first.Round == 0 {
		t.Fatal("leader did not rotate")
	}
	v.Round = first.Round
	if v.leader() == offline || first.Prepared[offline] != nil || len(first.Votes) < 4 {
		t.Fatal("invalid recovery")
	}
	t.Log("replacement leader", v.leader(), "round", first.Round, "commit votes", len(first.Votes))
	r, e := client.Get(addr((offline+1)%6) + "/consensus")
	if e != nil {
		t.Fatal(e)
	}
	var status struct {
		LastFinalized struct {
			Height             int
			EffectiveCommittee []int
		}
	}
	e = json.NewDecoder(r.Body).Decode(&status)
	r.Body.Close()
	if e != nil || status.LastFinalized.Height != 6 || len(status.LastFinalized.EffectiveCommittee) != 4 {
		t.Fatal("missing committee status")
	}
	launch(offline)
	s := wait(6, 6)
	for _, a := range s.Accounts {
		if a.Balance != "9999999900" || *a.Nonce != 1 {
			t.Fatal("balance mismatch")
		}
	}
	if s.Burn != 600 {
		t.Fatal("fee mismatch")
	}
	var signed SignState
	if e := read(filepath.Join(signerDir, "sign.state"), &signed); e != nil {
		t.Fatal(e)
	}
	if offline != 0 && signed.View.Height == 0 {
		t.Fatal("no remote signatures")
	}
	t.Log("remote signer reached height", signed.View.Height)
	stop(0)
	launch(0)
	if wait(6, 6).Tip != s.Tip {
		t.Fatal("failed restart")
	}
}
