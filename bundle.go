package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// Bundle a fresh, stopped identity only. Never omit a validator's vote history.
func bundle(src string, id int, target string, c MeshConfig) error {
	if id < 0 || id >= 6 {
		return errors.New("invalid id")
	}
	if e := c.validate(id); e != nil {
		return e
	}
	d := filepath.Join(src, name(id))
	f, e := os.Open(d)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return e
	}
	var g Genesis
	if e = read(filepath.Join(src, "network.json"), &g); e != nil {
		return e
	}
	if !uniqueRoster(g) || len(g.Remote) != 6 || g.Protocol != protocol {
		return errors.New("invalid network")
	}
	entries, e := os.ReadDir(d)
	if e != nil {
		return e
	}
	for _, item := range entries {
		if item.Name() != "identity" && item.Name() != "vote.key" && item.Name() != "beacon.key" {
			return errors.New("bundle only fresh, unstarted identities")
		}
	}
	dest := filepath.Join(target, name(id))
	if e = os.Mkdir(target, 0700); e != nil {
		return e
	}
	if e = os.Mkdir(dest, 0700); e != nil {
		return e
	}
	files := []string{"identity", "beacon.key"}
	if g.Remote[id] == "" {
		files = append(files, "vote.key")
	}
	for _, file := range files {
		b, e := os.ReadFile(filepath.Join(d, file))
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(dest, file), b, 0600); e != nil {
			return e
		}
	}
	if e = persist(filepath.Join(dest, "mesh.json"), c); e != nil {
		return e
	}
	return persist(filepath.Join(target, "network.json"), g)
}
func bundleCLI(dir string) {
	if len(os.Args) != 6 {
		panic("msl bundle DIR ID CONFIG.json NEW_DIRECTORY")
	}
	id, e := strconv.Atoi(os.Args[3])
	must(e)
	var cfg MeshConfig
	raw, e := os.ReadFile(os.Args[4])
	must(e)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	must(d.Decode(&cfg))
	must(bundle(dir, id, os.Args[5], cfg))
	fmt.Println("Sensitive single-node bundle created. Keep the original offline. Never run both copies.")
}

// Prepare an isolated demonstration with two reachable seeds, two additional
// advertised listeners, and two outbound-only participants.
func demoConfigs(dir string, base int) {
	for i := range 6 {
		addr := func(j int) string { return fmt.Sprintf("127.0.0.1:%d", base+j) }
		c := MeshConfig{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, Seeds: map[int]string{}, Relay: i < 2}
		if i < 4 {
			c.Listen = addr(i)
			c.Advertise = c.Listen
		}
		for j := range 2 {
			if j != i {
				c.Seeds[j] = addr(j)
			}
		}
		must(c.validate(i))
		must(persist(filepath.Join(dir, name(i), "mesh.json"), c))
	}
}
