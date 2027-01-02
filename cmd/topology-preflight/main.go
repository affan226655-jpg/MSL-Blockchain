// Offline topology policy check. It neither connects to nodes nor reads any
// private key/configuration files. Operator-supplied inventory is declarative.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
)

type Node struct {
	ID, Host, Region, Provider, Role            string
	RPC, P2P, SignerEndpoint                    string
	Signer                                      string
	Sentries                                    []string
	TunnelMTLS, PersistentVoteLock, HSMRequired bool
}

type Manifest struct {
	Network, ValidatorPin string
	Nodes                 []Node
}
type Report struct {
	Status           string   `json:"status"`
	Validators       int      `json:"validators"`
	MinimumSurvivors int      `json:"minimum_survivors"`
	Failures         []string `json:"failures"`
	Limitations      []string `json:"limitations"`
}

var digest = regexp.MustCompile("^[0-9a-f]{64}$")
var name = regexp.MustCompile("^[a-z0-9][a-z0-9_.-]{0,63}$")

func addr(s string) (netip.Addr, bool) {
	x, e := netip.ParseAddrPort(s)
	if e != nil || x.Port() == 0 || x.Addr().Zone() != "" || x.Addr().Is4In6() {
		return netip.Addr{}, false
	}
	return x.Addr(), true
}
func loop(s string) bool    { a, ok := addr(s); return ok && a.IsLoopback() }
func private(s string) bool { a, ok := addr(s); return ok && a.IsPrivate() }
func routed(s string) bool  { a, ok := addr(s); return ok && a.IsGlobalUnicast() }
func decode(r io.Reader) (Manifest, error) {
	var m Manifest
	const max = 256 << 10
	b, e := io.ReadAll(io.LimitReader(r, max+1))
	if e != nil || len(b) > max {
		return m, errors.New("manifest too large or unreadable")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
		return m, errors.New("invalid manifest")
	}
	return m, nil
}
func evaluate(m Manifest) Report {
	r := Report{Status: "configuration_valid_not_deployment_verified", Failures: []string{}, Limitations: []string{"Inventory declarations are not evidence of firewall, geographic routing, HSM custody, mutual TLS or actual validator membership.", "The model assumes equal voting power and loss of one region, provider or host at a time. It is not a consensus or DDoS test."}}
	fail := func(s string) { r.Failures = append(r.Failures, s); r.Status = "configuration_rejected" }
	if !digest.MatchString(m.Network) || !digest.MatchString(m.ValidatorPin) {
		fail("network and validator pin must be explicit 64-character lower-case hashes")
	}
	if len(m.Nodes) < 1 || len(m.Nodes) > 128 {
		fail("invalid inventory size")
		return r
	}
	nodes := map[string]Node{}
	hosts := map[string]bool{}
	endpoints := map[netip.Addr]bool{}
	var vs []Node
	for _, n := range m.Nodes {
		if !name.MatchString(n.ID) || !name.MatchString(n.Host) || !name.MatchString(n.Region) || !name.MatchString(n.Provider) {
			fail("invalid node identity/failure domain")
			continue
		}
		if _, exists := nodes[n.ID]; exists {
			fail("duplicate node identity")
			continue
		}
		nodes[n.ID] = n
		if hosts[n.Host] {
			fail("multiple listed nodes share host " + n.Host)
		}
		hosts[n.Host] = true
		if n.P2P != "" {
			if ip, ok := addr(n.P2P); ok {
				if endpoints[ip] {
					fail("duplicate P2P address/failure domain")
				}
				endpoints[ip] = true
			}
		}
		switch n.Role {
		case "validator":
			vs = append(vs, n)
			if !loop(n.RPC) || !private(n.P2P) || !loop(n.SignerEndpoint) || !name.MatchString(n.Signer) || !n.TunnelMTLS {
				fail("validator " + n.ID + " requires private P2P, loopback RPC and local mTLS tunnel")
			}
		case "signer":
			if n.P2P != "" || n.RPC != "" || !loop(n.SignerEndpoint) || !n.TunnelMTLS || !n.PersistentVoteLock || !n.HSMRequired || n.Signer != "" || len(n.Sentries) != 0 {
				fail("signer " + n.ID + " requires declared hardware-backed locked signing and local mTLS tunnel, no P2P/RPC")
			}
		case "sentry":
			if n.RPC != "" && !loop(n.RPC) || !routed(n.P2P) || n.SignerEndpoint != "" || n.Signer != "" || len(n.Sentries) != 0 {
				fail("sentry " + n.ID + " must have routed P2P but no public RPC/signer")
			}
		default:
			fail("unsupported role " + n.ID)
		}
	}
	r.Validators = len(vs)
	if len(vs) < 4 || len(vs) > 32 {
		fail("expected 4–32 equal-power validators")
		return r
	}
	assigned := map[string]bool{}
	for _, v := range vs {
		s, ok := nodes[v.Signer]
		if !ok || s.Role != "signer" || s.Host == v.Host || assigned[v.Signer] {
			fail("validator " + v.ID + " requires a unique separate signer")
		}
		assigned[v.Signer] = true
		seen := map[string]bool{}
		regions, providers := map[string]bool{}, map[string]bool{}
		if len(v.Sentries) > 16 {
			fail("too many sentries for " + v.ID)
		}
		for _, id := range v.Sentries {
			n, ok := nodes[id]
			if seen[id] || !ok || n.Role != "sentry" {
				fail("validator " + v.ID + " has invalid sentry reference")
				continue
			}
			seen[id] = true
			regions[n.Region] = true
			providers[n.Provider] = true
		}
		if len(seen) < 2 || len(regions) < 2 || len(providers) < 2 {
			fail("validator " + v.ID + " needs redundant sentries in separate regions and providers")
		}
	}
	for _, n := range nodes {
		if n.Role == "signer" && !assigned[n.ID] {
			fail("unassigned signer " + n.ID)
		}
	}
	domains := map[string]bool{}
	keys := func(n Node) []string {
		return []string{"host:" + n.Host, "region:" + n.Region, "provider:" + n.Provider}
	}
	for _, n := range nodes {
		for _, s := range keys(n) {
			domains[s] = true
		}
	}
	alive := func(n Node, d string) bool {
		for _, s := range keys(n) {
			if s == d {
				return false
			}
		}
		return true
	}
	r.MinimumSurvivors = len(vs)
	var sorted []string
	for d := range domains {
		sorted = append(sorted, d)
	}
	sort.Strings(sorted)
	for _, d := range sorted {
		survivors := 0
		for _, v := range vs {
			s, ok := nodes[v.Signer]
			if !ok || !alive(v, d) || !alive(s, d) {
				continue
			}
			for _, id := range v.Sentries {
				n, ok := nodes[id]
				if ok && n.Role == "sentry" && alive(n, d) {
					survivors++
					break
				}
			}
		}
		if survivors < r.MinimumSurvivors {
			r.MinimumSurvivors = survivors
		}
		if survivors*3 <= 2*len(vs) {
			fail("strict >2/3 quorum not maintained after declared failure of " + d)
		}
	}
	sort.Strings(r.Failures)
	return r
}
func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "topology-preflight INVENTORY.json")
		os.Exit(2)
	}
	f, e := os.Open(os.Args[1])
	if e != nil {
		fmt.Fprintln(os.Stderr, "manifest unavailable")
		os.Exit(2)
	}
	defer f.Close()
	m, e := decode(f)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	r := evaluate(m)
	json.NewEncoder(os.Stdout).Encode(r)
	if r.Status != "configuration_valid_not_deployment_verified" {
		os.Exit(1)
	}
}
