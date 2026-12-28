package main

import (
	"encoding/json"
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"msl.local/executor/light6"
	"net/url"
	"os"
	"strconv"
	"time"
)

// Independent, read-only sample stream. Never eject voters on heuristic evidence.
func observe6(net string) {
	if len(os.Args) < 8 {
		panic("observe6 NET PIN P5_ID SECONDS URL_A URL_B")
	}
	pin, id := os.Args[3], os.Args[4]
	duration, e := strconv.Atoi(os.Args[5])
	must(e)
	if _, ok := public(id); !ok || duration < 1 || duration > 2592000 {
		panic("invalid monitor configuration")
	}
	seen := map[string]bool{}
	for _, origin := range os.Args[6:] {
		u, e := url.Parse(origin)
		must(e)
		if u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || seen[origin] || u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "127.0.0.1") {
			panic("require distinct HTTPS origins or loopback")
		}
		seen[origin] = true
	}
	roots := map[int64]string{}
	var last int64
	var stalled int
	pairs := map[string]int{}
	end := time.Now().Add(time.Duration(duration) * time.Second)
	for time.Now().Before(end) {
		var high int64
		var missed []int
		healthy := 0
		for _, origin := range os.Args[6:] {
			var p light6.Proof
			if getLocal(origin+"/v6/proof?id="+id, &p) != nil {
				continue
			}
			if _, e := p.Verify(net, pin, id, max(1, last-2), time.Now()); e != nil {
				continue
			}
			h := p.Meta.Height
			r := fmt.Sprintf("%x", p.Root(id))
			if prev, ok := roots[h]; ok && r != prev {
				panic("conflicting verified roots")
			}
			roots[h] = r
			healthy++
			if h > high {
				high = h
				missed = nil
				var sh cm.SignedHeader
				must(cjson.Unmarshal(p.Signed, &sh))
				for i, s := range sh.Commit.Signatures {
					if s.BlockIDFlag != cm.BlockIDFlagCommit {
						missed = append(missed, i)
					}
				}
			}
		}
		if high > last {
			last = high
			stalled = 0
			for h := range roots {
				if h < last-10 {
					delete(roots, h)
				}
			}
			next := map[string]int{}
			for j, i := range missed {
				for _, k := range missed[j+1:] {
					id := fmt.Sprintf("%d/%d", i, k)
					next[id] = pairs[id] + 1
				}
			}
			pairs = next
		} else {
			stalled++
		}
		alert := stalled >= 3 || healthy < len(seen)
		for _, n := range pairs {
			if n >= 3 {
				alert = true
			}
		}
		must(json.NewEncoder(os.Stdout).Encode(map[string]any{"utc": time.Now().UTC(), "healthy": healthy, "height": last, "alert": alert, "missed": missed, "consecutivePairs": pairs, "stalled": stalled}))
		time.Sleep(min(10*time.Second, time.Until(end)))
	}
}
