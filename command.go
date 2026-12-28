package main

import (
	_ "embed"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type Region struct {
	Label               string
	Latitude, Longitude float64
}

func (r Region) distance(o Region) float64 {
	if r.Label == "" || o.Label == "" {
		return 0
	}
	const k = math.Pi / 180
	return math.Acos(math.Max(-1, math.Min(1, math.Sin(r.Latitude*k)*math.Sin(o.Latitude*k)+math.Cos(r.Latitude*k)*math.Cos(o.Latitude*k)*math.Cos((r.Longitude-o.Longitude)*k)))) * 6371
}
func (m *Mesh) routes(id int) []int {
	out := []int{id}
	var cost [6]float64
	for i := range 6 {
		if i != id && i != m.n.id {
			if s := m.direct(i); s != nil {
				region := m.cfg.Regions[i]
				cost[i] = float64(s.NumStreams()) * 500
				if region.Label == "" {
					cost[i] += 40000
				} else {
					cost[i] += region.distance(m.cfg.Regions[m.n.id]) + region.distance(m.cfg.Regions[id])
				}
				out = append(out, i)
			}
		}
	}
	tail := out[1:]
	sort.SliceStable(tail, func(i, j int) bool { return cost[tail[i]] < cost[tail[j]] })
	return out
}

type PeerStatus struct {
	ID                   int
	Region, State, Seen  string
	Score, Streams, X, Y int
	Mapped               bool
}

//go:embed command.html
var commandPage string
var board = template.Must(template.New("board").Parse(commandPage))

func (n *Node) command(w http.ResponseWriter, r *http.Request, token, addr string) {
	if r.Method == "POST" {
		r.Body = http.MaxBytesReader(w, r.Body, 512)
		if r.Header.Get("Origin") != "http://"+addr || r.ParseForm() != nil || r.PostForm.Get("token") != token || r.PostForm.Get("confirm") != "PAUSE" {
			w.WriteHeader(403)
			return
		}
		if changeSafe(n.dir, true) != nil {
			w.WriteHeader(500)
			return
		}
		n.guard.log.record("Emergency pause from local console", n.id)
		http.Redirect(w, r, "/security", 303)
		return
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.guard.mu.Lock()
	windows, holds, limited, alerts := n.guard.windows, n.guard.hold, n.guard.limited, n.guard.alerts
	n.guard.mu.Unlock()
	var peers []PeerStatus
	online := 0
	var regions []PeerStatus
	for i := range 6 {
		p := PeerStatus{ID: i, Region: "Unspecified", State: "No recent reply", Seen: "—"}
		if time.Since(windows[i].Since) < 10*time.Second {
			p.Score = windows[i].Score
		}
		if n.mesh != nil {
			if s := n.mesh.direct(i); s != nil {
				p.Streams = s.NumStreams()
			}
			if loc := n.mesh.cfg.Regions[i]; loc.Label != "" {
				p.Region = loc.Label
				p.Mapped = true
				p.X = int(20 + 2*(180+loc.Longitude))
				p.Y = int(20 + 2*(90-loc.Latitude))
			}
		}
		if ts := n.lastReply[i].Load(); ts > 0 {
			age := time.Since(time.UnixMilli(ts))
			p.Seen = fmt.Sprint(int(age.Seconds()), "s ago")
			if age < 15*time.Second {
				p.State = "Responding"
			}
		}
		if i == n.id {
			p.State = "Local"
			p.Seen = "now"
		}
		if n.blocked(i) {
			p.State = "Isolated"
		} else if holds[i].After(time.Now()) {
			p.State = "Throttled"
		} else if p.State == "Responding" || i == n.id {
			online++
		}
		peers = append(peers, p)
		if p.Mapped {
			regions = append(regions, p)
		}
	}
	checkpoint := 0
	if n.snap != nil {
		checkpoint = n.snap.State.Height
	}
	var blocks []Header
	for h := n.S.Height; h > 0 && h > n.S.Height-8; h-- {
		var b Block
		if read(path(n.dir, h), &b) == nil {
			blocks = append(blocks, b.Header)
		}
	}
	_, e := os.Stat(filepath.Join(n.dir, "anchor.json"))
	data := map[string]any{"ID": n.id, "Tip": n.S.Tip, "Height": n.S.Height, "Paused": paused(n.dir), "Peers": peers, "Online": online, "Regions": regions, "Alerts": alerts, "Limited": limited, "Checkpoint": checkpoint, "Archive": e == nil, "Events": n.guard.log.events(), "Token": token, "Blocks": blocks, "Queue": len(n.pool), "Shards": n.S.Shards, "Remote": n.remote != nil, "Time": time.Now().UTC().Format("15:04:05 UTC")}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.URL.Query().Get("review") == "" {
		w.Header().Set("Refresh", "5")
	}
	if err := board.Execute(w, data); err != nil {
		return
	}
}
