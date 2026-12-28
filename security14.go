package main

import (
	_ "embed"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

//go:embed security14.html
var page14 []byte

func (a *App5) restricted14() bool {
	if a.file == "" {
		return false
	}
	dir := filepath.Dir(a.file)
	_, err := os.Stat(filepath.Join(dir, "READ_ONLY14"))
	return !os.IsNotExist(err) || paused(dir)
}
func (a *App5) monitor14(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.Host)
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if r.Method != "GET" || !net.ParseIP(ip).IsLoopback() || !net.ParseIP(host).IsLoopback() || r.Header.Get("Origin") != "" || r.Header.Get("X-MSL-Edge") != "" {
		w.WriteHeader(403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	if r.URL.Path == "/security14" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page14)
		return
	}
	g := &a.guard
	g.mu.Lock()
	t := &g.traffic
	now := time.Now()
	cooling := 0
	for _, c := range t.clients {
		if now.Before(c.until) {
			cooling++
		}
	}
	info := map[string]any{"admitted": t.accepted, "limited": t.limited, "invalid": t.invalid, "isolations": t.isolated, "active": g.inflight, "peak": t.peak, "clients": len(t.clients), "cooling": cooling, "alerts": g.alerts, "sharedBudget": t.quota != nil, "remoteLimited": t.remoteLimited, "remoteErrors": t.remoteErrors, "authenticatedProxy": t.edge != ""}
	recent := []event14{}
	for i := 1; i <= len(t.recent); i++ {
		e := t.recent[(t.cursor+len(t.recent)-i)%len(t.recent)]
		if e.Reason != "" {
			recent = append(recent, e)
		}
	}
	info["recent"] = recent
	g.mu.Unlock()
	q := &a.quarantine
	q.mu.Lock()
	n := 0
	for _, until := range q.until {
		if until.After(now) {
			n++
		}
	}
	info["quarantined"] = n
	info["storageError"] = q.failed
	q.mu.Unlock()
	s := a.view11()
	info["height"] = s.Height
	info["validators"] = len(s.Members)
	info["readOnly"] = a.restricted14()
	info["signals"] = s.signals8()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	info["heapMiB"] = mem.Alloc >> 20
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) == nil {
		info["cpuSeconds"] = float64(usage.Utime.Nano()+usage.Stime.Nano()) / 1e9
	}
	var fs syscall.Statfs_t
	if a.file != "" && syscall.Statfs(filepath.Dir(a.file), &fs) == nil {
		info["diskFreeMiB"] = fs.Bavail * uint64(fs.Bsize) >> 20
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(enc(info))
}
